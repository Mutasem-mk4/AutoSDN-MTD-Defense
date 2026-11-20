"""Mutation Compiler — MutationIntent -> concrete OpenFlow rules.

Deterministic. All port numbers, MACs and paths come from the NetworkModel,
so the LLM can never hallucinate low-level details. Every mutation:
  * is scoped to traffic from/to the attacker (in_port + ipv4_src match),
  * rewrites BOTH directions where addresses change (so TCP still works),
  * carries a hard_timeout (automatic expiry) and an exact rollback plan.
"""
from __future__ import annotations

import random

from agents.msa.schemas import (
    ArpEntry,
    FlowAction,
    FlowChange,
    MutationIntent,
    MutationProposal,
    StrategyType,
)
from topology.model import Host, NetworkModel

MUTATION_PRIORITY = 300
IPV4 = 0x0800


class CompilationError(ValueError):
    """Intent cannot be realised on this topology (reason is fed back to the MSA)."""


class MutationCompiler:
    def __init__(self, model: NetworkModel, seed: int | None = None):
        self.model = model
        self._rng = random.Random(seed)
        self._allocated_vips: set[str] = set()

    # ---------- public ----------
    def compile(self, intent: MutationIntent, trigger_event_id: str) -> MutationProposal:
        attacker = self._host(intent.attacker_ip, "attacker")
        targets = [self._host(ip, "target") for ip in intent.target_ips]
        for t in targets:
            if t.name == attacker.name:
                raise CompilationError("target cannot be the attacker itself")
            if t.role in ("management", "decoy"):
                raise CompilationError(f"{t.ip} ({t.role}) cannot be a mutation target")

        if intent.strategy_type == StrategyType.DECOY_REDIRECT:
            rules, arp = self._decoy(intent, attacker, targets)
        elif intent.strategy_type == StrategyType.IP_MUTATION:
            rules, arp = self._ip_mutation(intent, attacker, targets)
        elif intent.strategy_type == StrategyType.PATH_REROUTE:
            rules, arp = self._path_reroute(intent, attacker, targets)
        else:  # pragma: no cover - enum guards this
            raise CompilationError(f"unsupported strategy {intent.strategy_type}")

        for r in rules:
            r.hard_timeout = intent.ttl_sec

        return MutationProposal(
            trigger_event_id=trigger_event_id,
            strategy_type=intent.strategy_type,
            target_hosts=[t.ip for t in targets],
            proposed_changes=rules,
            justification=intent.justification,
            rollback_plan=[self._delete_of(r) for r in rules],
            intent=intent,
            arp_entries=arp,
            attacker_ip=attacker.ip,
        )

    # ---------- strategies ----------
    def _decoy(self, intent, attacker: Host, targets: list[Host]):
        decoy = self._pick_decoy(intent.decoy_ip)
        if len(targets) != 1:
            # One decoy cannot impersonate several targets on the return path
            # without per-connection state, so we refuse rather than half-work.
            raise CompilationError("decoy_redirect supports exactly one target per decoy")
        t = targets[0]
        sw = attacker.switch
        to_decoy = self.model.next_hop_port(sw, decoy)
        rules = [
            FlowChange(  # attacker -> target  ==> delivered to decoy
                switch_id=sw, action=FlowAction.ADD, priority=MUTATION_PRIORITY,
                match_fields={"eth_type": IPV4, "in_port": attacker.port,
                              "ipv4_src": attacker.ip, "ipv4_dst": t.ip},
                actions=[f"set_field:eth_dst={decoy.mac}", f"set_field:ipv4_dst={decoy.ip}",
                         f"output:{to_decoy}"],
            ),
            FlowChange(  # decoy -> attacker  ==> appears to come from target
                switch_id=sw, action=FlowAction.ADD, priority=MUTATION_PRIORITY,
                match_fields={"eth_type": IPV4, "ipv4_src": decoy.ip, "ipv4_dst": attacker.ip},
                actions=[f"set_field:eth_src={t.mac}", f"set_field:ipv4_src={t.ip}",
                         f"output:{attacker.port}"],
            ),
        ]
        return rules, []

    def _ip_mutation(self, intent, attacker: Host, targets: list[Host]):
        sw = attacker.switch
        rules: list[FlowChange] = []
        arp: list[ArpEntry] = []
        for t in targets:
            vip = self._allocate_vip(t)
            rules += [
                FlowChange(  # old (scanned) address is now dead for the attacker
                    switch_id=sw, action=FlowAction.ADD, priority=MUTATION_PRIORITY,
                    match_fields={"eth_type": IPV4, "in_port": attacker.port,
                                  "ipv4_src": attacker.ip, "ipv4_dst": t.ip},
                    actions=[],
                ),
                FlowChange(  # attacker -> vIP  ==> real target
                    switch_id=sw, action=FlowAction.ADD, priority=MUTATION_PRIORITY,
                    match_fields={"eth_type": IPV4, "in_port": attacker.port,
                                  "ipv4_src": attacker.ip, "ipv4_dst": vip},
                    actions=[f"set_field:eth_dst={t.mac}", f"set_field:ipv4_dst={t.ip}",
                             f"output:{self.model.next_hop_port(sw, t)}"],
                ),
                FlowChange(  # real target -> attacker  ==> appears from vIP
                    switch_id=sw, action=FlowAction.ADD, priority=MUTATION_PRIORITY,
                    match_fields={"eth_type": IPV4, "ipv4_src": t.ip, "ipv4_dst": attacker.ip},
                    actions=[f"set_field:ipv4_src={vip}", f"output:{attacker.port}"],
                ),
            ]
            arp.append(ArpEntry(ip=vip, mac=t.mac, only_for_requester=attacker.ip))
        return rules, arp

    def _path_reroute(self, intent, attacker: Host, targets: list[Host]):
        sw = attacker.switch
        rules = []
        for t in targets:
            alt = self.model.alternate_next_hop_port(sw, t)
            if alt is None:
                raise CompilationError(f"no alternate path from {sw} to {t.ip} (same switch?)")
            rules.append(FlowChange(
                switch_id=sw, action=FlowAction.ADD, priority=MUTATION_PRIORITY,
                match_fields={"eth_type": IPV4, "in_port": attacker.port,
                              "ipv4_src": attacker.ip, "ipv4_dst": t.ip},
                actions=[f"output:{alt}"],
            ))
        return rules, []

    # ---------- helpers ----------
    def _host(self, ip: str, what: str) -> Host:
        h = self.model.host_by_ip(ip)
        if h is None:
            raise CompilationError(f"unknown {what} IP {ip}")
        return h

    def _pick_decoy(self, decoy_ip: str | None) -> Host:
        decoys = [h for h in self.model.hosts.values() if h.role == "decoy"]
        if decoy_ip:
            d = self.model.host_by_ip(decoy_ip)
            if d is None or d.role != "decoy":
                raise CompilationError(f"{decoy_ip} is not a decoy host")
            return d
        if not decoys:
            raise CompilationError("no decoy host available")
        return decoys[0]

    def _allocate_vip(self, target: Host) -> str:
        zone = target.ip.split(".")[2]
        used = self.model.used_ips() | self._allocated_vips
        pool = [f"10.0.{zone}.{i}" for i in range(50, 200) if f"10.0.{zone}.{i}" not in used]
        if not pool:
            raise CompilationError("virtual IP pool exhausted")
        vip = self._rng.choice(pool)
        self._allocated_vips.add(vip)
        return vip

    def release(self, proposal: MutationProposal) -> None:
        for e in proposal.arp_entries:
            self._allocated_vips.discard(e.ip)

    @staticmethod
    def _delete_of(rule: FlowChange) -> FlowChange:
        return FlowChange(
            switch_id=rule.switch_id, action=FlowAction.DELETE,
            match_fields=dict(rule.match_fields), actions=[], priority=rule.priority,
        )
