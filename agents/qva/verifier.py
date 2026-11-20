"""QVA Forwarding Verifier — deterministic data-plane simulation.

Given the static NetworkModel, the baseline routes the controller installs,
and a set of proposed mutation rules, trace every host pair hop-by-hop and
compare against the baseline. This lets the QVA *compute* the impact of a
proposal instead of trusting numbers reported by the LLM.

Conservative semantics: a rule that matches on fields the verifier does not
model (e.g. tcp_dst) is assumed to match the pair (worst case).
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Iterable

from agents.msa.schemas import FlowAction, FlowChange
from topology.model import Host, NetworkModel

BASELINE_PRIORITY = 10
MAX_HOPS = 8
MODELED_MATCH_FIELDS = {"in_port", "eth_type", "ipv4_src", "ipv4_dst"}
IPV4_ETHERTYPE = 0x0800


@dataclass
class TraceResult:
    delivered_to: str | None          # host name, or None if dropped / looped
    final_src: str | None = None
    final_dst: str | None = None
    path: list[str] = field(default_factory=list)
    loop: bool = False
    dropped: bool = False

    def outcome(self) -> tuple:
        return (self.delivered_to, self.final_src, self.final_dst, self.loop, self.dropped)


@dataclass
class VerificationReport:
    affected_pairs: list[tuple[str, str]] = field(default_factory=list)
    affected_hosts: set[str] = field(default_factory=set)
    legit_violations: list[str] = field(default_factory=list)
    loops: list[str] = field(default_factory=list)
    invalid_rules: list[str] = field(default_factory=list)
    protected_touched: list[str] = field(default_factory=list)

    @property
    def blast_radius(self) -> int:
        return len(self.affected_hosts)


def _ip_in(value: str, pattern: str) -> bool:
    try:
        if "/" in pattern:
            return ipaddress.ip_address(value) in ipaddress.ip_network(pattern, strict=False)
        return value == pattern
    except ValueError:
        return False


def _rule_matches(rule: FlowChange, in_port: int, src: str, dst: str) -> bool:
    m = rule.match_fields
    if "in_port" in m and int(m["in_port"]) != in_port:
        return False
    if "eth_type" in m and int(m["eth_type"]) != IPV4_ETHERTYPE:
        return False
    if "ipv4_src" in m and not _ip_in(src, str(m["ipv4_src"])):
        return False
    if "ipv4_dst" in m and not _ip_in(dst, str(m["ipv4_dst"])):
        return False
    return True  # unmodeled fields -> assume match (conservative)


def _parse_actions(actions: list[str]) -> tuple[dict[str, str], int | None]:
    sets: dict[str, str] = {}
    out: int | None = None
    for a in actions:
        a = a.strip()
        if a.startswith("set_field:") and "=" in a:
            k, v = a[len("set_field:"):].split("=", 1)
            sets[k.strip()] = v.strip()
        elif a.startswith("output:"):
            out = int(a.split(":", 1)[1])
    return sets, out


class ForwardingVerifier:
    def __init__(self, model: NetworkModel):
        self.model = model

    # ---------- static rule validation ----------
    def validate_rules(self, rules: Iterable[FlowChange]) -> list[str]:
        errors: list[str] = []
        for i, r in enumerate(rules):
            sw = self.model.resolve_switch(r.switch_id)
            if sw is None:
                errors.append(f"rule#{i}: unknown switch '{r.switch_id}'")
                continue
            if r.action == FlowAction.DELETE:
                continue
            if int(r.match_fields.get("eth_type", 0)) != IPV4_ETHERTYPE:
                errors.append(
                    f"rule#{i}: must match eth_type=0x0800 (IPv4 only) so ARP/control traffic is never intercepted"
                )
            if "ipv4_src" not in r.match_fields and "ipv4_dst" not in r.match_fields:
                errors.append(f"rule#{i}: wildcard rule (no ipv4_src/ipv4_dst) is not allowed")
            _, out = _parse_actions(r.actions)
            if out is not None and out not in self.model.valid_ports(sw.name):
                errors.append(f"rule#{i}: output port {out} does not exist on {sw.name}")
            for a in r.actions:
                if not (a.startswith("output:") or a.startswith("set_field:")):
                    errors.append(f"rule#{i}: unsupported action '{a}'")
        return errors

    # ---------- simulation ----------
    def trace(self, src: Host, dst_ip: str, rules: list[FlowChange]) -> TraceResult:
        by_switch: dict[str, list[FlowChange]] = {}
        for r in rules:
            if r.action == FlowAction.DELETE:
                continue
            sw = self.model.resolve_switch(r.switch_id)
            if sw:
                by_switch.setdefault(sw.name, []).append(r)

        switch, in_port = src.switch, src.port
        hdr_src, hdr_dst = src.ip, dst_ip
        res = TraceResult(delivered_to=None)
        seen: set[tuple] = set()

        for _ in range(MAX_HOPS):
            state = (switch, in_port, hdr_src, hdr_dst)
            if state in seen:
                res.loop = True
                return res
            seen.add(state)
            res.path.append(switch)

            candidates = [r for r in by_switch.get(switch, []) if _rule_matches(r, in_port, hdr_src, hdr_dst)]
            rule = max(candidates, key=lambda r: r.priority) if candidates else None

            if rule is not None and rule.priority > BASELINE_PRIORITY:
                sets, out = _parse_actions(rule.actions)
                hdr_src = sets.get("ipv4_src", hdr_src)
                hdr_dst = sets.get("ipv4_dst", hdr_dst)
                if out is None:
                    res.dropped = True
                    return res
            else:
                dst_host = self.model.host_by_ip(hdr_dst)
                if dst_host is None:
                    res.dropped = True
                    return res
                out = self.model.next_hop_port(switch, dst_host)
                if out is None:
                    res.dropped = True
                    return res

            peer = self.model.port_peer(switch, out)
            if peer is None:
                res.dropped = True
                return res
            kind, name = peer
            if kind == "host":
                res.delivered_to = name
                res.final_src, res.final_dst = hdr_src, hdr_dst
                return res
            # next switch: find the ingress port on the neighbor
            in_port = self.model.neighbors(name)[switch]
            switch = name

        res.loop = True
        return res

    def verify(
        self,
        rules: list[FlowChange],
        threat_sources: set[str],
        protected_ips: set[str],
    ) -> VerificationReport:
        rep = VerificationReport()
        rep.invalid_rules = self.validate_rules(rules)

        for i, r in enumerate(rules):
            sets, _ = _parse_actions(r.actions)
            for ip in (sets.get("ipv4_dst"), sets.get("ipv4_src"), r.match_fields.get("ipv4_dst")):
                if ip and any(_ip_in(p, str(ip)) or p == ip for p in protected_ips):
                    rep.protected_touched.append(f"rule#{i} references protected address {ip}")

        hosts = list(self.model.hosts.values())
        for a in hosts:
            for b in hosts:
                if a.name == b.name:
                    continue
                base = self.trace(a, b.ip, [])
                new = self.trace(a, b.ip, rules)
                if base.outcome() == new.outcome():
                    continue
                rep.affected_pairs.append((a.name, b.name))
                involves_threat = a.ip in threat_sources or b.ip in threat_sources
                for h in (a, b):
                    if h.ip not in threat_sources:
                        rep.affected_hosts.add(h.ip)
                    if h.ip in protected_ips:
                        rep.protected_touched.append(f"traffic {a.name}->{b.name} touches protected host {h.name}")
                if new.loop:
                    rep.loops.append(f"{a.name}->{b.name}")
                if not involves_threat:
                    rep.legit_violations.append(
                        f"legitimate flow {a.name}->{b.name} changed: "
                        f"{base.delivered_to} -> {new.delivered_to}"
                    )
        return rep
