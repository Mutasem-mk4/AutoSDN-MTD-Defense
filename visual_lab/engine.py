"""Replay a single high-level intent using the project's frozen model engines.

Each request is an independent experiment. Expiry uses explicit simulated time;
there are no installed flows, live packets, sensor detections or LLM calls here.
"""
from __future__ import annotations

from dataclasses import asdict
from ipaddress import IPv4Address
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from agents.msa.compiler import MutationCompiler
from agents.msa.schemas import (
    ArpEntry,
    FlowChange,
    MutationIntent,
    MutationProposal,
    StrategyType,
)
from agents.qva.agent import QoSVerificationAgent
from agents.qva.schemas import VerificationResult, VerificationStatus
from agents.qva.verifier import ForwardingVerifier
from topology.model import DEFAULT_MODEL, Host


class ExperimentRequest(BaseModel):
    model_config = ConfigDict(extra='forbid')

    strategy_type: StrategyType = StrategyType.DECOY_REDIRECT
    attacker_ip: str = '10.0.3.99'
    target_ip: str = '10.0.2.1'
    ttl_sec: int = Field(default=120, ge=30, le=3600, strict=True)
    seed: int = Field(default=7, ge=0, le=2147483647, strict=True)
    elapsed_sec: int = Field(default=0, ge=0, le=86400, strict=True)
    phase: Literal['baseline', 'active', 'rollback'] = 'baseline'
    probe_src_ip: str | None = None
    probe_dst_ip: str | None = None

    @field_validator('attacker_ip', 'target_ip', 'probe_src_ip', 'probe_dst_ip')
    @classmethod
    def ipv4_address(cls, address: str | None) -> str | None:
        return str(IPv4Address(address)) if address is not None else None


def topology_document() -> dict:
    policy = QoSVerificationAgent().config
    return {
        'mode': 'model_simulation',
        'network': '10.0.0.0/16',
        'topology': DEFAULT_MODEL.to_dict(),
        'strategies': [strategy.value for strategy in StrategyType],
        'policy': policy.model_dump(mode='json'),
        'limits': [
            'Synthetic threat selected by the user, not an RDA detection.',
            'Logical IPv4 forwarding and scoped proxy-ARP only; no live packets or controller.',
            'Animation time is illustrative; no TCP, latency, bandwidth or QoS measurements.',
            'One mutation per experiment; fixed topology; expiry uses simulated seconds.',
        ],
    }


def _host(ip: str) -> Host:
    host = DEFAULT_MODEL.host_by_ip(ip)
    if host is None:
        raise ValueError(f'Unknown source host: {ip}')
    return host


def _arp_resolves(source: Host, destination: str, arp_entries: list[ArpEntry]) -> bool:
    # The IPv4 verifier does not model ARP. Restrict VIP discovery just as the
    # compiler's requester-scoped proxy-ARP contract requires, before tracing.
    return DEFAULT_MODEL.host_by_ip(destination) is not None or any(
        entry.ip == destination and entry.only_for_requester in (None, source.ip)
        for entry in arp_entries
    )


def _packet(source: Host, destination: str, rules: list[FlowChange], arp: list[ArpEntry]) -> dict:
    packet = {
        'source': source.name, 'src_ip': source.ip, 'dst_ip': destination,
        'path': [source.name], 'delivered_to': None,
        'final_src': None, 'final_dst': None,
    }
    if not _arp_resolves(source, destination, arp):
        return {**packet, 'status': 'arp_unresolved'}
    if source.ip == destination:
        return {**packet, 'status': 'delivered', 'delivered_to': source.name,
                'final_src': source.ip, 'final_dst': destination}
    trace = ForwardingVerifier(DEFAULT_MODEL).trace(source, destination, rules)
    return {
        **packet, 'path': [source.name, *trace.path, *([trace.delivered_to] if trace.delivered_to else [])],
        'delivered_to': trace.delivered_to, 'final_src': trace.final_src, 'final_dst': trace.final_dst,
        'status': 'loop' if trace.loop else 'dropped' if trace.dropped else 'delivered',
    }


def _exchange(source: Host, destination: str, rules: list[FlowChange], arp: list[ArpEntry]) -> dict:
    forward = _packet(source, destination, rules, arp)
    reverse = None
    if forward['delivered_to']:
        responder = DEFAULT_MODEL.hosts[forward['delivered_to']]
        reverse = _packet(responder, source.ip, rules, arp)
    return {'forward': forward, 'reverse': reverse}


def _legitimate_audit(attacker: Host, rules: list[FlowChange]) -> dict:
    verifier = ForwardingVerifier(DEFAULT_MODEL)
    hosts = [host for host in DEFAULT_MODEL.hosts.values() if host != attacker]
    violations, route_changes = [], []
    checked = 0
    for source in hosts:
        for destination in hosts:
            if source == destination:
                continue
            checked += 1
            before = verifier.trace(source, destination.ip, [])
            after = verifier.trace(source, destination.ip, rules)
            if before.outcome() != after.outcome():
                violations.append([source.name, destination.name])
            if before.path != after.path:
                route_changes.append([source.name, destination.name])
    return {'checked': checked, 'unchanged': checked - len(violations),
            'violations': violations, 'route_changes': route_changes}


def _compile(request: ExperimentRequest) -> MutationProposal:
    attacker = _host(request.attacker_ip)
    intent = MutationIntent(
        strategy_type=request.strategy_type, attacker_ip=attacker.ip,
        target_ips=[request.target_ip], ttl_sec=request.ttl_sec,
        justification='User-selected synthetic threat in the visual teaching lab.',
        source='visual_lab_manual',
    )
    return MutationCompiler(DEFAULT_MODEL, seed=request.seed).compile(intent, 'visual-lab-synthetic')


def _candidate_report(qva: QoSVerificationAgent, proposal: MutationProposal) -> dict:
    protected = {host.ip for host in DEFAULT_MODEL.hosts.values()
                 if any(IPv4Address(host.ip) in network for network in qva.config.protected_networks)
                 or host.role == 'management'}
    candidate_report = asdict(qva.verifier.verify(proposal.proposed_changes, {proposal.attacker_ip}, protected))
    candidate_report['affected_hosts'] = sorted(candidate_report['affected_hosts'])
    return candidate_report


def evaluate_experiment(request: ExperimentRequest) -> dict:
    proposal = _compile(request)
    qva = QoSVerificationAgent()
    verification = qva.verify(proposal, [])
    return {
        'schema_version': 1, 'mode': 'model_simulation',
        'request': request.model_dump(mode='json'),
        'intent': proposal.intent.model_dump(mode='json'),
        'proposal': proposal.model_dump(mode='json'),
        'verification': verification.model_dump(mode='json'),
        'candidate_report': _candidate_report(qva, proposal),
        **_model_snapshot(request, proposal, verification),
    }


def _model_snapshot(request: ExperimentRequest, proposal: MutationProposal, verdict: VerificationResult) -> dict:
    state = _lifecycle(request, verdict.status)
    rules = proposal.proposed_changes if state == 'active' else []
    arp = proposal.arp_entries if state == 'active' else []
    probe_source = _host(request.probe_src_ip or request.attacker_ip)
    return {
        'lifecycle': {'state': state, 'elapsed_sec': request.elapsed_sec,
                      'remaining_sec': max(0, request.ttl_sec - request.elapsed_sec) if state == 'active' else 0,
                      'active_rule_count': len(rules)},
        'packets': _comparisons(request, probe_source, rules, arp),
        'legitimate_audit': _legitimate_audit(_host(request.attacker_ip), rules),
    }


def _lifecycle(request: ExperimentRequest, verdict: VerificationStatus) -> str:
    if verdict != VerificationStatus.APPROVED:
        return 'rejected'
    if request.phase != 'active':
        return 'rolled_back' if request.phase == 'rollback' else 'baseline'
    return 'expired' if request.elapsed_sec >= request.ttl_sec else 'active'


def _comparisons(request: ExperimentRequest, probe_source: Host,
                 rules: list[FlowChange], arp: list[ArpEntry]) -> dict:
    attacker = _host(request.attacker_ip)
    legitimate = next(host for host in DEFAULT_MODEL.hosts.values()
                      if host.role == 'client' and host.ip not in (attacker.ip, request.target_ip))
    probes = {
        'attacker': (attacker, request.target_ip),
        'legitimate': (legitimate, request.target_ip),
        'selected': (probe_source, request.probe_dst_ip or request.target_ip),
    }
    return {
        name: {'before': _exchange(source, destination, [], []),
               'after': _exchange(source, destination, rules, arp)}
        for name, (source, destination) in probes.items()
    }
