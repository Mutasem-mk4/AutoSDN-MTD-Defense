"""MTD Strategy Agent — Data Schemas.

Design: the LLM produces a high-level MutationIntent (what to do and why).
A deterministic compiler (agents/msa/compiler.py) turns the intent into
concrete OpenFlow rules using the real topology. The LLM never writes
port numbers, MAC addresses, or flow rules directly.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Literal

from pydantic import BaseModel, Field


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class StrategyType(str, Enum):
    """Supported MTD strategies (scoped to three, fully implemented)."""
    DECOY_REDIRECT = "decoy_redirect"   # deception: attacker's view of a target is served by a decoy
    IP_MUTATION = "ip_mutation"         # attacker-specific virtual IP: scanned address goes stale
    PATH_REROUTE = "path_reroute"       # attacker's traffic takes an alternate switch path


class FlowAction(str, Enum):
    ADD = "add"
    MODIFY = "modify"
    DELETE = "delete"


class FlowChange(BaseModel):
    """A single OpenFlow rule change."""
    switch_id: str = Field(description="Switch name (e.g. 's3') or DPID")
    action: FlowAction
    match_fields: dict = Field(description="OpenFlow match fields (Ryu OFPMatch kwargs)")
    actions: list[str] = Field(
        default_factory=list,
        description="'output:N' or 'set_field:<field>=<value>'. Empty list = drop.",
    )
    priority: int = Field(default=100, ge=0, le=65535)
    idle_timeout: int = Field(default=0, ge=0)
    hard_timeout: int = Field(default=300, ge=0)


class ArpEntry(BaseModel):
    """Extra proxy-ARP answer the controller must give (needed for virtual IPs)."""
    ip: str
    mac: str
    only_for_requester: str | None = Field(default=None, description="Answer only this requester IP")


class MutationIntent(BaseModel):
    """What the LLM (or the rule-based policy) decides. No low-level details."""
    strategy_type: StrategyType
    attacker_ip: str
    target_ips: list[str] = Field(min_length=1, max_length=3)
    justification: str
    decoy_ip: str | None = None
    ttl_sec: int = Field(default=300, ge=30, le=3600)
    source: str = Field(default="rule_based", description="llm | rule_based")


class StrategyGeneration(BaseModel):
    """Local provenance; token usage is provider-reported, not a billing receipt."""
    trigger_event_id: str
    source: Literal['llm', 'rule_based'] = 'rule_based'
    reason: Literal['disabled', 'accepted', 'budget_exhausted', 'prompt_too_large',
                    'sdk_unavailable', 'timeout', 'api_error', 'invalid_response', 'invalid_intent', 'interrupted'] = 'disabled'
    requested_model: str | None = None
    returned_model: str | None = None
    request_number: int | None = Field(default=None, ge=1)
    prompt_sha256: str = ''
    prompt_bytes: int = Field(default=0, ge=0)
    elapsed_ms: float = Field(default=0, ge=0, allow_inf_nan=False)
    input_tokens: int | None = Field(default=None, ge=0)
    output_tokens: int | None = Field(default=None, ge=0)


class ImpactAssessment(BaseModel):
    """Impact computed deterministically by the compiler/verifier (not by the LLM)."""
    affected_hosts: list[str] = Field(default_factory=list)
    affected_sessions: int = 0
    estimated_downtime_ms: int = 0
    risk_level: str = "low"


class MutationProposal(BaseModel):
    """A compiled, concrete mutation ready for QVA verification."""
    proposal_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: datetime = Field(default_factory=utcnow)
    trigger_event_id: str
    strategy_type: StrategyType
    target_hosts: list[str]
    proposed_changes: list[FlowChange]
    justification: str
    estimated_impact: ImpactAssessment = Field(default_factory=ImpactAssessment)
    blast_radius: int = Field(default=0, ge=0)
    rollback_plan: list[FlowChange] = Field(default_factory=list)
    intent: MutationIntent | None = None
    arp_entries: list[ArpEntry] = Field(default_factory=list)
    attacker_ip: str | None = None


class TopologySnapshot(BaseModel):
    switches: list[dict] = Field(default_factory=list)
    hosts: list[dict] = Field(default_factory=list)
    links: list[dict] = Field(default_factory=list)


class Session(BaseModel):
    """An active network session."""
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    start_time: datetime
    last_activity: datetime
    bytes_transferred: int = 0


class NetworkContext(BaseModel):
    """Network state snapshot for MSA decision-making."""
    topology: TopologySnapshot = Field(default_factory=TopologySnapshot)
    active_sessions: list[Session] = Field(default_factory=list)
    flow_rules: list[dict] = Field(default_factory=list)
    active_mutations: list[MutationProposal] = Field(default_factory=list)
    host_registry: list[dict] = Field(default_factory=list)
    protected_resources: list[str] = Field(default_factory=list)
    recent_mutations: list[str] = Field(default_factory=list)
    threat_event_id: str = ""
    verification_feedback: str = Field(default="", description="QVA rejection reason for intent revision")
