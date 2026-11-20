"""Strict schema for the repository's versioned policy document."""
from __future__ import annotations

from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field


class UniquePolicyLoader(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        self.flatten_mapping(node)
        mapping = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            if not isinstance(key, str) or key in mapping:
                raise ValueError('Policy YAML keys must be unique strings')
            mapping[key] = self.construct_object(value_node, deep=deep)
        return mapping


class PolicyMetadata(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True, allow_inf_nan=False)
    enabled: Literal[True] = True
    rule_id: str = ''
    severity: str = ''
    description: str = ''
    enforcement_action: str = ''


class ProtectedPolicy(PolicyMetadata):
    protected_hosts: list[str]
    protected_subnets: list[str]
    exempt_switch_ports: list[int] = Field(default_factory=list)


class BlastPolicy(PolicyMetadata):
    max_affected_hosts: int = Field(ge=0)
    max_affected_flows: int = Field(ge=1)
    max_affected_switches: int = Field(ge=1)
    max_subnet_coverage_percent: float = Field(gt=0, le=100)


class SessionPolicy(PolicyMetadata):
    min_session_age_seconds: float = Field(ge=0)
    max_disrupted_sessions: int = Field(ge=0)
    allow_graceful_drain: bool
    drain_timeout_seconds: float = Field(ge=0)
    preserve_established_tcp: Literal[True]


class RatePolicy(PolicyMetadata):
    max_mutations_per_minute: int = Field(ge=1)
    cooldown_period_seconds: float = Field(ge=0)
    burst_allowance: int = Field(ge=0)
    min_interval_between_mutations_seconds: float = Field(ge=0)


class FlowPolicy(PolicyMetadata):
    disallow_global_drops: Literal[True]
    disallow_routing_loops: Literal[True]
    ensure_controller_reachable: Literal[True]
    enforce_bidirectional_paths: Literal[True]
    max_hop_count: Literal[8]


class FailurePolicy(PolicyMetadata):
    preserve_current_state_on_error: Literal[True]
    rollback_on_failure: Literal[True]
    alert_security_operator: bool
    log_diagnostic_dump: bool
    fallback_strategy: Literal['maintain_active_flows']


class PolicySections(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    protected_resources: ProtectedPolicy
    blast_radius: BlastPolicy
    session_preservation: SessionPolicy
    mutation_rate_limit: RatePolicy
    flow_validation: FlowPolicy
    fail_closed: FailurePolicy


class PolicyDocument(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    version: Literal['1.0']
    policy_engine: Literal['qva_invariants']
    policies: PolicySections
