"""Validated configuration for the single QVA verification entry point."""
from __future__ import annotations

from ipaddress import IPv4Network
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

from agents.qva.policy_document import PolicyDocument, UniquePolicyLoader

DEFAULT_POLICY_PATH = Path(__file__).resolve().parents[2] / 'config' / 'policies.yaml'


class PolicyConfig(BaseModel):
    """Explicit constructor overrides or a validated version-1 policy file.

    MutationService limits completed mutations in its stateless ledger; durable
    mode reserves admitted attempts before effects and preserves them on restart.
    Session drain and rejection cooldown are not runtime mechanisms yet.
    """
    model_config = ConfigDict(extra='forbid', strict=True, validate_assignment=True, allow_inf_nan=False)
    protected_resources: list[str] = Field(default_factory=lambda: ['10.0.1.100'])
    protected_subnets: list[str] = Field(default_factory=list)
    max_blast_radius: int = Field(default=3, ge=0)
    max_affected_flows: int = Field(default=10, ge=1)
    max_affected_switches: int = Field(default=2, ge=1, description='Distinct switches hosting active/candidate rules')
    min_session_age_sec: float = Field(default=5.0, ge=0)
    max_disrupted_sessions: int = Field(default=1, ge=0)
    max_mutations_per_minute: int = Field(default=3, ge=1)
    cooldown_after_rejection_sec: float = Field(default=30.0, ge=0)

    @field_validator('protected_resources', 'protected_subnets')
    @classmethod
    def validate_ipv4_protection(cls, addresses: list[str]) -> list[str]:
        for address in addresses:
            IPv4Network(address, strict=False)
        return addresses

    @property
    def protected_networks(self) -> list[IPv4Network]:
        return [IPv4Network(address, strict=False) for address in self.protected_resources + self.protected_subnets]

    @classmethod
    def from_yaml(cls, path: str | Path = DEFAULT_POLICY_PATH) -> PolicyConfig:
        """Load policy configuration from YAML file."""
        with open(path, encoding='utf-8') as stream:
            document = PolicyDocument.model_validate(yaml.load(stream, Loader=UniquePolicyLoader))
        policies = document.policies
        return cls(
            protected_resources=policies.protected_resources.protected_hosts,
            protected_subnets=policies.protected_resources.protected_subnets,
            max_blast_radius=policies.blast_radius.max_affected_hosts,
            max_affected_flows=policies.blast_radius.max_affected_flows,
            max_affected_switches=policies.blast_radius.max_affected_switches,
            min_session_age_sec=policies.session_preservation.min_session_age_seconds,
            max_disrupted_sessions=policies.session_preservation.max_disrupted_sessions,
            max_mutations_per_minute=policies.mutation_rate_limit.max_mutations_per_minute,
            cooldown_after_rejection_sec=policies.mutation_rate_limit.cooldown_period_seconds,
        )
