"""Audit & Explainability Agent — Data Schemas."""
from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field, model_validator

from agents.msa.schemas import MutationProposal, StrategyGeneration
from agents.qva.schemas import EnforcementResult, VerificationResult
from agents.rda.schemas import ThreatEvent


class MitreMapping(BaseModel):
    """MITRE ATT&CK technique mapping."""
    technique_id: str = Field(description="e.g., T1046")
    technique_name: str = Field(description="e.g., Network Service Discovery")
    tactic: str = Field(description="e.g., Discovery")
    description: str = Field(default="")


class AuditRecord(BaseModel):
    """Complete audit record for one defensive decision cycle."""
    cycle_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: datetime = Field(default_factory=datetime.utcnow)

    # 1. What was detected?
    trigger: ThreatEvent
    mitre_mapping: MitreMapping

    # 2. What was proposed?
    proposal: MutationProposal | None = None
    llm_reasoning: str = Field(default="", description="Legacy field: proposal justification, not proof of live inference")
    strategy_generations: list[StrategyGeneration] = Field(default_factory=list)

    # 3. Was it approved?
    verification: VerificationResult | None = None

    # 4. What actually happened?
    enforcement: EnforcementResult | None = None
    execution_mode: Literal['unspecified', 'observation', 'controller'] = 'unspecified'

    # 5. What was the impact?
    measurement_version: Literal[1] | None = Field(
        default=None, description='None marks unqualified legacy measurements; new producers explicitly set 1')
    estimated_sessions_affected: int | None = Field(default=None, ge=0)
    sessions_disrupted: int | None = Field(default=None, ge=0)
    recon_invalidated: bool | None = None
    impact_evidence_ref: str | None = Field(default=None, min_length=1, pattern=r'\S')
    total_response_latency_ms: float | None = Field(
        default=None, ge=0, allow_inf_nan=False,
        description='Version 1: monotonic handle_threat-to-audit-build duration, excluding audit commit; not detection latency')

    # 6. Human-readable summary
    human_readable_summary: str = Field(default="")

    @model_validator(mode='after')
    def require_impact_evidence(self):
        if (self.measurement_version == 1 and self.impact_evidence_ref is None
                and (self.sessions_disrupted is not None or self.recon_invalidated is not None)):
            raise ValueError('Measured impact requires an impact_evidence_ref')
        return self


class AuditQuery(BaseModel):
    """Query parameters for searching audit records."""
    start_time: datetime | None = None
    end_time: datetime | None = None
    threat_type: str | None = None
    strategy_type: str | None = None
    status: str | None = None
    source_ip: str | None = None
    limit: int = Field(default=50, ge=1, le=500)
