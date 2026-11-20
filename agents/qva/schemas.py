"""QoS & Verification Agent — Data Schemas."""
from __future__ import annotations

from datetime import datetime
from enum import Enum

from pydantic import BaseModel, Field


class VerificationStatus(str, Enum):
    APPROVED = "approved"
    SOFT_REJECT = "soft_reject"
    HARD_REJECT = "hard_reject"
    REJECTED = "rejected"
    DELAYED = "delayed"
    HARD_REJECTED = "hard_rejected"


class PolicyCheckResult(BaseModel):
    """Result of a single policy check."""
    policy_name: str
    passed: bool
    reason: str = Field(default="")
    details: dict = Field(default_factory=dict)


class VerificationResult(BaseModel):
    """Complete verification result from the QVA."""
    proposal_id: str
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    status: VerificationStatus
    policy_checks: list[PolicyCheckResult] = Field(default_factory=list)
    overall_reason: str = Field(default="")
    blast_radius: int = Field(default=0, ge=0, description="Affected hosts computed by forwarding verification")
    sessions_at_risk: list[dict] = Field(default_factory=list)
    approved_changes: list[dict] | None = Field(default=None, description="Approved flow changes (only if approved)")


class EnforcementResult(BaseModel):
    """Result of enforcing an approved mutation on the SDN controller."""
    proposal_id: str
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    success: bool
    flows_added: int = 0
    flows_modified: int = 0
    flows_deleted: int = 0
    enforcement_latency_ms: float = 0.0
    error_message: str | None = None
    rollback_triggered: bool = False
    receipt_id: str | None = None
    installed_state_version: int | None = None
