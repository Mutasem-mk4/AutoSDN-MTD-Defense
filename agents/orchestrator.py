"""AutoSDN-MTD Agent Orchestrator.

Coordinates the 4-agent pipeline:
RDA â†’ MSA â†’ QVA â†’ Controller â†’ AEA

Uses a state machine pattern inspired by LangGraph.
"""
from __future__ import annotations

import logging
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from agents.aea.audit_store import AuditStore
from agents.aea.schemas import AuditRecord, MitreMapping
from agents.msa.schemas import MutationProposal, NetworkContext, StrategyGeneration
from agents.qva.agent import QoSVerificationAgent
from agents.qva.policies import PolicyConfig
from agents.qva.schemas import EnforcementResult, VerificationResult, VerificationStatus
from agents.rda.agent import RDAConfig, ReconnaissanceDetectionAgent
from agents.rda.schemas import ThreatEvent
from topology.model import DEFAULT_MODEL, NetworkModel

LOG = logging.getLogger(__name__)


class PipelineState(str, Enum):
    """States in the defensive decision pipeline."""
    MONITORING = 'monitoring'
    THREAT_DETECTED = 'threat_detected'
    CONTEXT_BUILDING = 'context_building'
    STRATEGY_GENERATION = 'strategy_generation'
    VERIFICATION = 'verification'
    ENFORCEMENT = 'enforcement'
    AUDIT = 'audit'
    ROLLBACK = 'rollback'
    ERROR = 'error'


@dataclass
class PipelineCycle:
    """State for a single defensive decision cycle."""
    cycle_id: str = ''
    state: PipelineState = PipelineState.MONITORING
    threat_event: ThreatEvent | None = None
    network_context: NetworkContext | None = None
    proposal: MutationProposal | None = None
    verification: VerificationResult | None = None
    enforcement: EnforcementResult | None = None
    start_time: float = 0.0
    retry_count: int = 0
    max_retries: int = 2
    error_message: str = ''
    strategy_generations: list[StrategyGeneration] = field(default_factory=list)


class Orchestrator:
    """Main orchestrator coordinating all agents.

    Pipeline flow:
    1. RDA detects threat â†’ ThreatEvent
    2. Build NetworkContext from controller
    3. MSA chooses MutationIntent and compiles MutationProposal
    4. QVA verifies proposal (deterministic)
    5. If approved â†’ enforce via controller
    6. AEA records complete audit trail
    """

    def __init__(
        self,
        rda_config: RDAConfig | None = None,
        policy_config: PolicyConfig | None = None,
        audit_db_path: str = './data/audit/audit.db',
        msa_callback: Callable | None = None,
        context_builder: Callable | None = None,
        flow_manager: Any = None,
        msa_trace: Callable | None = None,
        *, network_model: NetworkModel = DEFAULT_MODEL,
    ):
        self.rda = ReconnaissanceDetectionAgent(rda_config)
        self.qva = QoSVerificationAgent(policy_config, network_model=network_model)
        self.audit_store = AuditStore(audit_db_path)
        self._msa_callback = msa_callback  # Async function to call MSA
        self._context_builder = context_builder
        self._flow_manager = flow_manager
        self._msa_trace = msa_trace
        self._running = False
        self._cycles_completed = 0
        self._cycles_failed = 0

        LOG.info('Orchestrator initialized')

    async def handle_threat(self, threat_event: ThreatEvent) -> AuditRecord:
        """Handle a detected threat through the full pipeline."""
        cycle = PipelineCycle(
            cycle_id=threat_event.event_id,
            state=PipelineState.THREAT_DETECTED,
            threat_event=threat_event,
            start_time=time.monotonic(),
        )

        LOG.info(f'Pipeline started for threat {cycle.cycle_id}')

        try:
            # Step 1: Build context
            cycle.state = PipelineState.CONTEXT_BUILDING
            if self._context_builder:
                cycle.network_context = await self._context_builder(threat_event)
            if cycle.network_context is None:
                cycle.network_context = NetworkContext(
                    threat_event_id=threat_event.event_id,
                    protected_resources=list(self.qva.config.protected_resources),
                )

            # Step 2: Generate strategy (with retry)
            while cycle.retry_count <= cycle.max_retries:
                if cycle.retry_count and self._context_builder:
                    feedback = cycle.network_context.verification_feedback
                    cycle.network_context = await self._context_builder(threat_event)
                    if cycle.network_context is None:
                        raise ValueError('Context refresh did not provide installed state')
                    cycle.network_context.verification_feedback = feedback
                cycle.state = PipelineState.STRATEGY_GENERATION
                if self._msa_callback:
                    try:
                        cycle.proposal = await self._msa_callback(threat_event, cycle.network_context)
                    finally:
                        if self._msa_trace:
                            cycle.strategy_generations = [trace.model_copy(deep=True) for trace in self._msa_trace()]
                    # Inference can outlive the installed-state freshness allowance.
                    if self._context_builder:
                        feedback = cycle.network_context.verification_feedback
                        cycle.network_context = await self._context_builder(threat_event)
                        if cycle.network_context is None:
                            raise ValueError('Post-strategy context refresh did not provide installed state')
                        cycle.network_context.verification_feedback = feedback

                if cycle.proposal is None:
                    cycle.error_message = 'MSA returned no proposal'
                    break

                # Step 3: Verify
                cycle.state = PipelineState.VERIFICATION
                cycle.verification = self.qva.verify(
                    cycle.proposal, cycle.network_context.active_sessions,
                    active_proposals=cycle.network_context.active_mutations,
                )

                if cycle.verification.status == VerificationStatus.APPROVED:
                    break
                elif cycle.verification.status == VerificationStatus.HARD_REJECT:
                    LOG.warning(f'Proposal HARD_REJECT: {cycle.verification.overall_reason}')
                    break
                elif cycle.verification.status == VerificationStatus.SOFT_REJECT:
                    cycle.network_context.verification_feedback = cycle.verification.overall_reason
                    LOG.info(
                        f'Proposal rejected (attempt {cycle.retry_count + 1}): '
                        f'{cycle.verification.overall_reason}'
                    )
                    cycle.retry_count += 1
                else:
                    break

            # Step 4: Enforce (if approved)
            if (cycle.verification and
                    cycle.verification.status == VerificationStatus.APPROVED):
                cycle.state = PipelineState.ENFORCEMENT
                if self._flow_manager and cycle.proposal:
                    cycle.enforcement = self._flow_manager.enforce_mutation(
                        cycle.proposal
                    )
                    if cycle.enforcement and not cycle.enforcement.success:
                        cycle.state = PipelineState.ROLLBACK

        except Exception as e:
            cycle.state = PipelineState.ERROR
            cycle.error_message = str(e)
            LOG.exception('Pipeline error')

        # Step 5: Audit
        cycle.state = PipelineState.AUDIT
        audit_record = self._build_audit_record(cycle)
        self.audit_store.store(audit_record)

        if cycle.error_message:
            self._cycles_failed += 1
        else:
            self._cycles_completed += 1

        elapsed_ms = (time.monotonic() - cycle.start_time) * 1000
        LOG.info(
            f'Pipeline completed for {cycle.cycle_id} '
            f'in {elapsed_ms:.0f}ms '
            f'(status: {cycle.verification.status.value if cycle.verification else "no_verification"})'
        )

        return audit_record

    def _build_audit_record(self, cycle: PipelineCycle) -> AuditRecord:
        """Build a complete audit record from the pipeline cycle."""
        elapsed_ms = (time.monotonic() - cycle.start_time) * 1000

        # Build MITRE mapping
        mitre = MitreMapping(
            technique_id=cycle.threat_event.mitre_technique if cycle.threat_event else 'unknown',
            technique_name='Network Service Discovery',
            tactic=cycle.threat_event.mitre_tactic if cycle.threat_event else 'unknown',
        )

        # Build human-readable summary
        summary = self._build_summary(cycle, elapsed_ms)

        return AuditRecord(
            cycle_id=cycle.cycle_id,
            trigger=cycle.threat_event,
            mitre_mapping=mitre,
            proposal=cycle.proposal,
            llm_reasoning=cycle.proposal.justification if cycle.proposal else '',
            strategy_generations=cycle.strategy_generations,
            verification=cycle.verification,
            enforcement=cycle.enforcement,
            execution_mode='controller' if self._flow_manager is not None else 'observation',
            measurement_version=1,
            estimated_sessions_affected=(
                cycle.proposal.estimated_impact.affected_sessions
                if cycle.proposal else None
            ),
            total_response_latency_ms=round(elapsed_ms, 1),
            human_readable_summary=summary,
        )

    def _build_summary(self, cycle: PipelineCycle, elapsed_ms: float) -> str:
        """Generate a human-readable summary of the cycle."""
        parts = []
        if self._flow_manager is None:
            parts.append('Observation only: no controller enforcement or verified installed-state context.')

        if cycle.threat_event:
            te = cycle.threat_event
            parts.append(
                f'Detected {te.threat_type.value} from {te.source_ip} '
                f'(confidence: {te.confidence:.0%}).'
            )

        if cycle.proposal:
            p = cycle.proposal
            if p.intent:
                parts.append(f'Intent source: {p.intent.source}.')
            if cycle.strategy_generations:
                parts.append(f'Generation outcome: {cycle.strategy_generations[-1].reason}.')
            parts.append(
                f'Strategy Agent proposed {p.strategy_type.value} '
                f'with modeled blast radius {cycle.verification.blast_radius if cycle.verification else "unavailable"} host(s).'
            )

        if cycle.verification:
            v = cycle.verification
            parts.append(f'QVA verdict: {v.status.value}.')
            if v.status != VerificationStatus.APPROVED:
                parts.append(f'Reason: {v.overall_reason}')

        if cycle.enforcement:
            e = cycle.enforcement
            if e.success:
                parts.append(f'Mutation enforced in {e.enforcement_latency_ms:.0f}ms.')
            else:
                parts.append(f'Enforcement failed: {e.error_message}')

        parts.append('Session disruption and reconnaissance invalidation were not measured.')
        parts.append(f'Handle-to-audit-build duration: {elapsed_ms:.0f}ms; audit commit excluded.')

        if cycle.error_message:
            parts.append(f'Error: {cycle.error_message}')

        return ' '.join(parts)

    @property
    def stats(self) -> dict:
        """Return orchestrator statistics."""
        return {
            'cycles_completed': self._cycles_completed,
            'cycles_failed': self._cycles_failed,
            'rda_buffer_size': self.rda.buffer_size,
        }

    def close(self) -> None:
        """Clean up resources."""
        self.rda.stop()
        self.audit_store.close()
