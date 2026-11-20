"""Pipeline transitions use real compilation, verification, and SQLite auditing."""
import json

import pytest

from agents.aea.schemas import AuditQuery
from agents.msa.agent import MSAConfig, MTDStrategyAgent
from agents.msa.compiler import MutationCompiler
from agents.msa.schemas import (
    FlowAction,
    FlowChange,
    MutationIntent,
    MutationProposal,
    NetworkContext,
    StrategyType,
)
from agents.orchestrator import Orchestrator
from agents.qva.policies import PolicyConfig
from agents.qva.schemas import VerificationStatus
from topology.model import DEFAULT_MODEL


@pytest.mark.asyncio
async def test_soft_rejection_feedback_reaches_revised_intent(tmp_path, threat_event, llm_response):
    def revised_llm_intent(prompt):
        feedback = json.loads(prompt)['verification_feedback']
        return MutationIntent(
            strategy_type=StrategyType.DECOY_REDIRECT, attacker_ip=threat_event.source_ip,
            target_ips=threat_event.target_ips, justification=feedback,
        ).model_dump_json()

    llm_response(revised_llm_intent)
    msa = MTDStrategyAgent(MSAConfig(api_key='test-key'))

    async def revise_intent(threat, context):
        if context.verification_feedback:
            return await msa.generate_proposal(threat, context)
        return MutationProposal(
            trigger_event_id=threat.event_id, strategy_type=StrategyType.PATH_REROUTE,
            attacker_ip=threat.source_ip, target_hosts=threat.target_ips,
            justification='Initial intent disrupts legitimate forwarding',
            proposed_changes=[FlowChange(
                switch_id='s1', action=FlowAction.ADD, priority=300,
                match_fields={'eth_type': 2048, 'ipv4_src': '10.0.1.1', 'ipv4_dst': '10.0.2.1'},
                actions=['output:2'],
            )],
        )

    orchestrator = Orchestrator(audit_db_path=str(tmp_path / 'audit.db'), msa_callback=revise_intent)
    try:
        audit = await orchestrator.handle_threat(threat_event)
        stored = orchestrator.audit_store.query(AuditQuery(source_ip=threat_event.source_ip))
    finally:
        orchestrator.close()
        msa.close()

    assert audit.verification.status == VerificationStatus.APPROVED
    assert isinstance(audit.proposal.intent, MutationIntent)
    assert audit.proposal.intent.source == 'llm'
    assert 'legitimate flow h1->h3 changed' in audit.proposal.intent.justification
    assert audit.verification.blast_radius == 2
    assert 'modeled blast radius 2 host(s)' in audit.human_readable_summary
    assert stored[0] == audit


@pytest.mark.asyncio
async def test_hard_rejection_ends_pipeline_without_retry(tmp_path, threat_event):
    initial_proposal_pending = True

    async def unsafe_proposal(threat, context):
        nonlocal initial_proposal_pending
        if not initial_proposal_pending:
            return await MTDStrategyAgent(MSAConfig(api_key='')).generate_proposal(threat, context)
        initial_proposal_pending = False
        return MutationProposal(
            trigger_event_id=threat.event_id, strategy_type=StrategyType.PATH_REROUTE,
            attacker_ip=threat.source_ip, target_hosts=['10.0.1.100'],
            justification='Unsafe protected destination',
            proposed_changes=[FlowChange(
                switch_id='s3', action=FlowAction.ADD, priority=300,
                match_fields={'eth_type': 2048, 'ipv4_src': threat.source_ip, 'ipv4_dst': '10.0.1.100'},
                actions=['output:5'],
            )],
        )

    orchestrator = Orchestrator(audit_db_path=str(tmp_path / 'audit.db'), msa_callback=unsafe_proposal)
    try:
        audit = await orchestrator.handle_threat(threat_event)
    finally:
        orchestrator.close()
    assert audit.verification.status == VerificationStatus.HARD_REJECT
    assert 'protected' in audit.verification.overall_reason
    assert audit.enforcement is None


@pytest.mark.asyncio
async def test_context_active_mutations_are_checked_before_candidate_execution(tmp_path, threat_event):
    compiler = MutationCompiler(DEFAULT_MODEL, seed=42)
    proposals = [compiler.compile(MutationIntent(
        strategy_type=StrategyType.IP_MUTATION, attacker_ip=threat_event.source_ip,
        target_ips=[target], justification='Cumulative policy regression',
    ), threat_event.event_id) for target in ('10.0.2.1', '10.0.2.2')]

    async def context_builder(_threat):
        return NetworkContext(active_mutations=[proposals[0]])

    async def candidate_builder(_threat, _context):
        return proposals[1]

    orchestrator = Orchestrator(
        policy_config=PolicyConfig(max_blast_radius=1), audit_db_path=str(tmp_path / 'audit.db'),
        context_builder=context_builder, msa_callback=candidate_builder,
    )
    try:
        audit = await orchestrator.handle_threat(threat_event)
    finally:
        orchestrator.close()
    assert audit.verification.status == VerificationStatus.HARD_REJECT
    assert audit.verification.blast_radius == 2
    assert audit.enforcement is None


@pytest.mark.asyncio
async def test_repeated_soft_rejections_end_with_audited_rejection(tmp_path, threat_event):
    async def unrevised_proposal(threat, context):
        proposal = await MTDStrategyAgent(MSAConfig(api_key='')).generate_proposal(threat, context)
        proposal.attacker_ip = None
        return proposal

    orchestrator = Orchestrator(audit_db_path=str(tmp_path / 'audit.db'), msa_callback=unrevised_proposal)
    try:
        audit = await orchestrator.handle_threat(threat_event)
    finally:
        orchestrator.close()
    assert audit.verification.status == VerificationStatus.SOFT_REJECT
    assert 'legitimate flow atk1->h3 changed' in audit.verification.overall_reason
    assert audit.enforcement is None
