"""Tests for deterministic forwarding verification through the QVA agent."""
from datetime import datetime, timedelta, timezone

import pytest

from agents.msa.compiler import MutationCompiler
from agents.msa.schemas import (
    FlowAction,
    FlowChange,
    MutationIntent,
    MutationProposal,
    Session,
    StrategyType,
)
from agents.qva.agent import QoSVerificationAgent
from agents.qva.policies import PolicyConfig
from agents.qva.schemas import VerificationStatus
from topology.model import DEFAULT_MODEL


def compiled_proposal(strategy=StrategyType.DECOY_REDIRECT):
    return MutationCompiler(DEFAULT_MODEL, seed=7).compile(
        MutationIntent(
            strategy_type=strategy, attacker_ip='10.0.3.99',
            target_ips=['10.0.2.1'], justification='Counter scan',
        ),
        'test-event-001',
    )


def rule_proposal(rules, attacker_ip='10.0.3.99'):
    return MutationProposal(
        trigger_event_id='test-event-001', strategy_type=StrategyType.PATH_REROUTE,
        attacker_ip=attacker_ip, target_hosts=['10.0.2.1'], proposed_changes=rules,
        justification='Test forwarding safety', blast_radius=0,
    )


@pytest.mark.parametrize('strategy, expected_radius', [
    (StrategyType.DECOY_REDIRECT, 2),
    (StrategyType.IP_MUTATION, 1),
    (StrategyType.PATH_REROUTE, 0),
])
def test_compiled_strategies_preserve_legitimate_sessions(strategy, expected_radius):
    proposal = compiled_proposal(strategy)
    proposal.blast_radius = 99
    now = datetime.now(timezone.utc)
    sessions = [
        Session(
            src_ip=src_ip, dst_ip='10.0.2.1', src_port=54321, dst_port=80,
            protocol='tcp', start_time=now - timedelta(minutes=1), last_activity=now,
        ) for src_ip in ('10.0.1.1', '10.0.1.2', '10.0.3.2')
    ]
    verification = QoSVerificationAgent(PolicyConfig(max_blast_radius=expected_radius)).verify(proposal, sessions)

    assert verification.status == VerificationStatus.APPROVED
    assert verification.proposal_id == proposal.proposal_id
    assert verification.blast_radius == expected_radius
    assert all(check.passed for check in verification.policy_checks)
    assert verification.approved_changes == [rule.model_dump(mode='json') for rule in proposal.proposed_changes]


@pytest.mark.parametrize('switch_id, match_fields, actions, reason', [
    ('s99', {'eth_type': 2048, 'ipv4_src': '10.0.3.99'}, ['output:4'], 'unknown switch'),
    ('s3', {'eth_type': 2048, 'ipv4_src': '10.0.3.99'}, ['output:999'], 'output port'),
    ('s3', {'ipv4_src': '10.0.3.99'}, ['output:4'], 'eth_type'),
    ('s3', {'eth_type': 2048}, ['output:4'], 'wildcard'),
    ('s3', {'eth_type': 2048, 'ipv4_src': '10.0.3.99'}, ['FLOOD'], 'unsupported action'),
    ('s3', {'eth_type': 2048, 'ipv4_src': '10.0.3.99'}, ['output:invalid'], 'Invalid flow rule'),
])
def test_invalid_forwarding_rules_hard_rejected(switch_id, match_fields, actions, reason):
    proposal = rule_proposal([FlowChange(
        switch_id=switch_id, action=FlowAction.ADD, match_fields=match_fields,
        actions=actions, priority=300,
    )])
    verification = QoSVerificationAgent().verify(proposal)
    assert verification.status == VerificationStatus.HARD_REJECT
    assert reason in verification.overall_reason
    assert verification.approved_changes is None


@pytest.mark.parametrize('destination, actions', [
    ('10.0.1.100', ['output:5']),
    ('10.0.1.0/24', ['output:5']),
    ('10.0.2.1', ['set_field:ipv4_dst=10.0.1.100', 'output:5']),
    ('10.0.2.1', ['set_field:ipv4_src=10.0.1.100', 'output:4']),
])
def test_protected_addresses_in_matches_or_rewrites_hard_rejected(destination, actions):
    proposal = rule_proposal([FlowChange(
        switch_id='s3', action=FlowAction.ADD, priority=300,
        match_fields={'eth_type': 2048, 'ipv4_src': '10.0.3.99', 'ipv4_dst': destination},
        actions=actions,
    )])
    verification = QoSVerificationAgent().verify(proposal)
    assert verification.status == VerificationStatus.HARD_REJECT
    assert 'protected' in verification.overall_reason


def test_forwarding_loop_hard_rejected():
    proposal = rule_proposal([
        FlowChange(
            switch_id=switch, action=FlowAction.ADD, priority=300,
            match_fields={'eth_type': 2048, 'ipv4_src': '10.0.3.99', 'ipv4_dst': '10.0.2.1'},
            actions=['output:5'],
        ) for switch in ('s3', 's1')
    ])
    verification = QoSVerificationAgent().verify(proposal)
    assert verification.status == VerificationStatus.HARD_REJECT
    assert 'loop' in verification.overall_reason.lower()
    assert 'atk1->h3' in verification.overall_reason


def test_legitimate_flow_disruption_soft_rejected_with_retry_reason():
    proposal = rule_proposal([FlowChange(
        switch_id='s1', action=FlowAction.ADD, priority=300,
        match_fields={'eth_type': 2048, 'ipv4_src': '10.0.1.1', 'ipv4_dst': '10.0.2.1'},
        actions=['output:2'],
    )])
    verification = QoSVerificationAgent().verify(proposal)
    assert verification.status == VerificationStatus.SOFT_REJECT
    assert 'legitimate flow h1->h3 changed' in verification.overall_reason
    assert verification.blast_radius == 2
    assert verification.approved_changes is None


def test_computed_blast_radius_over_limit_hard_rejected():
    proposal = compiled_proposal()
    proposal.blast_radius = 0
    verification = QoSVerificationAgent(PolicyConfig(max_blast_radius=1)).verify(proposal)
    assert verification.status == VerificationStatus.HARD_REJECT
    assert verification.blast_radius == 2
    assert 'Blast radius 2 exceeds maximum 1' in verification.overall_reason


def test_missing_attacker_ip_preserves_all_host_pairs_as_legitimate():
    proposal = compiled_proposal()
    proposal.attacker_ip = None
    verification = QoSVerificationAgent().verify(proposal)
    assert verification.status == VerificationStatus.SOFT_REJECT
    assert 'legitimate flow atk1->h3 changed' in verification.overall_reason
    assert verification.blast_radius == 3
