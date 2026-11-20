"""Regression cases for the safety gaps found during the graduation-project review."""
from datetime import datetime, timezone

import pytest
import yaml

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


def proposal_with_rule(**overrides):
    rule_fields = {
        'switch_id': 's3', 'action': FlowAction.ADD, 'priority': 300,
        'match_fields': {'eth_type': 2048, 'ipv4_src': '10.0.3.99', 'ipv4_dst': '10.0.2.1'},
        'actions': ['output:4'],
    }
    return MutationProposal(
        trigger_event_id='boundary-review', strategy_type=StrategyType.PATH_REROUTE,
        attacker_ip='10.0.3.99', target_hosts=['10.0.2.1'], justification='Safety regression',
        proposed_changes=[FlowChange(**{**rule_fields, **overrides})],
    )


@pytest.mark.parametrize('overrides', [
    {'action': FlowAction.DELETE, 'match_fields': {}, 'actions': []},
    {'action': FlowAction.MODIFY},
    {'match_fields': {'eth_type': 2048, 'in_port': 999, 'ipv4_src': '10.0.3.99'}},
    {'match_fields': {'eth_type': 2048, 'in_port': '3', 'ipv4_src': '10.0.3.99'}},
    {'match_fields': {'eth_type': 2048, 'in_port': True, 'ipv4_src': '10.0.3.99'}},
    {'match_fields': {'eth_type': 2048, 'ipv4_dst': 'invalid'}},
    {'match_fields': {'eth_type': 2048, 'ipv4_src': '10.0.3.99', 'tcp_dst': 80}},
    {'actions': ['set_field:unsupported=x', 'output:4']},
    {'actions': ['set_field:ipv4_dst=invalid', 'output:4']},
    {'actions': ['set_field:eth_dst=garbage', 'output:4']},
    {'actions': ['output:4', 'output:5']},
    {'actions': ['output:4', 'set_field:ipv4_dst=10.0.2.200']},
    {'actions': ['set_field:ipv4_src=10.0.2.50']},
    {'priority': 10},
    {'hard_timeout': 0},
    {'idle_timeout': 1},
])
def test_unmodeled_rule_semantics_never_approved(overrides):
    verification = QoSVerificationAgent().verify(proposal_with_rule(**overrides))
    assert verification.status == VerificationStatus.HARD_REJECT
    assert verification.overall_reason
    assert verification.approved_changes is None


@pytest.mark.parametrize('protected', ['10.0.2.1', '10.0.2.0/24', '10.0.0.0/16'])
def test_protected_host_or_network_reference_rejected_even_without_forwarding_change(protected):
    verification = QoSVerificationAgent(PolicyConfig(protected_resources=[protected])).verify(proposal_with_rule())
    assert verification.status == VerificationStatus.HARD_REJECT
    assert 'protected' in verification.overall_reason.lower()


@pytest.mark.parametrize('strategy, expected_reason', [
    (StrategyType.IP_MUTATION, 'Blast radius'),
    (StrategyType.DECOY_REDIRECT, 'overlap'),
])
def test_existing_mutations_participate_in_candidate_verification(strategy, expected_reason):
    compiler = MutationCompiler(DEFAULT_MODEL, seed=42)
    proposals = [
        compiler.compile(MutationIntent(
            strategy_type=strategy, attacker_ip='10.0.3.99', target_ips=[target],
            justification='Cumulative safety regression',
        ), f'event-{target}') for target in ('10.0.2.1', '10.0.2.2')
    ]
    qva = QoSVerificationAgent(PolicyConfig(max_blast_radius=2 if strategy == StrategyType.DECOY_REDIRECT else 1))
    assert all(qva.verify(proposal).status == VerificationStatus.APPROVED for proposal in proposals)
    verification = qva.verify(proposals[1], active_proposals=[proposals[0]])
    assert verification.status == VerificationStatus.HARD_REJECT
    assert expected_reason.lower() in verification.overall_reason.lower()


def test_disjoint_existing_reroutes_remain_approvable():
    compiler = MutationCompiler(DEFAULT_MODEL)
    proposals = [
        compiler.compile(MutationIntent(
            strategy_type=StrategyType.PATH_REROUTE, attacker_ip='10.0.3.99',
            target_ips=[target], justification='Disjoint reroutes',
        ), f'event-{target}') for target in ('10.0.2.1', '10.0.1.1')
    ]
    verification = QoSVerificationAgent().verify(proposals[1], active_proposals=[proposals[0]])
    assert verification.status == VerificationStatus.APPROVED
    assert verification.blast_radius == 0
    assert len(verification.approved_changes) == 1


def test_unmodeled_active_session_endpoint_blocks_approval():
    now = datetime.now(timezone.utc)
    session = Session(
        src_ip='10.0.9.1', dst_ip='10.0.2.1', src_port=1234, dst_port=80,
        protocol='tcp', start_time=now, last_activity=now,
    )
    verification = QoSVerificationAgent().verify(proposal_with_rule(), [session])
    assert verification.status == VerificationStatus.HARD_REJECT
    assert 'session' in verification.overall_reason.lower()


def test_empty_mutation_is_not_an_approved_action():
    proposal = proposal_with_rule()
    proposal.proposed_changes = []
    assert QoSVerificationAgent().verify(proposal).status == VerificationStatus.HARD_REJECT


def test_repository_policy_document_loads_actual_values(tmp_path):
    with open('config/policies.yaml', encoding='utf-8') as stream:
        document = yaml.safe_load(stream)
    document['policies']['protected_resources']['protected_hosts'] = ['10.0.1.100', '10.0.2.2']
    document['policies']['blast_radius']['max_affected_hosts'] = 1
    document['policies']['mutation_rate_limit']['max_mutations_per_minute'] = 2
    document['policies']['mutation_rate_limit']['cooldown_period_seconds'] = 19.0
    path = tmp_path / 'policies.yaml'
    path.write_text(yaml.safe_dump(document), encoding='utf-8')
    config = PolicyConfig.from_yaml(str(path))
    assert config.protected_resources == ['10.0.1.100', '10.0.2.2']
    assert config.protected_subnets == ['10.0.0.0/24', '192.168.100.0/24']
    assert config.max_blast_radius == 1
    assert config.max_mutations_per_minute == 2
    assert config.cooldown_after_rejection_sec == 19.0


@pytest.mark.parametrize('document', [
    {},
    {'verification_policies': {}},
    {'version': '1.0', 'policy_engine': 'qva_invariants', 'policies': {'blast_radius': {'max_affected_host': 1}}},
])
def test_invalid_policy_document_never_silently_uses_defaults(tmp_path, document):
    path = tmp_path / 'policies.yaml'
    path.write_text(yaml.safe_dump(document), encoding='utf-8')
    with pytest.raises(ValueError):
        PolicyConfig.from_yaml(str(path))


@pytest.mark.parametrize('section, key, replacement', [
    ('blast_radius', 'max_affected_host', 1),
    ('protected_resources', 'enabled', False),
    ('flow_validation', 'disallow_global_drops', False),
    ('mutation_rate_limit', 'cooldown_period_seconds', float('inf')),
])
def test_complete_policy_document_rejects_typos_and_safety_bypasses(tmp_path, section, key, replacement):
    with open('config/policies.yaml', encoding='utf-8') as stream:
        document = yaml.safe_load(stream)
    document['policies'][section][key] = replacement
    path = tmp_path / 'policies.yaml'
    path.write_text(yaml.safe_dump(document), encoding='utf-8')
    with pytest.raises(ValueError):
        PolicyConfig.from_yaml(str(path))


def test_duplicate_policy_keys_cannot_override_protection_silently(tmp_path):
    path = tmp_path / 'policies.yaml'
    path.write_text('version: "1.0"\nversion: "2.0"\n', encoding='utf-8')
    with pytest.raises(ValueError, match='unique'):
        PolicyConfig.from_yaml(str(path))
