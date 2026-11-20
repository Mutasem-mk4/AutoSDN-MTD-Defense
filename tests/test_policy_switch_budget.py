"""Regression: accepted max_affected_switches YAML was silently ignored."""
import pytest
import yaml

from agents.msa.compiler import MutationCompiler
from agents.msa.schemas import MutationIntent
from agents.qva.agent import QoSVerificationAgent
from agents.qva.policies import DEFAULT_POLICY_PATH, PolicyConfig
from agents.qva.schemas import VerificationStatus
from controller.mutation_service import AdmissionError, MutationService
from tests.test_controller_mutations import SwitchConnection
from topology.model import DEFAULT_MODEL


def reroute(attacker, target):
    return MutationCompiler(DEFAULT_MODEL, seed=42).compile(MutationIntent(
        strategy_type='path_reroute', attacker_ip=attacker, target_ips=[target],
        justification='Rule-hosting switch budget regression'), 'switch-budget')


def configured_budget(folder, maximum):
    document = yaml.safe_load(DEFAULT_POLICY_PATH.read_text())
    document['policies']['blast_radius']['max_affected_switches'] = maximum
    path = folder / 'policy.yaml'
    path.write_text(yaml.safe_dump(document))
    return PolicyConfig.from_yaml(path)


@pytest.mark.parametrize('maximum,count,expected', [
    (1, 1, VerificationStatus.APPROVED),
    (1, 2, VerificationStatus.HARD_REJECT),
    (2, 2, VerificationStatus.APPROVED),
    (2, 3, VerificationStatus.HARD_REJECT),
])
def test_yaml_budget_limits_combined_active_and_candidate_rule_switches(tmp_path, maximum, count, expected):
    proposals = [reroute(attacker, target) for attacker, target in [
        ('10.0.3.99', '10.0.2.1'), ('10.0.1.1', '10.0.3.1'), ('10.0.2.1', '10.0.3.2'),
    ][:count]]
    qva = QoSVerificationAgent(configured_budget(tmp_path, maximum))
    outcome = qva.verify(proposals[-1], active_proposals=proposals[:-1])
    assert outcome.status == expected
    if expected == VerificationStatus.HARD_REJECT:
        assert 'switch' in outcome.overall_reason.lower()
        assert outcome.approved_changes is None


def test_aliases_and_transit_hops_do_not_double_count_rule_hosting_switches(tmp_path):
    first = reroute('10.0.3.99', '10.0.2.1')
    second = reroute('10.0.3.99', '10.0.2.2')
    second.proposed_changes[0].switch_id = '0000000000000003'
    outcome = QoSVerificationAgent(configured_budget(tmp_path, 1)).verify(second, active_proposals=[first])
    assert outcome.status == VerificationStatus.APPROVED
    assert outcome.blast_radius == 0


def test_controller_refuses_new_rule_switch_without_changing_the_existing_receipt(tmp_path):
    transport = SwitchConnection()
    service = MutationService(transport, configured_budget(tmp_path, 1))
    first = reroute('10.0.3.99', '10.0.2.1')
    receipt = service.apply(first, service.epoch, service.version)
    installed = transport.snapshot()
    version = service.version
    with pytest.raises(AdmissionError, match='switch'):
        service.apply(reroute('10.0.1.1', '10.0.3.1'), service.epoch, version)
    assert transport.snapshot() == installed
    assert service.version == version
    assert service.get_receipt(first.proposal_id)['receipt_id'] == receipt['receipt_id']
    assert service.snapshot()['active_proposals'] == [first.model_dump(mode='json')]
