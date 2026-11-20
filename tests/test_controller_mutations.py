"""Transactions use observed switch state; the only double is the OF transport."""
from collections import Counter

import pytest

from agents.msa.agent import MSAConfig, MTDStrategyAgent
from agents.msa.compiler import MutationCompiler
from agents.msa.schemas import MutationIntent, StrategyType
from agents.qva.agent import QoSVerificationAgent
from agents.qva.schemas import VerificationStatus
from controller.mutation_service import (
    AdmissionError,
    InstallationFailure,
    MutationService,
    SwitchFlow,
    SwitchUnavailable,
    baseline_flows,
)
from controller.state_store import ControllerStateStore
from topology.model import DEFAULT_MODEL
from topology.profiles import build_expanded_model, configured_model


class SwitchConnection:
    """External switch I/O boundary, including partial delivery and flow readback."""
    def __init__(self, network_model=DEFAULT_MODEL):
        self.flows = [flow for switch in network_model.switches.values()
                      for flow in baseline_flows(switch.dpid, network_model)]
        self.fail_after_first_add = False

    def snapshot(self):
        return list(self.flows)

    def add(self, flows):
        if self.fail_after_first_add:
            self.flows.append(flows[0])
            raise SwitchUnavailable('Connection lost after one flow was received')
        self.flows.extend(flows)

    def remove(self, cookie, dpids):
        self.flows = [flow for flow in self.flows if not (flow.cookie == cookie and flow.dpid in dpids)]


@pytest.fixture
def execution():
    connection = SwitchConnection()
    return MutationService(connection), connection


def compiled(strategy=StrategyType.DECOY_REDIRECT):
    return MutationCompiler(DEFAULT_MODEL, seed=42).compile(MutationIntent(
        strategy_type=strategy, attacker_ip='10.0.3.99', target_ips=['10.0.2.1'],
        justification='Observed transaction regression', ttl_sec=30,
    ), 'controller-test')


@pytest.mark.parametrize('strategy', list(StrategyType))
def test_compiled_strategy_receipt_is_supported_by_observed_rules(execution, strategy):
    service, connection = execution
    proposal = compiled(strategy)
    snapshot = service.snapshot()
    receipt = service.apply(proposal, snapshot['state_epoch'], snapshot['state_version'])
    installed = [flow for flow in connection.snapshot() if f'{flow.cookie:016x}' == receipt['cookie']]
    assert len(installed) == len(proposal.proposed_changes)
    assert receipt['status'] == 'installed' and receipt['verified']
    assert service.snapshot()['active_proposals'] == [proposal.model_dump(mode='json')]


def test_valid_syntax_that_did_not_come_from_compiler_never_reaches_switch(execution):
    service, connection = execution
    before = connection.snapshot()
    proposal = compiled()
    proposal.proposed_changes[0].actions[-1] = 'output:5'
    with pytest.raises(AdmissionError, match='compiler output'):
        service.apply(proposal, service.epoch, service.version)
    assert connection.snapshot() == before


def test_retry_is_idempotent_but_stale_snapshot_cannot_admit_another_proposal(execution):
    service, connection = execution
    proposal = compiled()
    receipt = service.apply(proposal, service.epoch, 0)
    installed = connection.snapshot()
    assert service.apply(proposal, service.epoch, 0) == receipt
    with pytest.raises(AdmissionError, match='state changed'):
        service.apply(compiled(), service.epoch, 0)
    assert connection.snapshot() == installed


def test_out_of_band_flow_change_quarantines_admission_without_deleting_it(execution):
    service, connection = execution
    connection.flows.append(SwitchFlow(3, 1234, 400, (('eth_type', 2048),), ()))
    observed = connection.snapshot()
    with pytest.raises(SwitchUnavailable, match='Unowned'):
        service.apply(compiled(), service.epoch, 0)
    assert service.quarantined
    assert connection.snapshot() == observed


def test_partial_installation_removes_only_its_cookie_and_keeps_baseline(execution):
    service, connection = execution
    baseline = Counter(connection.snapshot())
    connection.fail_after_first_add = True
    proposal = compiled()
    with pytest.raises(InstallationFailure, match='rollback verified=True') as failure:
        service.apply(proposal, service.epoch, 0)
    assert Counter(connection.snapshot()) == baseline
    assert service.receipts[proposal.proposal_id].status == 'rolled_back'
    assert failure.value.receipt['verified'] is True
    assert failure.value.receipt['installed_rules'] == 0


def test_late_install_with_missing_rules_cannot_be_mistaken_for_expired_success(execution, monkeypatch):
    service, connection = execution
    baseline = Counter(connection.snapshot())
    clock = [100.0]
    monkeypatch.setattr('controller.mutation_service.time.monotonic', lambda: clock[0])

    def lost_delivery(_flows):
        clock[0] += 31

    # OpenFlow delivery boundary: delayed response, no rules actually installed.
    monkeypatch.setattr(connection, 'add', lost_delivery)
    with pytest.raises(InstallationFailure) as failure:
        service.apply(compiled(), service.epoch, 0)
    assert failure.value.receipt['status'] == 'rolled_back'
    assert failure.value.receipt['installed_rules'] == 0
    assert Counter(connection.snapshot()) == baseline


def test_failed_cleanup_reports_uncertainty_and_disables_new_admission(execution, monkeypatch):
    service, connection = execution
    connection.fail_after_first_add = True

    def disconnected(_cookie, _dpids):
        raise SwitchUnavailable('Rollback connection lost')

    monkeypatch.setattr(connection, 'remove', disconnected)
    with pytest.raises(InstallationFailure) as failure:
        service.apply(compiled(), service.epoch, 0)
    assert failure.value.receipt['status'] == 'uncertain'
    assert failure.value.receipt['verified'] is False
    assert failure.value.receipt['installed_rules'] is None
    with pytest.raises(SwitchUnavailable, match='quarantined'):
        service.apply(compiled(), service.epoch, service.version)


def test_rollback_requires_receipt_and_preserves_unrelated_installed_mutation(execution):
    service, connection = execution
    first = compiled(StrategyType.IP_MUTATION)
    first_receipt = service.apply(first, service.epoch, 0)
    second = MutationCompiler(DEFAULT_MODEL).compile(MutationIntent(
        strategy_type=StrategyType.PATH_REROUTE, attacker_ip='10.0.3.99',
        target_ips=['10.0.2.2'], justification='Independent target',
    ), 'second-event')
    service.apply(second, service.epoch, service.version)
    before = connection.snapshot()
    with pytest.raises(AdmissionError, match='matching receipt'):
        service.rollback(first.proposal_id, 'forged-receipt', service.epoch)
    assert connection.snapshot() == before
    outcome = service.rollback(first.proposal_id, first_receipt['receipt_id'], service.epoch)
    assert outcome['status'] == 'rolled_back' and outcome['installed_rules'] == 0
    assert service.snapshot()['active_proposals'] == [second.model_dump(mode='json')]


def test_expiry_removes_requester_scoped_proxy_arp_after_observed_flow_expiry(execution, monkeypatch):
    service, connection = execution
    clock = [100.0]
    monkeypatch.setattr('controller.mutation_service.time.monotonic', lambda: clock[0])
    proposal = compiled(StrategyType.IP_MUTATION)
    receipt = service.apply(proposal, service.epoch, 0)
    vip = proposal.arp_entries[0]
    assert service.proxy_destination('10.0.3.99', vip.ip) == vip.mac
    assert service.proxy_destination('10.0.1.1', vip.ip) is None
    clock[0] += 31
    connection.remove(int(receipt['cookie'], 16), {3})
    assert service.proxy_destination('10.0.3.99', vip.ip) is None
    assert service.snapshot()['active_proposals'] == []
    assert service.get_receipt(proposal.proposal_id)['status'] == 'expired'


def test_rate_limit_counts_completed_transactions_including_rolled_back_ones(execution):
    service, _connection = execution
    for _ in range(service.qva.config.max_mutations_per_minute):
        proposal = compiled()
        receipt = service.apply(proposal, service.epoch, service.version)
        service.rollback(proposal.proposal_id, receipt['receipt_id'], service.epoch)
    with pytest.raises(AdmissionError, match='rate limit'):
        service.apply(compiled(), service.epoch, service.version)


@pytest.mark.asyncio
async def test_expanded_target_is_compiled_verified_and_owned_by_the_selected_model(threat_event):
    expanded = build_expanded_model()
    threat_event.target_ips = ['10.0.5.1']
    msa = MTDStrategyAgent(MSAConfig(api_key=''), network_model=expanded)
    proposal = await msa.generate_proposal(threat_event)

    assert proposal.target_hosts == ['10.0.5.1']
    qva = QoSVerificationAgent(network_model=expanded)
    assert qva.verify(proposal).status == VerificationStatus.APPROVED
    assert QoSVerificationAgent().verify(proposal).status == VerificationStatus.HARD_REJECT
    service = MutationService(SwitchConnection(expanded), network_model=expanded)
    snapshot = service.snapshot()
    receipt = service.apply(proposal, snapshot['state_epoch'], snapshot['state_version'])
    assert receipt['verified'] and receipt['status'] == 'installed'
    assert service.rollback(proposal.proposal_id, receipt['receipt_id'], snapshot['state_epoch'])['status'] == 'rolled_back'


def test_expanded_controller_refuses_to_reinterpret_a_three_switch_journal(tmp_path):
    journal_path = tmp_path / 'controller.sqlite'
    store = ControllerStateStore(journal_path)
    try:
        original = MutationService(SwitchConnection(), state_store=store)
        saved_epoch = original.epoch
    finally:
        store.close()

    expanded = build_expanded_model()
    store = ControllerStateStore(journal_path)
    try:
        with pytest.raises(ValueError, match='journal model/policy/schema'):
            MutationService(SwitchConnection(expanded), state_store=store, network_model=expanded)
        assert store.load()['epoch'] == saved_epoch
    finally:
        store.close()


def test_topology_profile_is_explicit_and_fails_closed(monkeypatch):
    monkeypatch.delenv('AUTOSDN_TOPOLOGY', raising=False)
    assert configured_model().to_dict() == DEFAULT_MODEL.to_dict()
    monkeypatch.setenv('AUTOSDN_TOPOLOGY', 'gns3-expanded')
    expanded = configured_model()
    assert expanded.valid_ports('s5') == {1, 2, 3, 4, 5}
    assert expanded.switch_path('s1', 's5') == ['s1', 's3', 's5']
    monkeypatch.setenv('AUTOSDN_TOPOLOGY', 'gns3-expaned')
    with pytest.raises(ValueError, match='AUTOSDN_TOPOLOGY'):
        configured_model()
