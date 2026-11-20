"""Real SQLite restart recovery; only switch I/O and the clock are substituted."""
import json
import sqlite3
import time
from collections import Counter

import pytest

from agents.msa.schemas import StrategyType
from agents.qva.policies import PolicyConfig
from controller.mutation_service import (
    AdmissionError,
    MutationService,
    SwitchFlow,
    SwitchUnavailable,
)
from controller.state_store import ControllerStateStore
from tests.test_controller_mutations import SwitchConnection, compiled


class PersistentLab:
    def __init__(self, path, policy=None):
        self.path, self.policy = path, policy
        self.switches = SwitchConnection()
        self.store = None

    def restart(self):
        if self.store is not None:
            self.store.close()
        self.store = ControllerStateStore(self.path)
        self.service = MutationService(self.switches, self.policy, self.store)
        return self.service

    def saved(self):
        with sqlite3.connect(self.path) as connection:
            return json.loads(connection.execute('SELECT body FROM controller_state').fetchone()[0])

    def close(self):
        if self.store is not None:
            self.store.close()


@pytest.fixture
def lab(tmp_path):
    lab = PersistentLab(tmp_path / 'controller.sqlite')
    lab.restart().recover()
    try:
        yield lab
    finally:
        lab.close()


@pytest.mark.parametrize('strategy', list(StrategyType))
def test_controller_restart_retires_owned_leases_and_invalidates_old_cas_without_resending(lab, strategy):
    baseline = Counter(lab.switches.snapshot())
    proposal = compiled(strategy)
    before = lab.service.snapshot()
    installed = lab.service.apply(proposal, before['state_epoch'], before['state_version'])
    service = lab.restart()
    with pytest.raises(SwitchUnavailable):
        service.snapshot()
    assert all(service.proxy_destination('10.0.3.99', arp.ip) is None for arp in proposal.arp_entries)
    service.recover()
    recovered = service.snapshot()
    assert recovered['state_epoch'] == installed['state_epoch']
    assert recovered['state_version'] > installed['state_version']
    assert recovered['active_proposals'] == []
    terminal = service.get_receipt(proposal.proposal_id)
    assert terminal['status'] == 'rolled_back' and terminal['receipt_id'] == installed['receipt_id']
    assert terminal['cookie'] == installed['cookie'] and terminal['installed_rules'] == 0
    assert Counter(lab.switches.snapshot()) == baseline
    with pytest.raises(AdmissionError, match='state changed'):
        service.apply(compiled(), before['state_epoch'], before['state_version'])


@pytest.mark.parametrize('death_point', ['before_add', 'partial_add', 'after_add'])
def test_committed_request_precedes_switch_effect_and_ambiguous_crash_is_retired(lab, death_point):
    baseline = Counter(lab.switches.snapshot())

    class DyingConnection(SwitchConnection):
        def add(self, flows):
            saved = lab.saved()
            assert saved['receipts'][0]['status'] == 'installing'
            assert len(saved['reservations']) == 1
            if death_point == 'partial_add':
                self.flows.append(flows[0])
            elif death_point == 'after_add':
                self.flows.extend(flows)
            raise SystemExit('Controller died during switch I/O')

    lab.switches = DyingConnection()
    service = lab.restart()
    service.recover()
    with pytest.raises(SystemExit):
        service.apply(compiled(), service.epoch, service.version)
    service = lab.restart()
    service.recover()
    assert service.snapshot()['active_proposals'] == []
    assert Counter(lab.switches.snapshot()) == baseline
    assert lab.saved()['receipts'][0]['status'] == 'rolled_back'


@pytest.mark.parametrize('death_point', ['before_delete', 'after_delete'])
def test_interrupted_rollback_is_journaled_and_can_be_retired_again(lab, death_point):
    baseline = Counter(lab.switches.snapshot())

    class InterruptedRemoval(SwitchConnection):
        def remove(self, cookie, dpids):
            assert lab.saved()['receipts'][0]['status'] == 'removing'
            if death_point == 'after_delete':
                super().remove(cookie, dpids)
            raise SystemExit('Controller died during rollback')

    lab.switches = InterruptedRemoval()
    service = lab.restart()
    service.recover()
    proposal = compiled()
    receipt = service.apply(proposal, service.epoch, service.version)
    with pytest.raises(SystemExit):
        service.rollback(proposal.proposal_id, receipt['receipt_id'], service.epoch)
    replacement = SwitchConnection()
    replacement.flows = lab.switches.flows
    lab.switches = replacement
    lab.restart().recover()
    assert Counter(lab.switches.snapshot()) == baseline


@pytest.mark.parametrize('failure_point', ['before_effect', 'after_effect'])
def test_unwritable_state_never_reports_installed_and_recovery_uses_the_prepared_record(lab, failure_point):
    baseline = Counter(lab.switches.snapshot())
    if failure_point == 'before_effect':
        lab.store.connection.execute('PRAGMA query_only=ON')
    else:
        class ReadOnlyAfterDelivery(SwitchConnection):
            def add(self, flows):
                super().add(flows)
                lab.store.connection.execute('PRAGMA query_only=ON')
        lab.switches = ReadOnlyAfterDelivery()
        lab.service.transport = lab.switches
    with pytest.raises(SwitchUnavailable, match='checkpoint failed'):
        lab.service.apply(compiled(), lab.service.epoch, lab.service.version)
    assert lab.service.quarantined
    if failure_point == 'before_effect':
        assert Counter(lab.switches.snapshot()) == baseline
    else:
        assert lab.saved()['receipts'][0]['status'] == 'installing'
    lab.restart().recover()
    assert Counter(lab.switches.snapshot()) == baseline


@pytest.mark.parametrize('foreign_state', ['unknown_cookie', 'changed_owned_rule', 'missing_baseline', 'terminal_resurrection'])
def test_recovery_checks_every_switch_before_deleting_anything(lab, foreign_state):
    proposal = compiled()
    receipt = lab.service.apply(proposal, lab.service.epoch, lab.service.version)
    owned = [flow for flow in lab.switches.flows if flow.cookie == int(receipt['cookie'], 16)]
    if foreign_state == 'unknown_cookie':
        lab.switches.flows.append(SwitchFlow(1, 1234, 1, (), ()))
    elif foreign_state == 'changed_owned_rule':
        flow = owned[0]
        lab.switches.flows.remove(flow)
        lab.switches.flows.append(SwitchFlow(flow.dpid, flow.cookie, 999, flow.match, flow.actions, table_id=1))
    elif foreign_state == 'missing_baseline':
        lab.switches.flows.pop(0)
    else:
        lab.service.rollback(proposal.proposal_id, receipt['receipt_id'], lab.service.epoch)
        lab.switches.flows.extend(owned)
    before = Counter(lab.switches.snapshot())
    service = lab.restart()
    with pytest.raises(SwitchUnavailable):
        service.recover()
    assert Counter(lab.switches.snapshot()) == before
    assert service.quarantined


def test_pending_rate_reservation_survives_restart_and_expires_in_its_original_window(tmp_path, monkeypatch):
    lab = PersistentLab(tmp_path / 'controller.sqlite', PolicyConfig(max_mutations_per_minute=1))
    try:
        service = lab.restart()
        service.recover()
        service.apply(compiled(), service.epoch, service.version)
        service = lab.restart()
        service.recover()
        with pytest.raises(AdmissionError, match='rate limit'):
            service.apply(compiled(), service.epoch, service.version)
        later = time.time() + 61
        with monkeypatch.context() as clock:
            clock.setattr(time, 'time', lambda: later)
            assert service.apply(compiled(), service.epoch, service.version)['status'] == 'installed'
    finally:
        lab.close()


@pytest.mark.parametrize('corruption', ['model', 'policy', 'pre_switch_budget_policy', 'cookie', 'digest', 'future_clock'])
def test_corrupt_or_incompatible_journal_is_rejected_before_switch_mutation(lab, corruption):
    lab.service.apply(compiled(), lab.service.epoch, lab.service.version)
    saved = lab.saved()
    if corruption in ('model', 'policy'):
        saved[corruption] = {}
    elif corruption == 'pre_switch_budget_policy':
        del saved['policy']['max_affected_switches']
    elif corruption == 'cookie':
        saved['receipts'][0]['cookie'] = 1234
    elif corruption == 'digest':
        saved['receipts'][0]['digest'] = 'wrong'
    else:
        saved['last_wall'] = time.time() + 3600
    lab.store.save(saved, 'incompatible-checkpoint-control')
    before = Counter(lab.switches.snapshot())
    with pytest.raises(ValueError):
        lab.restart()
    assert Counter(lab.switches.snapshot()) == before


def test_second_controller_cannot_own_the_same_journal(lab):
    with pytest.raises(sqlite3.OperationalError, match='locked'):
        ControllerStateStore(lab.path)
    assert lab.service.snapshot()['verified'] is True


def test_changed_checkpoint_without_matching_journal_digest_refuses_recovery(lab):
    saved = lab.saved()
    saved['version'] += 100
    with sqlite3.connect(lab.path) as connection:
        connection.execute('UPDATE controller_state SET body=?', (json.dumps(saved),))
    with pytest.raises(ValueError, match='checksum'):
        lab.restart()
