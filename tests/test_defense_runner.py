"""Exercise real decision/journal code; doubles stop at HTTP and OpenFlow I/O."""
import json
import os
import sqlite3
import time
from contextlib import contextmanager

import httpx
import pytest
import respx

from agents.defend import DefenseRunner
from agents.msa.runtime import StrategySettings
from agents.msa.schemas import MutationProposal
from controller.flow_manager import FlowManagerConfig
from controller.mutation_service import (
    AdmissionError,
    InstallationFailure,
    MutationService,
    SwitchUnavailable,
)
from tests.test_controller_mutations import SwitchConnection
from tests.test_sensor_stream import scan_line
from topology.model import DEFAULT_MODEL


@pytest.fixture
def lab(tmp_path):
    class Lab:
        def __init__(self):
            self.source, self.database = tmp_path / 'conn.log', tmp_path / 'audit.sqlite'
            self.source.write_text('')
            self.switches = SwitchConnection()
            self.service = MutationService(self.switches)
            self.mutate_hook = None
            self.snapshot_hook = None
            self.topology = dict(DEFAULT_MODEL.to_dict(), connected=[1, 2, 3])
            self.config = FlowManagerConfig(api_token='x' * 64)

        def http(self, request):
            path = request.url.path
            try:
                if path == '/api/v1/topology':
                    body = self.topology
                elif path == '/api/v1/flows':
                    body = self.service.snapshot()
                    if self.snapshot_hook:
                        body = self.snapshot_hook(body)
                elif path.startswith('/api/v1/receipts/'):
                    body = self.service.get_receipt(path.rsplit('/', 1)[1])
                elif path == '/api/v1/mutate':
                    payload = json.loads(request.content)
                    if self.mutate_hook:
                        return self.mutate_hook(payload)
                    body = self.apply(payload)
                elif path == '/api/v1/rollback':
                    payload = json.loads(request.content)
                    body = self.service.rollback(payload['proposal_id'], payload['receipt_id'], payload['state_epoch'])
                else:
                    raise AssertionError('Unexpected endpoint: ' + path)
                return httpx.Response(200, json=body)
            except InstallationFailure as failure:
                return httpx.Response(502, json={'error': str(failure), 'receipt': failure.receipt})
            except AdmissionError as failure:
                return httpx.Response(failure.status, json={'error': str(failure)})
            except SwitchUnavailable as failure:
                return httpx.Response(503, json={'error': str(failure)})

        def apply(self, payload):
            return self.service.apply(MutationProposal.model_validate(payload['proposal']),
                                      payload['state_epoch'], payload['state_version'])

        def scan(self):
            with self.source.open('a') as producer:
                producer.writelines(scan_line(port) for port in range(20000, 20050))

        @contextmanager
        def runner(self, strategy=None):
            runner = DefenseRunner(self.source, self.database, self.config, strategy=strategy)
            try:
                yield runner
            finally:
                runner.close()

        def rows(self, table):
            with sqlite3.connect(self.database) as database:
                return database.execute('SELECT * FROM ' + table).fetchall()

    lab = Lab()
    with respx.mock(base_url='http://localhost:8080') as api:
        api.route().mock(side_effect=lab.http)
        yield lab


@pytest.mark.asyncio
@pytest.mark.parametrize('lose_response', [False, True])
async def test_real_scan_decision_writes_intent_before_effect_and_recovers_lost_reply(lab, lose_response):
    baseline = lab.switches.snapshot()

    def guarded_install(payload):
        saved = json.loads(lab.rows('defense_requests')[0][-1])
        assert saved['proposal'] == payload['proposal']
        assert saved['snapshot']['state_version'] == payload['state_version']
        receipt = lab.apply(payload)
        if lose_response:
            raise httpx.ReadTimeout('Lost response after installation')
        return httpx.Response(200, json=receipt)

    lab.mutate_hook = guarded_install
    with lab.runner() as runner:
        lab.scan()
        audits = await runner.tick()
        assert len(audits) == 1 and audits[0].enforcement.success
        assert audits[0].execution_mode == 'controller' and audits[0].recon_invalidated is None
        assert len(lab.service.receipts) == 1
        assert await runner.tick() == []
        assert len(lab.rows('defense_audits')) == 1
    assert lab.switches.snapshot() == baseline
    with lab.runner() as restarted:
        lab.scan()
        assert await restarted.tick() == []
        assert restarted.stats['suppressed'] > 0
        assert len(lab.service.receipts) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize('crash_point', ['before_post', 'after_install'])
async def test_process_death_recovers_ambiguous_attempt_without_resending(lab, crash_point):
    baseline = lab.switches.snapshot()

    def death(payload):
        if crash_point == 'after_install':
            lab.apply(payload)
        raise SystemExit('Simulated process death at the HTTP boundary')

    lab.mutate_hook = death
    runner = DefenseRunner(lab.source, lab.database, lab.config)
    try:
        lab.scan()
        with pytest.raises(SystemExit):
            await runner.tick()
    finally:
        # Death releases handles, but cannot perform application rollback.
        runner.resources.close()
    assert lab.rows('defense_audits') == []
    lab.mutate_hook = None
    with lab.runner() as restarted:
        assert lab.switches.snapshot() == baseline
        recovered = json.loads(lab.rows('defense_audits')[0][-1])
        assert not recovered['enforcement']['success']
        assert 'original completion/latency was not observed' in recovered['human_readable_summary']
        lab.scan()
        assert await restarted.tick() == []
    assert len(lab.service.receipts) == (crash_point == 'after_install')


@pytest.mark.asyncio
async def test_state_change_after_qva_uses_pinned_version_and_halts_without_retry(lab):
    def state_changed(payload):
        lab.service.version += 1
        return httpx.Response(200, json=lab.apply(payload))

    lab.mutate_hook = state_changed
    with lab.runner() as runner:
        lab.scan()
        with pytest.raises(ValueError, match='verified installation'):
            await runner.tick()
        with pytest.raises(ValueError, match='halted'):
            await runner.tick()
        assert lab.service.receipts == {}
        audit = json.loads(lab.rows('defense_audits')[0][-1])
        assert not audit['enforcement']['success']
        assert '409' in audit['enforcement']['error_message']


@pytest.mark.asyncio
async def test_death_between_audit_commits_preserves_the_already_recorded_installation(lab):
    runner = DefenseRunner(lab.source, lab.database, lab.config)
    runner.journal.connection.execute('''CREATE TRIGGER interrupt_audit BEFORE INSERT ON defense_audits
                                         BEGIN SELECT RAISE(ABORT, 'interrupted second audit commit'); END''')
    try:
        lab.scan()
        with pytest.raises(sqlite3.IntegrityError, match='interrupted'):
            await runner.tick()
        with sqlite3.connect(lab.database) as database:
            original = database.execute('SELECT full_record FROM audit_records').fetchone()[0]
        assert json.loads(original)['enforcement']['success']
    finally:
        runner.resources.close()
    with sqlite3.connect(lab.database) as database:
        database.execute('DROP TRIGGER interrupt_audit')
    with lab.runner():
        assert lab.rows('defense_audits')[0][-1] == original
        assert lab.service.snapshot()['active_proposals'] == []


@pytest.mark.asyncio
async def test_journal_write_failure_prevents_new_switch_effects(lab):
    baseline = lab.switches.snapshot()
    with lab.runner() as runner:
        runner.journal.connection.execute('PRAGMA query_only=ON')
        lab.scan()
        with pytest.raises(sqlite3.OperationalError, match='readonly'):
            await runner.tick()
        assert lab.service.receipts == {}
        assert lab.switches.snapshot() == baseline
        assert runner.halted


def test_second_writer_is_refused_while_the_first_runner_keeps_its_lease(lab):
    with lab.runner():
        with pytest.raises(sqlite3.OperationalError, match='locked'):
            DefenseRunner(lab.source, lab.database, lab.config)
    with lab.runner():
        assert lab.service.snapshot()['active_proposals'] == []


@pytest.mark.parametrize('corruption', ['unverified', 'missing_receipts', 'missing_active', 'duplicate', 'foreign'])
def test_missing_untrusted_or_unowned_state_cannot_start_defense(lab, corruption):
    def corrupt(snapshot):
        if corruption == 'unverified':
            snapshot['verified'] = False
        elif corruption in ('missing_receipts', 'missing_active'):
            snapshot.pop('receipts' if corruption == 'missing_receipts' else 'active_proposals')
        else:
            from tests.test_controller_mutations import compiled
            proposal = compiled()
            snapshot['active_proposals'] = [proposal.model_dump(mode='json')]
            receipt = {'proposal_id': proposal.proposal_id, 'status': 'installed'}
            snapshot['receipts'] = [receipt, receipt] if corruption == 'duplicate' else [receipt]
        return snapshot

    lab.snapshot_hook = corrupt
    with pytest.raises((ValueError, KeyError)):
        DefenseRunner(lab.source, lab.database, lab.config)
    assert lab.service.receipts == {}
    lab.snapshot_hook = None
    with lab.runner():
        pass


@pytest.mark.asyncio
@pytest.mark.parametrize('problem', ['changed_model', 'disconnected'])
async def test_unknown_topology_is_audited_and_cannot_become_empty_context(lab, problem):
    with lab.runner() as runner:
        if problem == 'changed_model':
            lab.topology['links'] = []
        else:
            lab.topology['connected'] = [1, 2]
        lab.scan()
        with pytest.raises(ValueError, match='verified installation'):
            await runner.tick()
        assert lab.service.receipts == {}
        audit = json.loads(lab.rows('defense_audits')[0][-1])
        assert audit['proposal'] is None and audit['enforcement'] is None


@pytest.mark.asyncio
async def test_controller_epoch_change_refuses_automatic_recovery_without_deleting_rules(lab):
    runner = DefenseRunner(lab.source, lab.database, lab.config)
    try:
        lab.scan()
        await runner.tick()
    finally:
        runner.resources.close()
    lab.service.epoch = '00000000-0000-0000-0000-000000000099'
    observed = lab.switches.snapshot()
    with pytest.raises(ValueError, match='epoch changed'):
        DefenseRunner(lab.source, lab.database, lab.config)
    assert lab.switches.snapshot() == observed


@pytest.mark.asyncio
async def test_old_context_expires_before_any_journal_request_or_post(lab, threat_event, monkeypatch):
    with lab.runner() as runner:
        context = await runner.controller.context(threat_event)
        proposal = await runner.msa.generate_proposal(threat_event, context)
        later = time.monotonic() + 6
        with monkeypatch.context() as clock:
            clock.setattr(time, 'monotonic', lambda: later)
            with pytest.raises(ValueError, match='stale'):
                runner.controller.enforce_mutation(proposal)
        assert lab.rows('defense_requests') == [] and lab.service.receipts == {}


@pytest.mark.parametrize('storage_name', ['audit.sqlite', 'audit.sqlite.lock.sqlite', 'audit.sqlite-journal'])
@pytest.mark.parametrize('alias', ['same_path', 'hard_link'])
def test_sensor_cannot_be_overwritten_by_audit_or_generated_sqlite_storage(tmp_path, storage_name, alias):
    storage = tmp_path / storage_name
    storage.write_text('sensor evidence\n')
    source = storage
    if alias == 'hard_link':
        source = tmp_path / 'conn.log'
        os.link(storage, source)
    with pytest.raises(ValueError, match='sensor input'):
        DefenseRunner(source, tmp_path / 'audit.sqlite', FlowManagerConfig(api_token='x' * 64))
    assert source.read_text() == 'sensor evidence\n'


def test_llm_missing_key_refuses_before_creating_journal_or_switch_effects(tmp_path, monkeypatch):
    monkeypatch.delenv('ANTHROPIC_API_KEY', raising=False)
    source, database = tmp_path / 'conn.log', tmp_path / 'audit.sqlite'
    source.write_text('')
    with respx.mock(assert_all_called=False) as controller:
        controller.route().respond(500)
        with pytest.raises(ValueError, match='explicit model and private'):
            DefenseRunner(source, database, FlowManagerConfig(api_token='x' * 64),
                          strategy=StrategySettings(mode='llm', model='test-model'))
        assert len(controller.calls) == 0
    assert not database.exists()


@pytest.mark.asyncio
async def test_default_runner_ignores_ambient_api_key_and_audits_rule_based_choice(lab, monkeypatch):
    monkeypatch.setenv('ANTHROPIC_API_KEY', 'test-key')
    with lab.runner() as runner:
        lab.scan()
        audit, = await runner.tick()
        assert audit.proposal.intent.source == 'rule_based'
        assert audit.strategy_generations[0].reason == 'disabled'
        assert lab.rows('msa_calls') == []
        saved = json.loads(lab.rows('defense_audits')[0][-1])
        assert saved['strategy_generations'] == [row.model_dump(mode='json') for row in audit.strategy_generations]


@pytest.mark.asyncio
@pytest.mark.parametrize('after_inference', ['aged', 'disconnected'])
async def test_sdk_intent_refreshes_installed_context_before_enforcement(lab, monkeypatch, llm_response, after_inference):
    monkeypatch.setenv('ANTHROPIC_API_KEY', 'test-key')
    with lab.runner(StrategySettings(mode='llm', model='test-model')) as runner:
        def inference(prompt):
            if after_inference == 'aged':
                runner.controller.sampled_at -= 6
            else:
                lab.topology['connected'] = [1, 2]
            threat = json.loads(prompt)['threat']
            return json.dumps({'strategy_type': 'path_reroute', 'attacker_ip': threat['source_ip'],
                               'target_ips': threat['target_ips'], 'justification': 'SDK boundary control'})
        llm_response(inference)
        lab.scan()
        if after_inference == 'disconnected':
            with pytest.raises(ValueError, match='verified installation'):
                await runner.tick()
            assert not lab.service.receipts
            saved = json.loads(lab.rows('defense_audits')[0][-1])
            assert saved['strategy_generations'][0]['source'] == 'llm' and saved['enforcement'] is None
        else:
            audit, = await runner.tick()
            assert audit.enforcement.success and audit.proposal.intent.source == 'llm'
            assert audit.strategy_generations[0].requested_model == 'test-model'
            assert audit.strategy_generations[0].returned_model == 'test-model'
            assert audit.strategy_generations[0].input_tokens == 10
        lab.topology['connected'] = [1, 2, 3]


@pytest.mark.asyncio
@pytest.mark.parametrize('provider_outcome', ['accepted', 'failed'])
async def test_durable_api_allowance_survives_restart_and_binds_settings(lab, monkeypatch, llm_response, threat_event, provider_outcome):
    monkeypatch.setenv('ANTHROPIC_API_KEY', 'test-key')
    requests = []
    def inference(prompt):
        requests.append(prompt)
        if provider_outcome == 'failed':
            raise httpx.ReadTimeout('Boundary failure')
        return json.dumps({'strategy_type': 'decoy_redirect', 'attacker_ip': '10.0.3.99',
                           'target_ips': ['10.0.2.1'], 'justification': 'Allowance control'})
    llm_response(inference)
    settings = StrategySettings(mode='llm', model='test-model', max_requests=1)
    with lab.runner(settings) as runner:
        if provider_outcome == 'failed':
            # A failure after reservation consumes allowance even without a proposal.
            with pytest.raises(httpx.ReadTimeout):
                await runner.msa.generate_proposal(threat_event)
        else:
            assert (await runner.msa.generate_proposal(threat_event)).intent.source == 'llm'
    with lab.runner(settings) as runner:
        assert (await runner.msa.generate_proposal(threat_event)).intent.source == 'rule_based'
        assert runner.msa.generations[-1].reason == 'budget_exhausted'
    assert len(requests) == len(lab.rows('msa_calls')) == 1
    for changed in (StrategySettings(), StrategySettings(mode='llm', model='other-model', max_requests=1)):
        with pytest.raises(ValueError, match='Durable MSA settings changed'), lab.runner(changed):
            pass
    assert lab.service.receipts == {}


@pytest.mark.asyncio
async def test_failed_usage_reservation_prevents_provider_request(lab, monkeypatch, llm_response, threat_event):
    monkeypatch.setenv('ANTHROPIC_API_KEY', 'test-key')
    def forbidden_request(_prompt):
        raise AssertionError('Provider must not be contacted without durable reservation')
    llm_response(forbidden_request)
    with lab.runner(StrategySettings(mode='llm', model='test-model')) as runner:
        runner.journal.connection.execute('PRAGMA query_only=ON')
        with pytest.raises(sqlite3.OperationalError, match='readonly'):
            await runner.msa.generate_proposal(threat_event)
        assert lab.service.receipts == {}


@pytest.mark.asyncio
async def test_legacy_journal_cannot_silently_adopt_llm_settings(lab, monkeypatch):
    monkeypatch.setenv('ANTHROPIC_API_KEY', 'test-key')
    with lab.runner() as runner:
        lab.scan()
        await runner.tick()
    with sqlite3.connect(lab.database) as database:
        database.execute('DROP TABLE msa_runtime')
    with pytest.raises(ValueError, match='Legacy rule-based journal cannot switch'), lab.runner(StrategySettings(mode='llm', model='test-model')):
        pass
    assert len(lab.rows('defense_audits')) == 1
