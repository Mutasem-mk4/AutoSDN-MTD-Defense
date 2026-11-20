"""Real crypto/files/SQLite and defensive pipeline; doubles stop at network I/O."""
import copy
import json
import os
import sqlite3
import time
from contextlib import closing
from dataclasses import replace

import pytest

from agents.defend import DefenseRunner
from agents.message_bus import BusDelivery, BusUnavailable, RejectMessageError
from agents.sensor_auth import SensorPolicy
from agents.sensor_publish import SensorPublisher
from telemetry.durable_stream import SensorBatch
from tests.test_defense_runner import lab as lab
from tests.test_sensor_stream import scan_line


@pytest.fixture
def policy():
    return SensorPolicy('zeek-h3', 'key-1', 'test-defense', 'sensor.zeek-h3', 'test.sensor.h3',
                        ('10.0.2.1',), b'k' * 32)


def delivery(policy, raw=None):
    payload = policy.sign(raw or scan_line(20000).encode())
    return BusDelivery(payload['event_id'], policy.topic, payload, False)


def remote(lab, policy):
    return DefenseRunner(None, lab.database, lab.config, sensor_policy=policy)


class Wire:
    def __init__(self):
        self.sent = []
        self.fail = False

    async def publish(self, topic, payload, *, message_id):
        self.sent.append(BusDelivery(message_id, topic, copy.deepcopy(payload), False))
        if self.fail:
            raise BusUnavailable('Controlled lost broker confirmation')


@pytest.mark.asyncio
async def test_signed_source_reaches_existing_compiler_verifier_receipt_and_audit(lab, policy, tmp_path):
    wire = Wire()
    with closing(SensorPublisher(lab.source, tmp_path / 'publisher.sqlite', policy)) as publisher:
        lab.scan()
        assert await publisher.tick(wire) == 50
        assert publisher.state['pending'] == []
    with closing(remote(lab, policy)) as runner:
        for message in wire.sent:
            await runner.receive(message)
        assert len(lab.rows('sensor_records')) == len(lab.rows('sensor_deliveries')) == 50
        assert len(lab.rows('defense_requests')) == len(lab.rows('defense_audits')) == 1
        audit = json.loads(lab.rows('defense_audits')[0][-1])
        assert audit['enforcement']['success'] and audit['proposal']['intent']['source'] == 'rule_based'
        assert audit['trigger']['evidence']['zeek_connections'] == 15


@pytest.mark.asyncio
@pytest.mark.parametrize('change', ['mac', 'sensor', 'key', 'audience', 'record', 'topic', 'id', 'extra', 'expired', 'future', 'scope'])
async def test_unenrolled_forged_stale_or_out_of_scope_input_cannot_enter_defense(lab, policy, monkeypatch, change):
    message = delivery(policy)
    if change in ('expired', 'future'):
        now = time.time()
        with monkeypatch.context() as clock:
            clock.setattr(time, 'time', lambda: now + (-61 if change == 'expired' else 5))
            message = delivery(policy)
    elif change == 'scope':
        raw = json.loads(scan_line(20000))
        raw['id.resp_h'] = '10.0.3.1'
        message = delivery(replace(policy, observed_ips=('10.0.3.1',)), json.dumps(raw).encode())
    elif change == 'topic':
        message = replace(message, topic='other.topic')
    elif change == 'id':
        message = replace(message, message_id='wrong-id')
    else:
        field, value = {'mac': ('mac', '0' * 64), 'sensor': ('sensor_id', 'unknown'), 'key': ('key_id', 'unknown'),
                        'audience': ('audience', 'another-network'), 'record': ('record', 'e30='),
                        'extra': ('openflow_rules', [])}[change]
        message.payload[field] = value
    with closing(remote(lab, policy)) as runner:
        with pytest.raises(RejectMessageError):
            await runner.receive(message)
        assert lab.rows('sensor_records') == lab.rows('sensor_deliveries') == lab.rows('defense_requests') == []
        assert lab.service.receipts == {}


@pytest.mark.asyncio
async def test_resigned_identical_uid_is_deduplicated_but_changed_evidence_halts(lab, policy, monkeypatch):
    raw = scan_line(20000).encode()
    with closing(remote(lab, policy)) as runner:
        first = delivery(policy, raw)
        await runner.receive(first)
        now = time.time()
        with monkeypatch.context() as clock:
            clock.setattr(time, 'time', lambda: now + .01)
            second = delivery(policy, raw)
            await runner.receive(second)
        assert first.payload['mac'] != second.payload['mac']
        assert len(lab.rows('sensor_deliveries')) == 1 and runner.stats['duplicates'] == 1
        altered = json.loads(raw)
        altered['id.resp_p'] = 21000
        with pytest.raises(ValueError, match='different evidence'):
            await runner.receive(delivery(policy, json.dumps(altered).encode()))
        assert runner.halted and len(lab.rows('sensor_records')) == 1 and lab.service.receipts == {}


@pytest.mark.asyncio
async def test_receipt_and_input_commit_rollback_together_before_ack(lab, policy):
    message = delivery(policy)
    runner = remote(lab, policy)
    runner.journal.connection.execute('''CREATE TRIGGER fail_receipt BEFORE INSERT ON sensor_deliveries
                                        BEGIN SELECT RAISE(ABORT, 'receipt storage failed'); END''')
    try:
        with pytest.raises(sqlite3.IntegrityError):
            await runner.receive(message)
        assert runner.inbox.cursor()['position'] == 0
        assert lab.rows('sensor_records') == lab.rows('sensor_batches') == lab.rows('sensor_deliveries') == []
    finally:
        runner.close()
    with sqlite3.connect(lab.database) as database:
        database.execute('DROP TRIGGER fail_receipt')
    with closing(remote(lab, policy)) as resumed:
        await resumed.receive(message)
        assert resumed.inbox.cursor()['position'] == len(lab.rows('sensor_deliveries')) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize('boundary', ['committed_input', 'audited_effect', 'corrupt_envelope'])
async def test_receiver_death_before_ack_resumes_input_or_audit_without_new_effect(lab, policy, boundary):
    runner = remote(lab, policy)
    messages = [delivery(policy, scan_line(port).encode()) for port in range(20000, 20015)]
    try:
        for message in messages[:-1]:
            await runner.receive(message)
        if boundary == 'audited_effect':
            await runner.receive(messages[-1])
        else:
            evidence = policy.authenticate(messages[-1])
            before = runner.inbox.cursor()
            runner.inbox.stage(SensorBatch(before, dict(before, position=before['position'] + 1), [evidence.raw]), evidence)
            if boundary == 'corrupt_envelope':
                envelope = copy.deepcopy(messages[-1].payload)
                envelope['mac'] = '0' * 64
                with runner.journal.connection:
                    runner.journal.connection.execute('UPDATE sensor_deliveries SET envelope=? WHERE message_id=?',
                                                      (json.dumps(envelope), messages[-1].message_id))
    finally:
        runner.resources.close()  # Process death does not run recovery rollback.
    with closing(remote(lab, policy)) as resumed:
        if boundary == 'corrupt_envelope':
            with pytest.raises(ValueError, match='Persisted sensor authentication'):
                await resumed.receive(messages[-1])
            assert lab.rows('defense_requests') == [] and lab.service.receipts == {}
        else:
            await resumed.receive(messages[-1])
            await resumed.receive(messages[-1])
            assert len(lab.rows('defense_requests')) == len(lab.rows('defense_audits')) == len(lab.service.receipts) == 1


@pytest.mark.asyncio
async def test_known_old_redelivery_is_acknowledgeable_without_reexecuting_expired_work(lab, policy, monkeypatch):
    message = delivery(policy)
    with closing(remote(lab, policy)) as runner:
        await runner.receive(message)
        now = time.time()
        monkeypatch.setattr(time, 'time', lambda: now + 61)
        assert await runner.receive(message) == []
        assert len(lab.rows('sensor_deliveries')) == 1 and lab.service.receipts == {}


@pytest.mark.parametrize('replacement', [{'key_id': 'key-2'}, {'secret': b'x' * 32}, {'observed_ips': ('10.0.3.1',)}, {'audience': 'other'}])
def test_enrollment_change_requires_explicit_journal_migration(lab, policy, replacement):
    with closing(remote(lab, policy)):
        pass
    with pytest.raises(ValueError, match='migration'):
        remote(lab, replace(policy, **replacement))


@pytest.mark.asyncio
@pytest.mark.parametrize('failure', ['lost_confirmation', 'confirmed_checkpoint'])
async def test_sender_death_republishes_exact_prepared_envelope(lab, policy, tmp_path, failure):
    state_db, wire = tmp_path / 'publisher.sqlite', Wire()
    publisher = SensorPublisher(lab.source, state_db, policy)
    try:
        with lab.source.open('a') as source:
            source.write(scan_line(20000))
        if failure == 'lost_confirmation':
            wire.fail = True
        else:
            publisher.store.connection.execute('''CREATE TRIGGER fail_confirm BEFORE INSERT ON controller_state
                WHEN json_extract(NEW.body,'$.published')>0 BEGIN SELECT RAISE(ABORT,'confirmation checkpoint failed'); END''')
        with pytest.raises((BusUnavailable, sqlite3.IntegrityError)):
            await publisher.tick(wire)
        saved = publisher.store.load()
        assert saved['published'] == 0 and saved['pending'] == [wire.sent[0].payload]
    finally:
        publisher.close()
    if failure == 'confirmed_checkpoint':
        with sqlite3.connect(state_db) as database:
            database.execute('DROP TRIGGER fail_confirm')
    wire.fail = False
    with closing(SensorPublisher(lab.source, state_db, policy)) as resumed:
        assert await resumed.tick(wire) == 1
        assert resumed.state['pending'] == [] and resumed.state['published'] == 1
    assert wire.sent[0] == wire.sent[1]
    with closing(remote(lab, policy)) as runner:
        for message in wire.sent:
            await runner.receive(message)
        assert len(lab.rows('sensor_records')) == len(lab.rows('sensor_deliveries')) == 1


@pytest.mark.asyncio
async def test_sender_prepare_storage_failure_cannot_publish_or_advance_position(policy, tmp_path):
    wire, source = Wire(), tmp_path / 'conn.log'
    source.write_text('')
    with closing(SensorPublisher(source, tmp_path / 'publisher.sqlite', policy)) as publisher:
        publisher.store.connection.execute('''CREATE TRIGGER fail_prepare BEFORE INSERT ON controller_state
                                               BEGIN SELECT RAISE(ABORT,'prepare failed'); END''')
        source.write_text(scan_line(20000))
        with pytest.raises(sqlite3.IntegrityError):
            await publisher.tick(wire)
        assert wire.sent == [] and publisher.store.load()['cursor']['offset'] == 0


def test_private_policy_loading_refuses_extra_fields_and_unsafe_unix_permissions(tmp_path, policy):
    path = tmp_path / 'sensor-private.json'
    body = {key: value for key, value in policy.public().items() if key != 'key_fingerprint'}
    body['secret_hex'] = policy.secret.hex()
    path.write_text(json.dumps(body))
    path.chmod(0o600)
    assert SensorPolicy.load(path) == policy and policy.secret.hex() not in repr(policy)
    if os.name != 'nt':
        path.chmod(0o644)
        with pytest.raises(PermissionError):
            SensorPolicy.load(path)
        path.chmod(0o600)
    body['rules'] = []
    path.write_text(json.dumps(body))
    with pytest.raises(ValueError):
        SensorPolicy.load(path)


def test_sender_journal_cannot_overwrite_its_source(tmp_path, policy):
    source = tmp_path / 'conn.log'
    source.write_text('')
    with pytest.raises(ValueError, match='alias'):
        SensorPublisher(source, source, policy)
