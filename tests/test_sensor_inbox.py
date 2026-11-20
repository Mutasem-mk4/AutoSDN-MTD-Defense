"""Crash boundaries use real files/SQLite; the controller double is HTTP/OpenFlow."""
import json
import sqlite3
import time
from pathlib import Path

import pytest

from agents.defend import DefenseRunner
from tests.test_defense_runner import lab as lab
from tests.test_sensor_stream import scan_line


def die(runner):
    # Release OS handles without running application rollback, as after process death.
    runner.resources.close()


def staged(runner):
    batch = runner.reader.poll()
    runner.inbox.stage(batch)
    runner.reader.accept(batch.after)
    return runner.inbox.pending()


def planned(runner):
    batch = staged(runner)
    records = runner.inbox.window(batch['id'])
    runner.orchestrator.rda.replace_window([record for _, record in records])
    threats = runner.orchestrator.rda.analyze_now()
    runner.inbox.plan(batch['id'], threats, records)
    return threats


@pytest.mark.asyncio
@pytest.mark.parametrize('boundary', ['inbox', 'plan'])
async def test_committed_input_or_plan_survives_death_before_pipeline_dispatch(lab, boundary):
    runner = DefenseRunner(lab.source, lab.database, lab.config)
    try:
        lab.scan()
        if boundary == 'inbox':
            staged(runner)
            original = None
        else:
            original = planned(runner)[0].event_id
        assert lab.service.receipts == {}
    finally:
        die(runner)
    with lab.runner() as resumed:
        audit = (await resumed.tick())[0]
        assert audit.trigger.evidence.zeek_connections == 50
        if original:
            assert audit.cycle_id == original
        assert resumed.inbox.pending() is None
        assert len(lab.rows('sensor_records')) == 50 and len(lab.service.receipts) == 1


@pytest.mark.asyncio
async def test_partial_detection_window_and_unread_tail_resume_instead_of_starting_at_end(lab):
    runner = DefenseRunner(lab.source, lab.database, lab.config)
    try:
        with lab.source.open('a') as producer:
            producer.writelines(scan_line(port) for port in range(1, 15))
        assert await runner.tick() == []
    finally:
        die(runner)
    with lab.source.open('a') as producer:
        producer.write(scan_line(15))
    with lab.runner() as resumed:
        audit = (await resumed.tick())[0]
        assert audit.trigger.evidence.zeek_connections == 15
        assert len(lab.rows('sensor_records')) == 15


@pytest.mark.asyncio
async def test_cursor_and_inbox_rollback_together_when_storage_fails(lab):
    runner = DefenseRunner(lab.source, lab.database, lab.config)
    initial = runner.inbox.cursor()
    runner.journal.connection.execute('''CREATE TRIGGER fail_cursor BEFORE UPDATE ON sensor_cursor
                                        BEGIN SELECT RAISE(ABORT, 'cursor storage failed'); END''')
    try:
        lab.scan()
        with pytest.raises(sqlite3.IntegrityError, match='cursor storage failed'):
            await runner.tick()
        assert lab.rows('sensor_records') == lab.rows('sensor_batches') == []
        assert runner.inbox.cursor() == initial and lab.service.receipts == {}
    finally:
        die(runner)
    with sqlite3.connect(lab.database) as database:
        database.execute('DROP TRIGGER fail_cursor')
    with lab.runner() as resumed:
        assert len(await resumed.tick()) == 1
        assert len(lab.service.receipts) == 1


@pytest.mark.asyncio
async def test_audited_effect_is_not_repeated_when_batch_completion_commit_is_interrupted(lab):
    runner = DefenseRunner(lab.source, lab.database, lab.config)
    runner.journal.connection.execute('''CREATE TRIGGER fail_completion BEFORE UPDATE ON sensor_decisions
                                        BEGIN SELECT RAISE(ABORT, 'completion interrupted'); END''')
    try:
        lab.scan()
        with pytest.raises(sqlite3.IntegrityError, match='completion interrupted'):
            await runner.tick()
        assert len(lab.service.receipts) == len(lab.rows('defense_audits')) == 1
    finally:
        die(runner)
    with sqlite3.connect(lab.database) as database:
        database.execute('DROP TRIGGER fail_completion')
    with lab.runner() as resumed:
        assert await resumed.tick() == []
        assert resumed.inbox.pending() is None and len(lab.service.receipts) == 1
        assert lab.rows('sensor_decisions')[0][-1] == 'recovered_audit'


@pytest.mark.asyncio
async def test_same_zeek_uid_is_counted_once_across_reordered_json_redelivery(lab):
    with lab.runner() as runner:
        lab.scan()
        assert len(await runner.tick()) == 1
        original = [json.loads(line) for line in lab.source.read_text().splitlines()]
    with lab.source.open('a') as producer:
        producer.writelines(json.dumps(dict(reversed(list(row.items()))), indent=None) + '\n' for row in original)
    with lab.runner() as resumed:
        assert await resumed.tick() == []
        assert resumed.stats['duplicates'] == 50
        assert len(lab.rows('sensor_records')) == 50 and len(lab.service.receipts) == 1


@pytest.mark.asyncio
async def test_changed_payload_for_existing_uid_stops_without_advancing_position(lab):
    with lab.runner() as runner:
        with lab.source.open('a') as producer:
            producer.write(scan_line(80, uid='Cconflict'))
        await runner.tick()
        saved = runner.inbox.cursor()
        with lab.source.open('a') as producer:
            producer.write(scan_line(81, uid='Cconflict'))
        with pytest.raises(ValueError, match='UID reused'):
            await runner.tick()
        assert runner.inbox.cursor() == saved
        assert len(lab.rows('sensor_records')) == 1 and lab.service.receipts == {}


@pytest.mark.asyncio
async def test_retained_old_generation_is_drained_before_replacement_after_restart(lab):
    runner = DefenseRunner(lab.source, lab.database, lab.config)
    try:
        with lab.source.open('a') as producer:
            producer.writelines(scan_line(port) for port in range(1, 11))
        assert await runner.tick() == []
    finally:
        die(runner)
    archive = Path(str(lab.source) + '.1')
    lab.source.rename(archive)
    with archive.open('a') as producer:
        producer.writelines(scan_line(port) for port in range(11, 16))
    lab.source.write_text(''.join(scan_line(port) for port in range(16, 21)))
    with lab.runner() as resumed:
        assert (await resumed.tick())[0].trigger.evidence.zeek_connections == 15
        assert resumed.reader.cursor['identity'] == [str(archive.stat().st_dev), str(archive.stat().st_ino)]
        assert await resumed.tick() == []  # The generation transition has no fabricated records.
        assert resumed.reader.cursor['offset'] == 0
        assert await resumed.tick() == []  # New records are durably ingested, existing threat is cooling.
        assert len(lab.rows('sensor_records')) == 20 and len(lab.service.receipts) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize('loss', ['deleted', 'copytruncate', 'two_rotations'])
async def test_missing_or_overwritten_saved_generation_refuses_restart(lab, loss):
    with lab.runner() as runner:
        with lab.source.open('a') as producer:
            producer.write(scan_line(80))
        await runner.tick()
    if loss == 'copytruncate':
        lab.source.write_text(scan_line(81) * 2)
    else:
        lab.source.unlink()
        lab.source.write_text(scan_line(82))
        if loss == 'two_rotations':
            lab.source.rename(Path(str(lab.source) + '.1'))
            lab.source.write_text(scan_line(83))
    with pytest.raises(ValueError, match='generation|prefix'):
        DefenseRunner(lab.source, lab.database, lab.config)
    assert lab.service.receipts == {}


@pytest.mark.asyncio
@pytest.mark.parametrize('boundary', ['inbox', 'plan'])
async def test_expired_recovered_input_is_recorded_without_enforcing_old_threat(lab, boundary, monkeypatch):
    runner = DefenseRunner(lab.source, lab.database, lab.config)
    try:
        lab.scan()
        planned(runner) if boundary == 'plan' else staged(runner)
    finally:
        die(runner)
    future = time.time() + 61
    with monkeypatch.context() as clock:
        clock.setattr(time, 'time', lambda: future)
        with lab.runner() as resumed:
            assert await resumed.tick() == [] and lab.service.receipts == {}
            assert resumed.inbox.pending() is None
            if boundary == 'inbox':
                assert json.loads(lab.rows('sensor_batches')[0][3])['expired_before_analysis'] == 50
            else:
                assert lab.rows('sensor_decisions')[0][-1] == 'expired'


@pytest.mark.asyncio
async def test_invalid_and_partial_input_have_explicit_dispositions(lab):
    with lab.runner() as runner:
        complete = scan_line(80).encode()
        with lab.source.open('ab') as producer:
            producer.write(b'bad json\n\xff\n' + complete[:30])
        assert await runner.tick() == []
        saved = runner.inbox.cursor()['offset']
        assert saved == len(b'bad json\n\xff\n')
        with lab.source.open('ab') as producer:
            producer.write(complete[30:])
        assert await runner.tick() == []
        assert runner.stats['accepted'] == 1 and runner.stats['rejected'] == 2
        assert runner.inbox.cursor()['offset'] == lab.source.stat().st_size


@pytest.mark.asyncio
async def test_new_source_cutover_skips_only_the_preexisting_partial_line(lab):
    lab.source.write_bytes(b'preexisting fragment')
    with lab.runner() as runner:
        with lab.source.open('ab') as producer:
            producer.write(b' tail\n' + scan_line(80).encode())
        assert await runner.tick() == []
        assert runner.stats['ignored'] == runner.stats['accepted'] == 1


@pytest.mark.asyncio
async def test_sensor_cannot_change_path_while_reusing_its_journal(lab):
    with lab.runner():
        pass
    replacement = lab.source.with_name('other.log')
    replacement.write_text('')
    with pytest.raises(ValueError, match='path differs'):
        DefenseRunner(replacement, lab.database, lab.config)


@pytest.mark.asyncio
async def test_evidence_expiring_during_controller_context_cannot_reach_switches(lab, monkeypatch):
    clock = {'now': time.time()}
    with monkeypatch.context() as patch:
        patch.setattr(time, 'time', lambda: clock['now'])
        with lab.runner() as runner:
            def delayed_snapshot(snapshot):
                clock['now'] += 61
                return snapshot
            lab.snapshot_hook = delayed_snapshot
            lab.scan()
            with pytest.raises(ValueError, match='verified installation'):
                await runner.tick()
            assert lab.service.receipts == {} and lab.rows('defense_requests') == []
            lab.snapshot_hook = None


@pytest.mark.asyncio
@pytest.mark.parametrize('length', [65536, 65537])
async def test_durable_line_bound_includes_the_newline_without_advancing_on_overflow(lab, length):
    with lab.runner() as runner:
        with lab.source.open('ab') as producer:
            producer.write(b'x' * (length - 1) + b'\n')
        if length == 65536:
            assert await runner.tick() == []
            assert runner.inbox.cursor()['offset'] == length
            assert runner.stats['rejected'] == 1
        else:
            with pytest.raises(ValueError, match='65536'):
                await runner.tick()
            assert runner.inbox.cursor()['offset'] == 0
            assert lab.rows('sensor_records') == []


@pytest.mark.asyncio
@pytest.mark.parametrize('corruption', ['normalized_record', 'planned_threat'])
async def test_changed_durable_evidence_or_plan_cannot_produce_a_new_effect(lab, corruption):
    runner = DefenseRunner(lab.source, lab.database, lab.config)
    try:
        lab.scan()
        if corruption == 'normalized_record':
            staged(runner)
            row = runner.journal.connection.execute('SELECT event_key,normalized FROM sensor_records LIMIT 1').fetchone()
            normalized = json.loads(row['normalized'])
            normalized['dst_port'] = 49999
            with runner.journal.connection:
                runner.journal.connection.execute('UPDATE sensor_records SET normalized=? WHERE event_key=?',
                                                  (json.dumps(normalized), row['event_key']))
        else:
            planned(runner)
            row = runner.journal.connection.execute('SELECT cycle_id,threat FROM sensor_decisions LIMIT 1').fetchone()
            threat = json.loads(row['threat'])
            threat['source_ip'] = '10.0.1.1'
            with runner.journal.connection:
                runner.journal.connection.execute('UPDATE sensor_decisions SET threat=? WHERE cycle_id=?',
                                                  (json.dumps(threat), row['cycle_id']))
    finally:
        die(runner)
    with lab.runner() as resumed:
        with pytest.raises(ValueError, match='captured source bytes|committed plan'):
            await resumed.tick()
        assert lab.service.receipts == {} and lab.rows('defense_requests') == []
