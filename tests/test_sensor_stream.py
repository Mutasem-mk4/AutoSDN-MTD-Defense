"""Sensor ingestion must fail visibly rather than silently wait in mock mode."""
import asyncio
import json
import os
import time
import uuid

import pytest

from agents.aea.schemas import AuditQuery
from agents.observe import ObservationRunner
from telemetry.log_stream import MAX_BATCH_LINES, MAX_LINE_BYTES, SensorLogStream
from telemetry.suricata_parser import SuricataParser
from telemetry.zeek_parser import ZeekParser


def scan_line(port, timestamp=None, **changes):
    record = {'uid': 'C' + uuid.uuid4().hex, 'ts': timestamp if timestamp is not None else time.time() - .1,
              'id.orig_h': '10.0.3.99', 'id.resp_h': '10.0.2.1',
              'id.resp_p': port, 'proto': 'tcp', 'conn_state': 'S0'}
    return json.dumps({**record, **changes}) + '\n'


@pytest.mark.asyncio
@pytest.mark.parametrize('sensor', ['zeek', 'suricata'])
async def test_missing_sensor_file_fails_at_startup_instead_of_silent_wait(tmp_path, sensor):
    missing = str(tmp_path / 'missing.log')
    stream = ZeekParser(missing).tail() if sensor == 'zeek' else SuricataParser(missing).tail_alerts()
    with pytest.raises(FileNotFoundError):
        await asyncio.wait_for(anext(stream), timeout=.2)


def test_partial_utf8_record_is_emitted_once_after_newline(tmp_path):
    path = tmp_path / 'conn.log'
    path.write_bytes(b'')
    reader = SensorLogStream(path)
    try:
        encoded = 'سجل\n'.encode()
        with path.open('ab') as producer:
            producer.write(encoded[:3])
        assert reader.poll() == []
        with path.open('ab') as producer:
            producer.write(encoded[3:])
        assert reader.poll() == ['سجل\n']
        assert reader.poll() == []
    finally:
        reader.close()


def test_tail_start_ignores_existing_partial_record(tmp_path):
    path = tmp_path / 'conn.log'
    path.write_bytes(b'old\nincomplete')
    reader = SensorLogStream(path)
    try:
        with path.open('ab') as producer:
            producer.write(b' tail\nnew\n')
        assert reader.poll() == ['new\n']
    finally:
        reader.close()


def test_copytruncate_regrowth_is_detected_even_when_file_is_larger(tmp_path):
    path = tmp_path / 'conn.log'
    path.write_bytes(b'old\n')
    reader = SensorLogStream(path, 'beginning')
    try:
        assert reader.poll() == ['old\n']
        path.write_bytes(b'replacement record\n')
        assert reader.poll() == ['replacement record\n']
    finally:
        reader.close()


def test_rotated_log_is_drained_before_following_replacement(tmp_path):
    path = tmp_path / 'conn.log'
    path.write_bytes(b'old\n' * (MAX_BATCH_LINES + 1))
    reader = SensorLogStream(path, 'beginning')
    try:
        assert len(reader.poll()) == MAX_BATCH_LINES
        if os.name == 'nt':
            # CRT read handles prevent rename on Windows; the sensor target is Linux.
            with pytest.raises(PermissionError):
                path.rename(tmp_path / 'conn.old')
            assert reader.poll() == ['old\n']
        else:
            path.rename(tmp_path / 'conn.old')
            assert reader.poll() == ['old\n']
            assert reader.waiting_for_replacement
            path.write_bytes(b'new\n')
            assert reader.poll() == []
            assert reader.poll() == ['new\n']
        assert reader.poll() == []
    finally:
        reader.close()


@pytest.mark.parametrize('length', [MAX_LINE_BYTES, MAX_LINE_BYTES + 1])
def test_sensor_record_byte_limit_rejects_oversized_lines(tmp_path, length):
    path = tmp_path / 'conn.log'
    path.write_bytes(b'x' * (length - 1) + b'\n')
    reader = SensorLogStream(path, 'beginning')
    try:
        if length == MAX_LINE_BYTES:
            assert len(reader.poll()[0].encode()) == length
        else:
            with pytest.raises(ValueError, match='65536'):
                reader.poll()
    finally:
        reader.close()


@pytest.mark.asyncio
@pytest.mark.parametrize('sensor', ['zeek', 'suricata'])
@pytest.mark.parametrize('exit_method', ['close', 'cancel'])
async def test_sensor_follow_releases_file_on_close_or_cancellation(tmp_path, sensor, exit_method):
    path = tmp_path / 'sensor.log'
    path.write_text('')
    stream = ZeekParser(str(path)).tail() if sensor == 'zeek' else SuricataParser(str(path)).tail_alerts()
    pending = asyncio.create_task(anext(stream))
    await asyncio.sleep(0)
    if exit_method == 'close':
        with path.open('a') as producer:
            producer.write(scan_line(80) if sensor == 'zeek' else json.dumps({'event_type': 'alert', 'src_ip': '10.0.3.99'}) + '\n')
        observed = await asyncio.wait_for(pending, timeout=2)
        assert observed.src_ip == '10.0.3.99'
        await stream.aclose()
    else:
        pending.cancel()
        with pytest.raises(asyncio.CancelledError):
            await pending
    # Replacing the file also proves the descriptor was closed on Windows.
    path.unlink()
    path.write_text('replacement\n')


@pytest.mark.asyncio
async def test_appended_scan_generates_one_observation_audit_without_manual_threat(tmp_path):
    path = tmp_path / 'conn.log'
    path.write_text('')
    runner = ObservationRunner(path, tmp_path / 'audit.db')
    try:
        assert await runner.tick() == []
        with path.open('a') as producer:
            producer.writelines(scan_line(port) for port in range(1, 51))
        decisions = await runner.tick()
        assert len(decisions) == 1
        assert await runner.tick() == []
        stored = runner.orchestrator.audit_store.query(AuditQuery())
        assert len(stored) == 1
        audit = stored[0]
        assert audit.trigger.target_ips == ['10.0.2.1']
        assert audit.trigger.evidence.zeek_connections == 50
        assert audit.trigger.evidence.openflow_packet_ins == 0
        assert audit.proposal.intent.source == 'rule_based'
        assert audit.verification.status.value == 'approved'
        assert audit.execution_mode == 'observation'
        assert audit.enforcement is None and audit.recon_invalidated is None
        assert 'Observation only' in audit.human_readable_summary
    finally:
        runner.close()


@pytest.mark.asyncio
async def test_invalid_stale_future_and_out_of_model_rows_cannot_influence_detection(tmp_path):
    path = tmp_path / 'conn.log'
    incomplete = json.loads(scan_line(80))
    incomplete.pop('proto')
    path.write_text('garbage\n' + scan_line(80, time.time() + 3600)
                    + scan_line(80, time.time() - 3600)
                    + scan_line(80, **{'id.orig_h': '203.0.113.9'})
                    + scan_line(65536) + scan_line(80, float('nan')) + json.dumps(incomplete) + '\n')
    runner = ObservationRunner(path, tmp_path / 'audit.db', 'beginning')
    try:
        assert await runner.tick() == []
        assert runner.stats['rejected'] == 7
        assert runner.orchestrator.rda.buffer_size == 0
    finally:
        runner.close()


@pytest.mark.asyncio
async def test_stopping_observer_interrupts_poll_wait_without_pending_tasks(tmp_path):
    path = tmp_path / 'conn.log'
    path.write_text('')
    runner = ObservationRunner(path, tmp_path / 'audit.db')
    stop = asyncio.Event()
    task = asyncio.create_task(runner.run(stop, 60))
    await asyncio.sleep(0)
    stop.set()
    try:
        await asyncio.wait_for(task, timeout=1)
    finally:
        runner.close()


@pytest.mark.parametrize('alias_kind', ['same_path', 'hard_link'])
def test_audit_database_cannot_replace_sensor_input(tmp_path, alias_kind):
    path = tmp_path / 'conn.log'
    path.write_text('evidence\n')
    destination = path
    if alias_kind == 'hard_link':
        destination = tmp_path / 'audit.db'
        os.link(path, destination)
    with pytest.raises(ValueError, match='sensor input'):
        ObservationRunner(path, destination)
    assert path.read_text() == 'evidence\n'


def test_nonregular_sensor_input_is_rejected_before_reading(tmp_path):
    source = tmp_path
    if os.name != 'nt':
        source = tmp_path / 'pipe'
        os.mkfifo(source)
    with pytest.raises((OSError, ValueError)):
        SensorLogStream(source)
