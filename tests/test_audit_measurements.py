"""Pipeline estimates and historical defaults cannot become measured outcomes."""
import json
import sqlite3
from types import SimpleNamespace

import pytest

from agents.aea.audit_store import CREATE_TABLE_SQL, AuditStore
from agents.aea.schemas import AuditQuery, AuditRecord, MitreMapping
from agents.msa.compiler import MutationCompiler
from agents.msa.schemas import MutationIntent, StrategyType
from agents.orchestrator import Orchestrator
from topology.model import DEFAULT_MODEL


def _audit(threat_event, **observations):
    return AuditRecord(
        trigger=threat_event,
        mitre_mapping=MitreMapping(
            technique_id='T1046', technique_name='Network Service Discovery', tactic='Discovery'),
        **observations,
    )


@pytest.mark.asyncio
async def test_pipeline_estimate_and_clock_jump_do_not_fabricate_observations(tmp_path, threat_event, monkeypatch):
    wall_clock = [10000]

    async def propose(threat, _context):
        proposal = MutationCompiler(DEFAULT_MODEL).compile(MutationIntent(
            strategy_type=StrategyType.DECOY_REDIRECT, attacker_ip=threat.source_ip,
            target_ips=threat.target_ips, justification='Measurement regression'), threat.event_id)
        proposal.estimated_impact.affected_sessions = 7
        wall_clock[0] = 1
        return proposal

    # The start, audit boundary and completion log each observe this clock.
    ticks = iter([50, 50.125, 50.130])
    monkeypatch.setattr('agents.orchestrator.time', SimpleNamespace(
        time=lambda: wall_clock[0], monotonic=lambda: next(ticks)))
    orchestrator = Orchestrator(audit_db_path=str(tmp_path / 'audit.db'), msa_callback=propose)
    try:
        record = await orchestrator.handle_threat(threat_event)
        saved = orchestrator.audit_store.query(AuditQuery())[0]
        assert saved == record
        assert record.sessions_disrupted is None and record.recon_invalidated is None
        assert record.estimated_sessions_affected == 7
        assert record.total_response_latency_ms == 125
        assert record.measurement_version == 1
    finally:
        orchestrator.close()


@pytest.mark.parametrize('outcomes,expected_rate', [((True, False), 50), ((False,), 0), ((True,), 100)])
def test_legacy_rows_stay_unchanged_and_outside_measured_statistics(tmp_path, threat_event, outcomes, expected_rate):
    database = tmp_path / 'audit.db'
    legacy = _audit(threat_event).model_dump(mode='json')
    for name in ('measurement_version', 'estimated_sessions_affected', 'impact_evidence_ref'):
        legacy.pop(name, None)
    legacy.update(sessions_disrupted=9, recon_invalidated=False, total_response_latency_ms=999)
    original = json.dumps(legacy)
    # Reproduce the pre-measurement schema, including historical scalar defaults.
    schema = CREATE_TABLE_SQL.replace('    measurement_version INTEGER,\n', '')
    with sqlite3.connect(database) as connection:
        connection.executescript(schema)
        connection.execute('INSERT INTO audit_records (cycle_id,timestamp,response_latency_ms,'
                           'recon_invalidated,full_record) VALUES (?,?,?,?,?)',
                           (legacy['cycle_id'], legacy['timestamp'], 999, 0, original))
    store = AuditStore(str(database))
    try:
        store.store(_audit(threat_event, measurement_version=1))
        for outcome in outcomes:
            store.store(_audit(threat_event, measurement_version=1,
                               recon_invalidated=outcome, total_response_latency_ms=0,
                               impact_evidence_ref='experiment/probes.json'))
        stats = store.get_stats()
        assert stats['recon_invalidation_rate'] == expected_rate
        assert stats['avg_response_latency_ms'] == 0
        assert stats['measurement_counts'] == {
            'legacy_records': 1, 'latency': len(outcomes), 'sessions': 0, 'recon': len(outcomes),
        }
        legacy_record = next(row for row in store.query(AuditQuery()) if row.cycle_id == legacy['cycle_id'])
        assert legacy_record.measurement_version is None and legacy_record.sessions_disrupted == 9
    finally:
        store.close()
    with sqlite3.connect(database) as connection:
        assert connection.execute('SELECT full_record FROM audit_records WHERE cycle_id=?',
                                  (legacy['cycle_id'],)).fetchone()[0] == original


def test_unmeasured_audit_statistics_are_unknown(tmp_path, threat_event):
    store = AuditStore(str(tmp_path / 'audit.db'))
    try:
        store.store(_audit(threat_event, measurement_version=1))
        stats = store.get_stats()
        assert stats['avg_response_latency_ms'] is None
        assert stats['recon_invalidation_rate'] is None
    finally:
        store.close()


@pytest.mark.parametrize('observation', [{'sessions_disrupted': 0}, {'recon_invalidated': False}])
def test_measured_impact_without_evidence_cannot_enter_audit(tmp_path, threat_event, observation):
    store = AuditStore(str(tmp_path / 'audit.db'))
    try:
        record = _audit(threat_event, measurement_version=1).model_copy(update=observation)
        with pytest.raises(ValueError, match='impact_evidence_ref'):
            store.store(record)
        assert store.get_stats()['total_records'] == 0
    finally:
        store.close()
