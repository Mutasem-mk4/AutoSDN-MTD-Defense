"""Tests for the Audit & Explainability Agent."""
from agents.aea.agent import AuditExplainabilityAgent
from agents.aea.schemas import AuditQuery, AuditRecord, MitreMapping


def test_aea_record_and_query(tmp_path, threat_event):
    aea = AuditExplainabilityAgent(audit_db_path=str(tmp_path / 'test_audit.db'))
    try:
        record = AuditRecord(
            cycle_id='test-cycle-001', trigger=threat_event,
            mitre_mapping=MitreMapping(
                technique_id='T1046', technique_name='Network Service Discovery', tactic='Discovery',
            ),
            human_readable_summary='Test audit summary',
        )
        aea.record(record)
        records = aea.query(AuditQuery(source_ip=threat_event.source_ip))

        assert len(records) == 1
        assert records[0].cycle_id == 'test-cycle-001'
        assert records[0].trigger == threat_event
        assert records[0].mitre_mapping == record.mitre_mapping
        assert aea.get_stats()['total_records'] == 1
    finally:
        aea.close()
