"""AEA Audit Storage — SQLite backend for the audit trail."""
from __future__ import annotations

import logging
import sqlite3
from pathlib import Path
from typing import Any

from agents.aea.schemas import AuditQuery, AuditRecord

LOG = logging.getLogger(__name__)

CREATE_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS audit_records (
    cycle_id TEXT PRIMARY KEY,
    timestamp TEXT NOT NULL,
    threat_type TEXT,
    source_ip TEXT,
    strategy_type TEXT,
    verification_status TEXT,
    confidence REAL,
    response_latency_ms REAL,
    sessions_disrupted INTEGER DEFAULT 0,
    recon_invalidated INTEGER DEFAULT 0,
    measurement_version INTEGER,
    human_readable_summary TEXT,
    full_record TEXT NOT NULL  -- JSON blob of the complete AuditRecord
);

CREATE INDEX IF NOT EXISTS idx_timestamp ON audit_records(timestamp);
CREATE INDEX IF NOT EXISTS idx_threat_type ON audit_records(threat_type);
CREATE INDEX IF NOT EXISTS idx_source_ip ON audit_records(source_ip);
"""


class AuditStore:
    """SQLite-backed audit trail storage."""

    def __init__(self, db_path: str = './data/audit/audit.db'):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn: sqlite3.Connection | None = None
        self._init_db()

    def _init_db(self) -> None:
        """Initialize the database and create tables."""
        self._conn = sqlite3.connect(str(self.db_path))
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(CREATE_TABLE_SQL)
        columns = {row['name'] for row in self._conn.execute('PRAGMA table_info(audit_records)')}
        if 'measurement_version' not in columns:
            # NULL preserves historical rows as unqualified, without rewriting their JSON.
            self._conn.execute('ALTER TABLE audit_records ADD COLUMN measurement_version INTEGER')
        self._conn.commit()
        LOG.info(f'Audit store initialized at {self.db_path}')

    def store(self, record: AuditRecord) -> None:
        """Store an audit record."""
        if self._conn is None:
            raise RuntimeError('Database not initialized')
        record = AuditRecord.model_validate(record.model_dump())

        self._conn.execute(
            """
            INSERT OR REPLACE INTO audit_records
            (cycle_id, timestamp, threat_type, source_ip, strategy_type,
             verification_status, confidence, response_latency_ms,
             sessions_disrupted, recon_invalidated, measurement_version, human_readable_summary,
             full_record)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record.cycle_id,
                record.timestamp.isoformat(),
                record.trigger.threat_type.value if record.trigger else None,
                record.trigger.source_ip if record.trigger else None,
                record.proposal.strategy_type.value if record.proposal else None,
                record.verification.status.value if record.verification else None,
                record.trigger.confidence if record.trigger else None,
                record.total_response_latency_ms,
                record.sessions_disrupted,
                int(record.recon_invalidated) if record.recon_invalidated is not None else None,
                record.measurement_version,
                record.human_readable_summary,
                record.model_dump_json(),
            ),
        )
        self._conn.commit()
        LOG.info(f'Audit record stored: {record.cycle_id}')

    def query(self, query: AuditQuery) -> list[AuditRecord]:
        """Query audit records with filters."""
        if self._conn is None:
            raise RuntimeError('Database not initialized')

        conditions = []
        params: list[Any] = []

        if query.start_time:
            conditions.append('timestamp >= ?')
            params.append(query.start_time.isoformat())
        if query.end_time:
            conditions.append('timestamp <= ?')
            params.append(query.end_time.isoformat())
        if query.threat_type:
            conditions.append('threat_type = ?')
            params.append(query.threat_type)
        if query.strategy_type:
            conditions.append('strategy_type = ?')
            params.append(query.strategy_type)
        if query.status:
            conditions.append('verification_status = ?')
            params.append(query.status)
        if query.source_ip:
            conditions.append('source_ip = ?')
            params.append(query.source_ip)

        where_clause = ' AND '.join(conditions) if conditions else '1=1'
        sql = f"""
            SELECT full_record FROM audit_records
            WHERE {where_clause}
            ORDER BY timestamp DESC
            LIMIT ?
        """
        params.append(query.limit)

        cursor = self._conn.execute(sql, params)
        results = []
        for row in cursor.fetchall():
            try:
                results.append(AuditRecord.model_validate_json(row['full_record']))
            except Exception as e:
                LOG.error(f'Failed to parse audit record: {e}')

        return results

    def get_stats(self) -> dict:
        """Get summary statistics of the audit trail."""
        if self._conn is None:
            raise RuntimeError('Database not initialized')

        stats = {}

        # Total records
        cursor = self._conn.execute('SELECT COUNT(*) as cnt FROM audit_records')
        stats['total_records'] = cursor.fetchone()['cnt']

        # By threat type
        cursor = self._conn.execute(
            'SELECT threat_type, COUNT(*) as cnt FROM audit_records GROUP BY threat_type'
        )
        stats['by_threat_type'] = {row['threat_type']: row['cnt'] for row in cursor.fetchall()}

        # By verification status
        cursor = self._conn.execute(
            'SELECT verification_status, COUNT(*) as cnt FROM audit_records GROUP BY verification_status'
        )
        stats['by_status'] = {row['verification_status']: row['cnt'] for row in cursor.fetchall()}

        # Legacy scalar defaults/estimates are not independent measurements.
        cursor = self._conn.execute(
            'SELECT AVG(response_latency_ms) as avg_lat, COUNT(response_latency_ms) as latency,'
            ' COUNT(sessions_disrupted) as sessions, COUNT(recon_invalidated) as recon,'
            ' AVG(recon_invalidated) as recon_rate FROM audit_records WHERE measurement_version = 1'
        )
        row = cursor.fetchone()
        stats['avg_response_latency_ms'] = round(row['avg_lat'], 1) if row['avg_lat'] is not None else None
        stats['recon_invalidation_rate'] = round(row['recon_rate'] * 100, 1) if row['recon_rate'] is not None else None
        legacy_count = self._conn.execute(
            'SELECT COUNT(*) FROM audit_records WHERE measurement_version IS NULL').fetchone()[0]
        stats['measurement_counts'] = {'legacy_records': legacy_count, 'latency': row['latency'],
                                       'sessions': row['sessions'], 'recon': row['recon']}
        stats['measurement_units'] = {'recon_invalidation_rate': 'percent_measured_audit_cycles',
                                      'avg_response_latency_ms': 'handle_to_audit_build_milliseconds'}

        return stats

    def close(self) -> None:
        """Close the database connection."""
        if self._conn:
            self._conn.close()
            self._conn = None
