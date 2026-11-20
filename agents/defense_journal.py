"""Single-writer, write-before-effect journal for the bounded local defense runner.

The lock survives neither process death nor restart; the transaction history does.
Recovery still requires the same live controller epoch and observed switch state.
"""
from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path

from agents.aea.schemas import AuditRecord
from agents.rda.schemas import ThreatEvent
from controller.state_store import ControllerStateStore


def threat_key(threat: ThreatEvent) -> str:
    return json.dumps([threat.source_ip, threat.threat_type.value, sorted(threat.target_ips)])


class DefenseJournal:
    @staticmethod
    def storage_paths(path: Path) -> list[Path]:
        return [Path(str(database) + suffix) for database in (path, Path(str(path) + '.lock.sqlite'))
                for suffix in ('', '-journal', '-wal', '-shm')]

    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        ControllerStateStore.validate_path(path.parent)
        for storage in self.storage_paths(path):
            ControllerStateStore.validate_path(storage)
        self._lease = sqlite3.connect(str(path) + '.lock.sqlite', timeout=0)
        try:
            self._lease.execute('BEGIN EXCLUSIVE')
            self.connection = sqlite3.connect(path)
            self.connection.row_factory = sqlite3.Row
            self.connection.execute('PRAGMA synchronous=FULL')
            self.connection.executescript('''
                CREATE TABLE IF NOT EXISTS defense_requests (
                    proposal_id TEXT PRIMARY KEY, cycle_id TEXT UNIQUE NOT NULL,
                    threat_key TEXT NOT NULL, suppress_until REAL NOT NULL, body TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS defense_events (
                    sequence INTEGER PRIMARY KEY, proposal_id TEXT NOT NULL,
                    timestamp REAL NOT NULL, phase TEXT NOT NULL, body TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS defense_audits (
                    cycle_id TEXT PRIMARY KEY, threat_key TEXT NOT NULL,
                    suppress_until REAL NOT NULL, body TEXT NOT NULL);
            ''')
        except (sqlite3.Error, OSError):
            self._lease.close()
            if hasattr(self, 'connection'):
                self.connection.close()
            raise

    def prepare(self, request: dict) -> None:
        proposal, threat = request['proposal'], ThreatEvent.model_validate(request['threat'])
        if len(self.requests()) >= 1024:
            raise ValueError('Defense journal capacity reached; archive/reconciliation required')
        with self.connection:
            self.connection.execute('INSERT INTO defense_requests VALUES (?,?,?,?,?)', (
                proposal['proposal_id'], threat.event_id, threat_key(threat),
                time.time() + threat.observation_window_sec, json.dumps(request)))
            self._append(proposal['proposal_id'], 'requested', request['snapshot'])

    def _append(self, proposal_id: str, phase: str, document: dict) -> None:
        self.connection.execute('INSERT INTO defense_events (proposal_id,timestamp,phase,body) VALUES (?,?,?,?)',
                                (proposal_id, time.time(), phase, json.dumps(document)))

    def event(self, proposal_id: str, phase: str, document: dict) -> None:
        with self.connection:
            self._append(proposal_id, phase, document)

    def last_phase(self, proposal_id: str) -> str:
        return self.connection.execute(
            'SELECT phase FROM defense_events WHERE proposal_id=? ORDER BY sequence DESC LIMIT 1',
            (proposal_id,)).fetchone()['phase']

    def requests(self) -> list[dict]:
        return [json.loads(row['body']) for row in self.connection.execute('SELECT body FROM defense_requests')]

    def cooling(self, threat: ThreatEvent) -> bool:
        for table in ('defense_requests', 'defense_audits'):
            row = self.connection.execute(f'SELECT 1 FROM {table} WHERE threat_key=? AND suppress_until>? LIMIT 1',
                                          (threat_key(threat), time.time())).fetchone()
            if row is not None:
                return True
        return False

    def audit(self, record: AuditRecord) -> None:
        with self.connection:
            self.connection.execute('INSERT INTO defense_audits VALUES (?,?,?,?)', (
                record.cycle_id, threat_key(record.trigger),
                time.time() + record.trigger.observation_window_sec, record.model_dump_json()))

    def has_audit(self, cycle_id: str) -> bool:
        return self.connection.execute('SELECT 1 FROM defense_audits WHERE cycle_id=?', (cycle_id,)).fetchone() is not None

    def saved_pipeline_audit(self, cycle_id: str) -> AuditRecord | None:
        exists = self.connection.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='audit_records'").fetchone()
        if not exists:
            return None
        row = self.connection.execute('SELECT full_record FROM audit_records WHERE cycle_id=?', (cycle_id,)).fetchone()
        return AuditRecord.model_validate_json(row['full_record']) if row else None

    def close(self) -> None:
        self.connection.close()
        self._lease.close()
