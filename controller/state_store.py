"""Private single-writer SQLite state; commits precede switch side effects."""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import stat
import time
from pathlib import Path

MAX_STATE_BYTES = 8 * 1024 * 1024


class ControllerStateStore:
    def __init__(self, path: Path):
        path = path.absolute()
        path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        self.validate_path(path.parent)
        for database in (path, Path(str(path) + '.lock.sqlite')):
            for suffix in ('', '-journal', '-wal', '-shm'):
                self.validate_path(Path(str(database) + suffix))
        self.lease = sqlite3.connect(str(path) + '.lock.sqlite', timeout=0)
        try:
            self.lease.execute('BEGIN EXCLUSIVE')
            self.connection = sqlite3.connect(path)
            self.connection.execute('PRAGMA synchronous=FULL')
            self.connection.executescript('''
                CREATE TABLE IF NOT EXISTS controller_state (singleton INTEGER PRIMARY KEY CHECK(singleton=1), body TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS controller_events (
                    sequence INTEGER PRIMARY KEY, timestamp REAL NOT NULL, phase TEXT NOT NULL,
                    version INTEGER NOT NULL, state_sha256 TEXT NOT NULL);
            ''')
        except (sqlite3.Error, OSError):
            self.lease.close()
            if hasattr(self, 'connection'):
                self.connection.close()
            raise

    @staticmethod
    def validate_path(path: Path) -> None:
        if path.is_symlink():
            raise ValueError('Controller storage cannot use symbolic links')
        if not path.exists():
            return
        metadata = path.stat()
        if not (stat.S_ISREG(metadata.st_mode) or stat.S_ISDIR(metadata.st_mode)):
            raise ValueError('Controller storage must use regular files/directories')
        if os.name != 'nt' and (metadata.st_uid not in (0, os.geteuid()) or metadata.st_mode & 0o022):
            raise PermissionError('Controller storage requires a trusted owner and no group/world write access')

    def load(self) -> dict | None:
        row = self.connection.execute('SELECT body FROM controller_state WHERE singleton=1').fetchone()
        if row is None:
            return None
        if len(row[0].encode()) > MAX_STATE_BYTES:
            raise ValueError('Controller journal state exceeds capacity')
        latest = self.connection.execute('SELECT state_sha256 FROM controller_events ORDER BY sequence DESC LIMIT 1').fetchone()
        if latest is None or hashlib.sha256(row[0].encode()).hexdigest() != latest[0]:
            raise ValueError('Controller state checksum differs from the committed journal event')
        return json.loads(row[0])

    def save(self, document: dict, phase: str) -> None:
        body = json.dumps(document, sort_keys=True, separators=(',', ':'), allow_nan=False)
        if len(body.encode()) > MAX_STATE_BYTES:
            raise ValueError('Controller journal state exceeds capacity')
        with self.connection:
            self.connection.execute('INSERT OR REPLACE INTO controller_state VALUES (1,?)', (body,))
            self.connection.execute('INSERT INTO controller_events (timestamp,phase,version,state_sha256) VALUES (?,?,?,?)',
                                    (time.time(), phase, document['version'], hashlib.sha256(body.encode()).hexdigest()))

    def close(self) -> None:
        self.connection.close()
        self.lease.close()
