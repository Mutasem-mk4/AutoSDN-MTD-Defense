"""Tentative bounded reads; only an inbox commit advances the durable position.

Rotation contract: retain the previous generation at <source>.1 until drained.
Copytruncate, missing generations and changed acknowledged prefixes fail closed.
"""
from __future__ import annotations

import hashlib
import os
import uuid
from dataclasses import dataclass
from pathlib import Path

from telemetry.log_stream import (
    MAX_BATCH_LINES,
    MAX_LINE_BYTES,
    open_sensor_file,
    validate_sensor_file,
)

MAX_FILE_BYTES = 64 * 1024 * 1024


def file_identity(metadata):
    return [str(metadata.st_dev), str(metadata.st_ino)]


@dataclass
class SensorBatch:
    before: dict
    after: dict
    lines: list[bytes]


class DurableLogStream:
    def __init__(self, path: Path, saved: dict | None):
        self.path = path.absolute()
        self.archive = Path(str(self.path) + '.1')
        parent = self.path.parent.stat()
        if os.name != 'nt' and (parent.st_uid not in (0, os.geteuid()) or parent.st_mode & 0o022):
            raise PermissionError('Durable sensor directory must have trusted ownership and write permissions')
        if saved is not None and saved['path'] != str(self.path):
            raise ValueError('Sensor path differs from the durable source binding')
        self.pending_stream = None
        self.pending = None
        self.stream = self._locate(saved)
        try:
            self.cursor = saved or self._fresh()
            self._prefix(self.cursor)
        except (OSError, ValueError, KeyError, TypeError):
            self.stream.close()
            raise

    def _locate(self, saved):
        for candidate in (self.path, self.archive) if saved else (self.path,):
            try:
                stream = open_sensor_file(candidate)
            except FileNotFoundError:
                continue
            if saved is None or file_identity(os.fstat(stream.fileno())) == saved['identity']:
                return stream
            stream.close()
        raise ValueError('Saved sensor generation is missing; refusing to skip unread input')

    def _fresh(self):
        metadata = os.fstat(self.stream.fileno())
        offset = metadata.st_size
        self.stream.seek(max(0, offset - 1))
        fragment = bool(offset and self.stream.read(1) != b'\n')
        return {'path': str(self.path), 'source_id': str(uuid.uuid4()), 'identity': file_identity(metadata),
                'offset': offset, 'digest': self._digest(offset), 'skip_fragment': fragment}

    def _digest(self, offset):
        if type(offset) is not int or not 0 <= offset <= MAX_FILE_BYTES:
            raise ValueError('Durable sensor file exceeds the 64 MiB position bound')
        self.stream.seek(0)
        digest, remaining = hashlib.sha256(), offset
        while remaining:
            raw = self.stream.read(min(65536, remaining))
            if not raw:
                raise ValueError('Saved sensor prefix was truncated')
            digest.update(raw)
            remaining -= len(raw)
        return digest.hexdigest()

    def _prefix(self, cursor):
        metadata = os.fstat(self.stream.fileno())
        validate_sensor_file(metadata)
        if metadata.st_size > MAX_FILE_BYTES or self._digest(cursor['offset']) != cursor['digest']:
            raise ValueError('Acknowledged sensor prefix changed or file capacity exceeded')

    def poll(self) -> SensorBatch | None:
        if self.pending is not None:
            raise ValueError('Sensor batch must commit before another read')
        self._retained()
        self._prefix(self.cursor)
        raw = self.stream.read(MAX_LINE_BYTES + 1)
        fragments = raw.split(b'\n')
        if len(fragments) == 1 and len(raw) > MAX_LINE_BYTES:
            raise ValueError('Sensor record exceeds 65536 bytes')
        lines = [fragment + b'\n' for fragment in fragments[:-1][:MAX_BATCH_LINES]]
        if any(len(line) > MAX_LINE_BYTES for line in lines):
            raise ValueError('Sensor record exceeds 65536 bytes')
        if lines:
            offset = self.cursor['offset'] + sum(map(len, lines))
            after = dict(self.cursor, offset=offset, digest=self._digest(offset), skip_fragment=False)
            self.pending = SensorBatch(dict(self.cursor), after, lines)
        elif raw:
            if not self.path.exists() or file_identity(self.path.stat()) != self.cursor['identity']:
                raise ValueError('Rotated sensor generation ends with an incomplete record')
            self.stream.seek(self.cursor['offset'])
        else:
            self.pending = self._rotation()
        return self.pending

    def _retained(self):
        for candidate in (self.path, self.archive):
            if candidate.exists() and not candidate.is_symlink() and file_identity(candidate.stat()) == self.cursor['identity']:
                return
        raise ValueError('Current sensor generation was removed without retained rotation')

    def _rotation(self):
        try:
            current = self.path.stat(follow_symlinks=False)
        except FileNotFoundError:
            return None
        if file_identity(current) == self.cursor['identity']:
            return None
        if (not self.archive.exists() or self.archive.is_symlink()
                or file_identity(self.archive.stat()) != self.cursor['identity']):
            raise ValueError('Rotation must retain the previous generation at <source>.1')
        self.pending_stream = open_sensor_file(self.path)
        after = dict(self.cursor, identity=file_identity(os.fstat(self.pending_stream.fileno())),
                     offset=0, digest=hashlib.sha256(b'').hexdigest(), skip_fragment=False)
        return SensorBatch(dict(self.cursor), after, [])

    def accept(self, cursor):
        if self.pending is None or cursor != self.pending.after:
            raise ValueError('Committed cursor does not match the tentative read')
        if self.pending_stream is not None:
            self.stream.close()
            self.stream, self.pending_stream = self.pending_stream, None
        self.cursor, self.pending = dict(cursor), None

    def close(self):
        self.stream.close()
        if self.pending_stream is not None:
            self.pending_stream.close()
