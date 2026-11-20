"""Bounded local sensor-file reads, shared by Zeek and Suricata.

The caller owns the log directory and its producer. Unix ownership/write-mode
checks do not authenticate packet addresses or establish Windows ACL security.
"""
from __future__ import annotations

import asyncio
import logging
import os
import stat
from pathlib import Path
from typing import Literal

LOG = logging.getLogger(__name__)
MAX_LINE_BYTES = 65536
MAX_BATCH_LINES = 256


def validate_sensor_file(metadata):
    if not stat.S_ISREG(metadata.st_mode):
        raise ValueError('Sensor input must be a regular local file')
    if os.name != 'nt' and (metadata.st_uid not in (0, os.geteuid()) or metadata.st_mode & 0o022):
        raise PermissionError('Sensor file must have a trusted owner and no group/world write permission')


def open_sensor_file(path: Path):
    if path.is_symlink():
        raise ValueError('Sensor input cannot be a symbolic link')
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
    descriptor = os.open(path, flags | getattr(os, 'O_BINARY', 0))
    try:
        validate_sensor_file(os.fstat(descriptor))
    except (ValueError, PermissionError):
        os.close(descriptor)
        raise
    return os.fdopen(descriptor, 'rb', buffering=0)


class SensorLogStream:
    def __init__(self, path: str | Path, start: Literal['beginning', 'end'] = 'end'):
        if start not in ('beginning', 'end'):
            raise ValueError('Unknown sensor start position')
        self.path = Path(path).absolute()
        self.stream = self._open()
        self.waiting_for_replacement = False
        self.anchor = b''
        self.skip_fragment = False
        if start == 'end':
            self.stream.seek(0, os.SEEK_END)
            self._remember_anchor()
            self.skip_fragment = bool(self.anchor and not self.anchor.endswith(b'\n'))

    @staticmethod
    def _validate_source(metadata):
        validate_sensor_file(metadata)

    def _open(self):
        return open_sensor_file(self.path)

    def _remember_anchor(self):
        offset = self.stream.tell()
        self.stream.seek(max(0, offset - 64))
        self.anchor = self.stream.read(min(offset, 64))
        self.stream.seek(offset)

    def _detect_truncation(self, metadata):
        offset = self.stream.tell()
        self.stream.seek(max(0, offset - len(self.anchor)))
        matches = self.stream.read(len(self.anchor)) == self.anchor
        self.stream.seek(offset)
        if metadata.st_size < offset or not matches:
            self.stream.seek(0)
            self.skip_fragment = False

    def poll(self) -> list[str]:
        metadata = os.fstat(self.stream.fileno())
        self._validate_source(metadata)
        self._detect_truncation(metadata)
        lines, eof = self._read_batch()
        self._remember_anchor()
        if eof:
            self._follow_rotation(metadata)
        return lines

    def _read_batch(self) -> tuple[list[str], bool]:
        offset = self.stream.tell()
        raw = self.stream.read(MAX_LINE_BYTES + 1)
        fragments = raw.split(b'\n')
        if len(fragments) == 1 and len(raw) > MAX_LINE_BYTES:
            raise ValueError('Sensor record exceeds 65536 bytes')
        lines, consumed = [], 0
        for fragment in fragments[:-1][:MAX_BATCH_LINES]:
            if len(fragment) + 1 > MAX_LINE_BYTES:
                raise ValueError('Sensor record exceeds 65536 bytes')
            consumed += len(fragment) + 1
            if self.skip_fragment:
                self.skip_fragment = False
                continue
            lines.append((fragment + b'\n').decode('utf-8'))
        self.stream.seek(offset + consumed)
        return lines, len(raw) <= MAX_LINE_BYTES and len(fragments) - 1 <= MAX_BATCH_LINES

    def _follow_rotation(self, previous):
        try:
            replacement = self.path.stat(follow_symlinks=False)
        except FileNotFoundError:
            if not self.waiting_for_replacement:
                LOG.warning('Sensor path absent after rotation; retaining old descriptor: %s', self.path)
            self.waiting_for_replacement = True
            return
        self._validate_source(replacement)
        self.waiting_for_replacement = False
        if (previous.st_dev, previous.st_ino) == (replacement.st_dev, replacement.st_ino):
            return
        if self.stream.tell() != os.fstat(self.stream.fileno()).st_size:
            raise ValueError('Rotated sensor file ends with an incomplete record')
        following = self._open()
        self.stream.close()
        self.stream = following
        self.anchor = b''
        self.skip_fragment = False

    def close(self):
        self.stream.close()


async def tail_lines(path: Path):
    reader = SensorLogStream(path)
    try:
        while True:
            for line in reader.poll():
                yield line
            await asyncio.sleep(.1)
    finally:
        reader.close()
