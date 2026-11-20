"""Zeek Log Parser.

Tails and parses Zeek connection logs (conn.log) into TelemetryRecords.
"""
from __future__ import annotations

import json
import logging
from collections.abc import AsyncGenerator
from contextlib import aclosing
from pathlib import Path

from agents.rda.features import TelemetryRecord
from telemetry.log_stream import tail_lines

LOG = logging.getLogger(__name__)


class ZeekParser:
    """Parser for Zeek connection logs (conn.log)."""

    def __init__(self, log_path: str = '/var/log/zeek/conn.log'):
        self.log_path = Path(log_path)

    async def tail(self) -> AsyncGenerator[TelemetryRecord, None]:
        """Follow complete appended records; missing/unsafe sources fail visibly."""
        async with aclosing(tail_lines(self.log_path)) as lines:
            async for line in lines:
                record = self.parse_line(line)
                if record is not None:
                    yield record

    def _parse_line(self, line: str) -> TelemetryRecord | None:
        return self.parse_line(line)

    def parse_line(self, line: str) -> TelemetryRecord | None:
        """Parse a single line of Zeek conn.log (JSON or TSV)."""
        line_clean = line.strip()
        if not line_clean:
            return None
        try:
            # Try JSON parsing first (if EVE/JSON mode is enabled for Zeek)
            if line_clean.startswith('{'):
                data = json.loads(line_clean)
                required = {'ts', 'id.orig_h', 'id.resp_h', 'id.resp_p', 'proto', 'conn_state'}
                if not isinstance(data, dict) or not required.issubset(data):
                    return None
                conn_state = str(data.get('conn_state', ''))
                return TelemetryRecord(
                    timestamp=float(data.get('ts', 0.0)),
                    src_ip=str(data.get('id.orig_h', '')),
                    dst_ip=str(data.get('id.resp_h', '')),
                    dst_port=int(data.get('id.resp_p', 0)),
                    protocol=str(data.get('proto', 'tcp')),
                    flags=conn_state,
                    success=conn_state in ['SF', 'S1', 'S2', 'S3'],
                    source='zeek',
                    syn_without_ack=self._syn_evidence(
                        str(data.get('proto', 'tcp')), conn_state, str(data.get('history', '')),
                    ),
                )
            # TSV parsing fallback
            elif not line_clean.startswith('#'):
                parts = line_clean.split('\t')
                if len(parts) > 11:
                    conn_state = parts[11]
                    proto = parts[6] if len(parts) > 6 else 'tcp'
                    return TelemetryRecord(
                        timestamp=float(parts[0]),
                        src_ip=parts[2],
                        dst_ip=parts[4],
                        dst_port=int(parts[5]),
                        protocol=proto,
                        flags=conn_state,
                        success=conn_state in ['SF', 'S1', 'S2', 'S3'],
                        source='zeek',
                        syn_without_ack=self._syn_evidence(proto, conn_state, parts[15] if len(parts) > 15 else ''),
                    )
        except (ValueError, TypeError, IndexError, json.JSONDecodeError, RecursionError) as e:
            LOG.debug(f"Failed to parse Zeek log line: {e}")
        return None

    @staticmethod
    def _syn_evidence(protocol: str, state: str, history: str) -> bool | None:
        """Zeek history distinguishes originator SYN (S) from responder SYN+ACK (h)."""
        if protocol != 'tcp':
            return False
        if history and history != '-':
            return 'S' in history and 'h' not in history
        if state in {'S0', 'REJ', 'RSTOS0', 'SH'}:
            return True
        if state in {'SF', 'S1', 'S2', 'S3', 'RSTO'}:
            return False
        return None
