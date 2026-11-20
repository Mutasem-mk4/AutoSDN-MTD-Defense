"""Suricata EVE JSON Parser.

Tails Suricata eve.json for NIDS alerts.
"""
from __future__ import annotations

import json
import logging
from collections.abc import AsyncGenerator
from contextlib import aclosing
from pathlib import Path

from telemetry.log_stream import tail_lines

LOG = logging.getLogger(__name__)


class SuricataAlert(dict):
    """Dict wrapper for typing representing a Suricata NIDS alert."""

    @property
    def src_ip(self) -> str:
        return str(self.get('src_ip', ''))

    @property
    def dest_ip(self) -> str:
        return str(self.get('dest_ip', ''))

    @property
    def dest_port(self) -> int:
        return int(self.get('dest_port', 0))

    @property
    def signature(self) -> str:
        alert = self.get('alert', {})
        if isinstance(alert, dict):
            return str(alert.get('signature', ''))
        return ''

    @property
    def severity(self) -> int:
        alert = self.get('alert', {})
        if isinstance(alert, dict):
            return int(alert.get('severity', 3))
        return 3


class SuricataParser:
    """Tails Suricata eve.json log file and yields parsed alert events."""

    def __init__(self, log_path: str = '/var/log/suricata/eve.json'):
        self.log_path = Path(log_path)

    def parse_line(self, line: str) -> SuricataAlert | None:
        """Parse a single JSON line into a SuricataAlert if event_type is alert."""
        line_clean = line.strip()
        if not line_clean:
            return None
        try:
            data = json.loads(line_clean)
            if isinstance(data, dict) and data.get('event_type') == 'alert':
                return SuricataAlert(data)
        except (json.JSONDecodeError, TypeError, ValueError, RecursionError) as e:
            LOG.debug(f"Failed to parse Suricata alert line: {e}")
        return None

    async def tail_alerts(self) -> AsyncGenerator[SuricataAlert, None]:
        """Follow appended alerts without an optional dependency or mock fallback."""
        async with aclosing(tail_lines(self.log_path)) as lines:
            async for line in lines:
                alert = self.parse_line(line)
                if alert is not None:
                    yield alert
