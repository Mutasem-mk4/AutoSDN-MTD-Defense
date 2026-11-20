"""Telemetry Aggregator.

Combines Zeek, Suricata, and OpenFlow telemetry streams into a unified queue
for the Reconnaissance Detection Agent (RDA).
"""
from __future__ import annotations
import asyncio
import logging
from typing import Any

from telemetry.zeek_parser import ZeekParser
from telemetry.suricata_parser import SuricataParser
from telemetry.openflow_collector import OpenFlowCollector

LOG = logging.getLogger(__name__)


class TelemetryAggregator:
    """Aggregates telemetry streams from multiple sources into a unified queue."""

    def __init__(self, config: dict[str, Any] | None = None):
        cfg = config or {}
        self.zeek = ZeekParser(cfg.get('zeek_log_path', 'zeek_conn.log'))
        self.suricata = SuricataParser(cfg.get('suricata_log_path', 'eve.json'))
        self.of_collector = OpenFlowCollector(cfg.get('ryu_url', 'http://localhost:8080'))

        self.unified_queue: asyncio.Queue[tuple[str, Any]] = asyncio.Queue()
        self._tasks: list[asyncio.Task] = []

    async def start(self) -> None:
        """Start the aggregation tasks."""
        self._tasks.append(asyncio.create_task(self._process_zeek()))
        self._tasks.append(asyncio.create_task(self._process_suricata()))
        LOG.info("Telemetry aggregator started")

    async def stop(self) -> None:
        """Stop aggregation tasks."""
        for t in self._tasks:
            t.cancel()
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)
            self._tasks.clear()
        LOG.info("Telemetry aggregator stopped")

    async def _process_zeek(self) -> None:
        """Continuously tail Zeek records and place on the queue."""
        try:
            async for record in self.zeek.tail():
                await self.unified_queue.put(('zeek', record))
        except asyncio.CancelledError:
            pass
        except Exception as e:
            LOG.error(f"Error processing Zeek stream: {e}")

    async def _process_suricata(self) -> None:
        """Continuously tail Suricata alerts and place on the queue."""
        try:
            async for alert in self.suricata.tail_alerts():
                await self.unified_queue.put(('suricata', alert))
        except asyncio.CancelledError:
            pass
        except Exception as e:
            LOG.error(f"Error processing Suricata stream: {e}")

    async def get_next_event(self) -> tuple[str, Any]:
        """Get the next telemetry event from the unified queue."""
        return await self.unified_queue.get()
