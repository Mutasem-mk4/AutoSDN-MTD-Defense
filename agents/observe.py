"""Continuous local Zeek -> RDA -> MSA/compiler -> QVA -> SQLite observation.

No controller client is constructed. Model context is not live installed state;
this command cannot close the authenticated live-enforcement gate.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import logging
import math
import sqlite3
import time
from pathlib import Path
from typing import Literal

from agents.msa.agent import MSAConfig, MTDStrategyAgent
from agents.orchestrator import Orchestrator
from agents.rda.features import TelemetryRecord
from telemetry.log_stream import SensorLogStream
from telemetry.zeek_parser import ZeekParser
from topology.model import DEFAULT_MODEL

LOG = logging.getLogger(__name__)
MAX_WINDOW_RECORDS = 20000


class ObservationRunner:
    def __init__(self, source: Path, audit_db: Path, start: Literal['beginning', 'end'] = 'end'):
        if source.resolve() == audit_db.resolve() or (audit_db.exists() and source.samefile(audit_db)):
            raise ValueError('Audit database cannot be the sensor input')
        self.reader = SensorLogStream(source, start)
        self.parser = ZeekParser(str(source))
        self.msa = MTDStrategyAgent(MSAConfig(api_key=''))
        try:
            self.orchestrator = Orchestrator(audit_db_path=str(audit_db), msa_callback=self.msa.generate_proposal)
        except (OSError, ValueError, sqlite3.Error):
            self.reader.close()
            self.msa.close()
            raise
        self.last_decision: dict[tuple, float] = {}
        self.stats = {'lines': 0, 'accepted': 0, 'rejected': 0, 'ignored': 0, 'decisions': 0}

    def _ingest_line(self, line: str):
        self.stats['lines'] += 1
        if not line.strip() or line.startswith('#'):
            self.stats['ignored'] += 1
            return
        record = self.parser.parse_line(line)
        if record is None or not self._in_scope(record):
            self.stats['rejected'] += 1
            return
        self.orchestrator.rda.ingest(record)
        self.stats['accepted'] += 1
        if self.orchestrator.rda.buffer_size > MAX_WINDOW_RECORDS:
            raise ValueError('Observation window capacity exceeded; stopping without dropping evidence')

    def _in_scope(self, record: TelemetryRecord) -> bool:
        now = time.time()
        return (
            math.isfinite(record.timestamp)
            and now - self.orchestrator.rda.config.window_sec <= record.timestamp <= now
            and DEFAULT_MODEL.host_by_ip(record.src_ip) is not None
            and DEFAULT_MODEL.host_by_ip(record.dst_ip) is not None
            and record.protocol in ('tcp', 'udp', 'icmp')
            and record.dst_port is not None and 0 <= record.dst_port <= 65535
        )

    async def tick(self):
        for line in self.reader.poll():
            self._ingest_line(line)
        now = time.monotonic()
        window = self.orchestrator.rda.config.window_sec
        self.last_decision = {key: timestamp for key, timestamp in self.last_decision.items()
                              if now - timestamp < window}
        decisions = []
        for threat in self.orchestrator.rda.analyze_now():
            key = (threat.source_ip, threat.threat_type.value, tuple(threat.target_ips))
            if key in self.last_decision:
                continue
            audit = await self.orchestrator.handle_threat(threat)
            self.last_decision[key] = now
            self.stats['decisions'] += 1
            if audit.proposal is not None:
                self.msa.compiler.release(audit.proposal)
            decisions.append(audit)
        return decisions

    async def run(self, stop: asyncio.Event, interval: float):
        if not math.isfinite(interval) or not .05 <= interval <= 60:
            raise ValueError('Poll interval must be between .05 and 60 seconds')
        LOG.warning('OBSERVATION ONLY: rule-based MSA, model context, no controller enforcement')
        while not stop.is_set():
            for audit in await self.tick():
                LOG.info('Observation decision recorded: %s (%s)', audit.cycle_id,
                         audit.verification.status.value if audit.verification else 'pipeline_error')
            try:
                await asyncio.wait_for(stop.wait(), timeout=interval)
            except TimeoutError:
                continue

    def close(self):
        self.reader.close()
        self.msa.close()
        self.orchestrator.close()


async def _run(arguments):
    runner = ObservationRunner(arguments.zeek_log, arguments.audit_db, arguments.start)
    stop = asyncio.Event()
    timer = None
    if arguments.duration is not None:
        timer = asyncio.get_running_loop().call_later(arguments.duration, stop.set)
    try:
        await runner.run(stop, arguments.poll_interval)
    finally:
        if timer is not None:
            timer.cancel()
        runner.close()
        print(json.dumps({'mode': 'observation', 'stats': runner.stats}), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--zeek-log', type=Path, required=True)
    parser.add_argument('--audit-db', type=Path, required=True)
    parser.add_argument('--start', choices=['beginning', 'end'], default='end')
    parser.add_argument('--poll-interval', type=float, default=1)
    parser.add_argument('--duration', type=float, help='Stop after this many seconds; default runs until Ctrl+C')
    arguments = parser.parse_args()
    if arguments.duration is not None and (not math.isfinite(arguments.duration) or arguments.duration <= 0):
        parser.error('--duration must be finite and positive')
    logging.basicConfig(level=logging.INFO, format='%(levelname)s %(name)s: %(message)s')
    try:
        asyncio.run(_run(arguments))
    except KeyboardInterrupt:
        LOG.info('Observation stopped by operator')
    except (OSError, ValueError, sqlite3.Error) as failure:
        parser.exit(1, f'Observation failed: {failure}\n')


if __name__ == '__main__':
    main()
