"""Isolated-lab Zeek defense with pinned context and same-controller recovery.

The input is a trusted local file, not authenticated remote sensor delivery.
Runtime/security acceptance and durable controller restart recovery remain open.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import logging
import math
import signal
import sqlite3
import sys
import time
from contextlib import ExitStack
from pathlib import Path

import httpx

from agents.defense_controller import DefenseController
from agents.defense_journal import DefenseJournal
from agents.msa.agent import MTDStrategyAgent
from agents.msa.runtime import (
    StrategyBudget,
    StrategySettings,
    add_strategy_arguments,
    strategy_settings,
)
from agents.orchestrator import Orchestrator
from agents.qva.agent import QoSVerificationAgent
from agents.rda.agent import RDAConfig
from agents.sensor_auth import SensorPolicy
from agents.sensor_inbox import SensorInbox
from controller.flow_manager import FlowManager, FlowManagerConfig
from telemetry.durable_stream import DurableLogStream, SensorBatch
from topology.model import DEFAULT_MODEL, NetworkModel
from topology.profiles import configured_model

LOG = logging.getLogger(__name__)


class DefenseRunner:
    def __init__(self, source: Path | None, audit_db: Path, config: FlowManagerConfig, *,
                 sensor_policy: SensorPolicy | None = None, strategy: StrategySettings | None = None,
                 network_model: NetworkModel = DEFAULT_MODEL):
        self.strategy = strategy or StrategySettings()
        msa_config = self.strategy.config()
        if (source is None) != (sensor_policy is not None):
            raise ValueError('Select exactly one local-file or enrolled-broker sensor source')
        if source is not None and any(candidate.resolve() == path.resolve() or (candidate.exists() and path.exists() and candidate.samefile(path))
               for candidate in (source, Path(str(source) + '.1')) for path in DefenseJournal.storage_paths(audit_db)):
            raise ValueError('Audit database cannot be the sensor input')
        self.resources = ExitStack()
        try:
            self.journal = DefenseJournal(audit_db)
            self.resources.callback(self.journal.close)
            rda_config = RDAConfig()
            self.inbox = SensorInbox(self.journal.connection, rda_config)
            self.sensor_policy, self.reader = sensor_policy, None
            self._bind_source(source)
            budget = StrategyBudget(self.journal.connection, self.strategy)
            manager = FlowManager(config)
            self.resources.callback(manager.close)
            self.msa = MTDStrategyAgent(msa_config, reserve_request=budget.reserve, network_model=network_model)
            self.resources.callback(self.msa.close)
            self.controller = DefenseController(manager, self.journal, QoSVerificationAgent(network_model=network_model))
            self.controller.recover()
            self.orchestrator = Orchestrator(
                audit_db_path=str(audit_db), msa_callback=self.msa.generate_proposal, rda_config=rda_config,
                policy_config=self.controller.qva.config,
                context_builder=self.controller.context, flow_manager=self.controller,
                msa_trace=lambda: self.msa.generations, network_model=network_model)
            self.resources.callback(self.orchestrator.close)
        except (OSError, sqlite3.Error, httpx.HTTPError, ValueError, TypeError, KeyError):
            self.resources.close()
            raise
        self.stats = {'accepted': 0, 'rejected': 0, 'ignored': 0, 'duplicates': 0, 'decisions': 0, 'suppressed': 0}
        self.halted = False

    def _bind_source(self, source):
        if source is not None:
            self.reader = DurableLogStream(source, self.inbox.cursor())
            self.resources.callback(self.reader.close)
            self.inbox.bind(self.reader.cursor)
        else:
            binding = {'transport': 'authenticated_amqp_v1', 'source_id': self.sensor_policy.sensor_id,
                       'policy_sha256': self.sensor_policy.fingerprint, 'position': 0, 'skip_fragment': False}
            self.inbox.bind(binding)
            saved = self.inbox.cursor()
            if any(saved.get(key) != value for key, value in binding.items() if key != 'position'):
                raise ValueError('Sensor enrollment/source differs from the durable journal; migration required')

    async def tick(self):
        if self.halted:
            raise ValueError('Defense runner halted; reconcile before restarting')
        try:
            return await self._decisions()
        except (OSError, sqlite3.Error, httpx.HTTPError, ValueError, TypeError, KeyError):
            self.halted = True
            raise

    async def receive(self, delivery):
        if self.halted or self.sensor_policy is None:
            raise ValueError('Enrolled broker defense is unavailable')
        evidence = self.sensor_policy.authenticate(delivery)
        saved = self.journal.connection.execute('SELECT digest FROM sensor_deliveries WHERE message_id=?',
                                                (delivery.message_id,)).fetchone()
        self.sensor_policy.require_age(delivery.payload, known=saved is not None)
        if saved is not None:
            if saved['digest'] != evidence.digest:
                self.halted = True
                raise ValueError('Authenticated sensor reused an event ID with different evidence')
            with self.journal.connection:
                self.journal.connection.execute('UPDATE sensor_deliveries SET replays=replays+1 WHERE message_id=?', (delivery.message_id,))
            self.stats['duplicates'] += 1
        else:
            # Finish any previously committed batch before atomically accepting this input.
            while self.inbox.pending() is not None:
                await self.tick()
            before = self.inbox.cursor()
            batch = SensorBatch(before, dict(before, position=before['position'] + 1), [evidence.raw])
            statistics = self.inbox.stage(batch, evidence)
            for name, count in statistics.items():
                self.stats[name] += count
        return await self.tick()

    async def _decisions(self):
        pending = self.inbox.pending()
        if pending is None:
            if self.reader is None:
                return []
            batch = self.reader.poll()
            if batch is None:
                return []
            statistics = self.inbox.stage(batch)
            self.reader.accept(batch.after)
            for name, count in statistics.items():
                self.stats[name] += count
            pending = self.inbox.pending()
        return await self._process_batch(pending)

    async def _process_batch(self, pending):
        if self.sensor_policy is not None:
            self.sensor_policy.verify_saved(self.journal.connection, pending['id'])
        if pending['plan'] is None:
            records = self.inbox.window(pending['id'])
            self.orchestrator.rda.replace_window([record for _, record in records])
            threats = self.orchestrator.rda.analyze_now() if json.loads(pending['statistics'])['accepted'] else []
            self.inbox.plan(pending['id'], threats, records)
            pending = self.inbox.pending()
        decisions = []
        for cycle_id, threat in self.inbox.decisions(pending['id']):
            if self.journal.has_audit(cycle_id):
                self.inbox.complete(cycle_id, 'recovered_audit')
                continue
            elapsed = time.time() - pending['planned_at']
            if elapsed < 0:
                raise ValueError('Sensor decision clock moved backwards')
            if (elapsed >= self.orchestrator.rda.config.window_sec
                    or time.time() >= threat.evidence.raw_indicators['sensor_valid_until']):
                self.inbox.complete(cycle_id, 'expired')
                continue
            if self.journal.cooling(threat):
                self.stats['suppressed'] += 1
                self.inbox.complete(cycle_id, 'suppressed')
                continue
            audit = await self.orchestrator.handle_threat(threat)
            self.journal.audit(audit)
            self.inbox.complete(cycle_id, 'audited')
            self.stats['decisions'] += 1
            if audit.enforcement is None or not audit.enforcement.success:
                raise ValueError('Defense attempt did not produce verified installation; see durable audit')
            decisions.append(audit)
        self.inbox.finish(pending['id'])
        return decisions

    async def run(self, stop: asyncio.Event, interval: float) -> None:
        if not math.isfinite(interval) or not .05 <= interval <= 60:
            raise ValueError('Poll interval must be between .05 and 60 seconds')
        LOG.warning('LAB DEFENSE READY: local trusted Zeek, msa=%s, receipt-scoped recovery', self.strategy.mode)
        while not stop.is_set():
            for audit in await self.tick():
                LOG.info('Verified defense: cycle=%s receipt=%s', audit.cycle_id, audit.enforcement.receipt_id)
            try:
                await asyncio.wait_for(stop.wait(), timeout=interval)
            except TimeoutError:
                continue

    def close(self) -> None:
        try:
            self.controller.recover()
        finally:
            self.resources.close()


async def _run(arguments):
    runner = DefenseRunner(arguments.zeek_log, arguments.audit_db, FlowManagerConfig(ryu_base_url=arguments.controller),
                           strategy=strategy_settings(arguments), network_model=configured_model())
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    if sys.platform != 'win32':
        for stop_signal in (signal.SIGINT, signal.SIGTERM):
            loop.add_signal_handler(stop_signal, stop.set)
    timer = loop.call_later(arguments.duration, stop.set) if arguments.duration is not None else None
    try:
        await runner.run(stop, arguments.poll_interval)
    finally:
        if timer is not None:
            timer.cancel()
        runner.close()
        print(json.dumps({'mode': 'controller', 'stats': runner.stats}), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--zeek-log', type=Path, required=True)
    parser.add_argument('--audit-db', type=Path, required=True)
    parser.add_argument('--controller', required=True)
    parser.add_argument('--poll-interval', type=float, default=1)
    parser.add_argument('--duration', type=float)
    add_strategy_arguments(parser)
    arguments = parser.parse_args()
    if arguments.duration is not None and (not math.isfinite(arguments.duration) or arguments.duration <= 0):
        parser.error('--duration must be finite and positive')
    logging.basicConfig(level=logging.INFO, format='%(levelname)s %(name)s: %(message)s')
    try:
        asyncio.run(_run(arguments))
    except KeyboardInterrupt:
        LOG.info('Defense stopped by operator')
    except (OSError, sqlite3.Error, httpx.HTTPError, ValueError, TypeError, KeyError) as failure:
        parser.exit(1, f'Defense stopped: {failure}\n')


if __name__ == '__main__':
    main()
