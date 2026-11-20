"""Durable signed Zeek publisher; broker confirmation is not a defensive receipt."""
from __future__ import annotations

import argparse
import asyncio
import copy
import logging
import os
import signal
import sqlite3
import ssl
import sys
from contextlib import ExitStack
from pathlib import Path

from agents.message_bus import (
    BusDelivery,
    BusUnavailable,
    MessageBus,
    RejectMessageError,
)
from agents.sensor_auth import SensorPolicy
from controller.state_store import ControllerStateStore
from telemetry.durable_stream import DurableLogStream

LOG = logging.getLogger(__name__)
MAX_CHECKPOINTS = 20000


class SensorPublisher:
    def __init__(self, source: Path, state_db: Path, policy: SensorPolicy):
        if any(candidate.resolve() == path.resolve() or (candidate.exists() and path.exists() and candidate.samefile(path))
               for candidate in (source, Path(str(source) + '.1'))
               for path in (Path(str(database) + suffix) for database in (state_db, Path(str(state_db) + '.lock.sqlite'))
                            for suffix in ('', '-journal', '-wal', '-shm'))):
            raise ValueError('Publisher storage cannot alias its input')
        self.resources = ExitStack()
        self.policy, self.halted = policy, False
        try:
            self.store = ControllerStateStore(state_db)
            self.resources.callback(self.store.close)
            self.state = self.store.load()
            if self.state is not None and (self.state.get('purpose') != 'sensor-publisher-v1'
                                           or self.state.get('policy_sha256') != policy.fingerprint):
                raise ValueError('Publisher source/enrollment changed; explicit migration required')
            self.reader = DurableLogStream(source, self.state['cursor'] if self.state else None)
            self.resources.callback(self.reader.close)
            if self.state is None:
                self._save({'version': 0, 'purpose': 'sensor-publisher-v1', 'policy_sha256': policy.fingerprint,
                            'cursor': self.reader.cursor, 'pending': [], 'published': 0, 'rejected': 0, 'ignored': 0}, 'publisher_cutover')
        except (OSError, ValueError, KeyError, TypeError, sqlite3.Error):
            self.resources.close()
            raise

    def _save(self, state, phase):
        if state['version'] >= MAX_CHECKPOINTS:
            raise ValueError('Publisher checkpoint capacity reached; archive/reconcile explicitly')
        state['version'] += 1
        self.store.save(state, phase)
        self.state = state

    async def tick(self, bus):
        if self.halted or self.state['version'] >= MAX_CHECKPOINTS:
            raise ValueError('Publisher halted or at capacity; preserve pending input')
        try:
            return await self._publish(bus)
        except (OSError, ValueError, TypeError, KeyError, sqlite3.Error, BusUnavailable):
            self.halted = True
            raise

    async def _publish(self, bus):
        if not self.state['pending']:
            batch = self.reader.poll()
            if batch is None:
                return 0
            state = copy.deepcopy(self.state)
            for index, raw in enumerate(batch.lines):
                if (index == 0 and batch.before['skip_fragment']) or raw.startswith(b'#') or not raw.strip():
                    state['ignored'] += 1
                    continue
                try:
                    state['pending'].append(self.policy.sign(raw))
                except RejectMessageError:
                    state['rejected'] += 1
            state['cursor'] = batch.after
            self._save(state, 'publisher_prepared')
            self.reader.accept(batch.after)
        sent = 0
        while self.state['pending']:
            if self.state['version'] >= MAX_CHECKPOINTS:
                raise ValueError('Publisher checkpoint capacity reached before publishing')
            payload = self.state['pending'][0]
            self.policy.authenticate(BusDelivery(payload['event_id'], self.policy.topic, payload, False))
            await bus.publish(self.policy.topic, payload, message_id=payload['event_id'])
            state = copy.deepcopy(self.state)
            state['pending'].pop(0)
            state['published'] += 1
            self._save(state, 'publisher_confirmed')
            sent += 1
        return sent

    def close(self):
        self.resources.close()


async def run(arguments):
    policy = SensorPolicy.load(arguments.policy)
    context = ssl.create_default_context(cafile=str(arguments.broker_ca))
    bus = MessageBus(os.environ['AUTOSDN_AMQP_URL'], ssl_context=context)
    publisher = SensorPublisher(arguments.zeek_log, arguments.state_db, policy)
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    if sys.platform != 'win32':
        for stop_signal in (signal.SIGINT, signal.SIGTERM):
            loop.add_signal_handler(stop_signal, stop.set)
    try:
        await bus.connect()
        await bus.declare(policy.topic, policy.queue)
        LOG.warning('SIGNED SENSOR READY: sensor=%s', policy.sensor_id)
        while not stop.is_set():
            await publisher.tick(bus)
            try:
                await asyncio.wait_for(stop.wait(), .1)
            except TimeoutError:
                pass
    finally:
        try:
            await bus.close()
        finally:
            publisher.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--policy', type=Path, required=True)
    parser.add_argument('--broker-ca', type=Path, required=True)
    parser.add_argument('--zeek-log', type=Path, required=True)
    parser.add_argument('--state-db', type=Path, required=True)
    arguments = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format='%(levelname)s %(name)s: %(message)s')
    try:
        asyncio.run(run(arguments))
    except (OSError, sqlite3.Error, ValueError, TypeError, KeyError, BusUnavailable) as failure:
        parser.exit(1, f'Signed publisher stopped: {type(failure).__name__}; preserve outbox and reconcile\n')


if __name__ == '__main__':
    main()
