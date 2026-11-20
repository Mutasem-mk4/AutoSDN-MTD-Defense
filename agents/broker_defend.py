"""Enrolled single-sensor RabbitMQ -> durable inbox -> existing defensive pipeline."""
from __future__ import annotations

import argparse
import asyncio
import logging
import os
import signal
import sqlite3
import ssl
import sys
from pathlib import Path

import httpx

from agents.defend import DefenseRunner
from agents.message_bus import BusUnavailable, MessageBus
from agents.msa.runtime import add_strategy_arguments, strategy_settings
from agents.sensor_auth import SensorPolicy
from controller.flow_manager import FlowManagerConfig
from topology.profiles import configured_model

LOG = logging.getLogger(__name__)


async def run(arguments):
    policy = SensorPolicy.load(arguments.policy)
    context = ssl.create_default_context(cafile=str(arguments.broker_ca))
    bus = MessageBus(os.environ['AUTOSDN_AMQP_URL'], ssl_context=context, timeout=10)
    runner = DefenseRunner(None, arguments.audit_db, FlowManagerConfig(ryu_base_url=arguments.controller),
                           sensor_policy=policy, strategy=strategy_settings(arguments), network_model=configured_model())
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    if sys.platform != 'win32':
        for stop_signal in (signal.SIGINT, signal.SIGTERM):
            loop.add_signal_handler(stop_signal, stop.set)
    task = waiter = None
    try:
        await bus.connect()
        while runner.inbox.pending() is not None:
            await runner.tick()
        LOG.warning('ENROLLED DEFENSE READY: sensor=%s', policy.sensor_id)
        task = asyncio.create_task(bus.subscribe(policy.topic, policy.queue, runner.receive))
        waiter = asyncio.create_task(stop.wait())
        done, _ = await asyncio.wait((task, waiter), return_when=asyncio.FIRST_COMPLETED)
        if task in done:
            await task
    finally:
        pending_tasks = [pending for pending in (task, waiter) if pending is not None]
        for pending in pending_tasks:
            pending.cancel()
        await asyncio.gather(*pending_tasks, return_exceptions=True)
        try:
            await bus.close()
        finally:
            runner.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--policy', type=Path, required=True)
    parser.add_argument('--broker-ca', type=Path, required=True)
    parser.add_argument('--audit-db', type=Path, required=True)
    parser.add_argument('--controller', required=True)
    add_strategy_arguments(parser)
    arguments = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format='%(levelname)s %(name)s: %(message)s')
    try:
        asyncio.run(run(arguments))
    except (OSError, sqlite3.Error, httpx.HTTPError, ValueError, TypeError, KeyError, BusUnavailable) as failure:
        parser.exit(1, f'Enrolled defense stopped: {type(failure).__name__}; preserve journal and reconcile\n')


if __name__ == '__main__':
    main()
