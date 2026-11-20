"""Confirmed RabbitMQ transport; handlers own durable effect deduplication.

No mock fallback or automatic publish retry. A failed confirmation may follow
broker acceptance: callers must retain the message ID when reconciling.
"""
from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import logging
import math
import re
import ssl
from dataclasses import dataclass
from typing import Awaitable, Callable
from urllib.parse import unquote, urlsplit

import aio_pika
from pamqp.commands import Basic

LOG = logging.getLogger(__name__)
MAX_BODY_BYTES = 65536
EXCHANGE = 'autosdn.events.v1'
NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}')


class BusUnavailable(RuntimeError):
    """Transport outcome is unavailable or uncertain; never interpret as success."""


class RetryableMessageError(Exception):
    """Handler has not committed an effect and permits one explicit retry."""


class RejectMessageError(ValueError):
    """Invalid envelope or domain input must be retained in quarantine."""


@dataclass(frozen=True)
class BusDelivery:
    message_id: str
    topic: str
    payload: dict
    redelivered: bool


def _name(value: str) -> str:
    if not isinstance(value, str) or NAME.fullmatch(value) is None:
        raise ValueError('Bus names and IDs require 1-128 safe identifier characters')
    return value


def _object(pairs):
    document = {}
    for key, value in pairs:
        if key in document:
            raise RejectMessageError('Duplicate JSON member')
        document[key] = value
    return document


def _constant(value):
    raise RejectMessageError('Non-finite JSON number')


class MessageBus:
    def __init__(self, amqp_url: str, *, ssl_context: ssl.SSLContext | None = None,
                 queue_limit: int = 1000, timeout: float = 5):
        parsed = urlsplit(amqp_url)
        if (parsed.scheme not in ('amqp', 'amqps') or not parsed.hostname or parsed.query or parsed.fragment
                or not parsed.username or not parsed.password or unquote(parsed.username) == 'guest'
                or unquote(parsed.password) in ('guest', 'autosdn_mtd_2026')):
            raise ValueError('Explicit non-default broker credentials and a plain AMQP(S) URL are required')
        try:
            loopback = ipaddress.ip_address(parsed.hostname).is_loopback
        except ValueError:
            loopback = False
        if parsed.scheme == 'amqp' and (not loopback or ssl_context is not None):
            raise ValueError('Cleartext AMQP is restricted to numeric loopback lab endpoints')
        if parsed.scheme == 'amqps':
            ssl_context = ssl_context or ssl.create_default_context()
            if not ssl_context.check_hostname or ssl_context.verify_mode != ssl.CERT_REQUIRED:
                raise ValueError('AMQPS requires certificate and hostname verification')
        if type(queue_limit) is not int or not 1 <= queue_limit <= 10000:
            raise ValueError('Bus queue limit must be between 1 and 10000')
        if not math.isfinite(timeout) or not .05 <= timeout <= 60:
            raise ValueError('Bus deadline must be between .05 and 60 seconds')
        self.url, self.ssl_context = amqp_url, ssl_context
        self.queue_limit, self.timeout = queue_limit, timeout
        self.connection = self.channel = self.exchange = None
        self.consuming = False
        self._publishing = asyncio.Lock()

    def _ready(self):
        if (self.connection is None or self.connection.is_closed
                or self.channel is None or self.channel.is_closed or self.exchange is None):
            raise BusUnavailable('RabbitMQ is not connected; no message was sent')

    async def connect(self):
        if self.connection is not None:
            raise BusUnavailable('Close the previous broker connection before reconnecting')
        try:
            async with asyncio.timeout(self.timeout):
                self.connection = await aio_pika.connect(self.url, ssl_context=self.ssl_context, timeout=self.timeout)
                self.channel = await self.connection.channel(publisher_confirms=True, on_return_raises=True)
                await self.channel.set_qos(prefetch_count=1)
                self.exchange = await self.channel.declare_exchange(EXCHANGE, aio_pika.ExchangeType.TOPIC, durable=True)
        except (*aio_pika.exceptions.CONNECTION_EXCEPTIONS, TimeoutError):
            await self.close()
            raise BusUnavailable('RabbitMQ connection/declaration failed') from None
        except asyncio.CancelledError:
            await self.close()
            raise

    async def declare(self, topic: str, queue_name: str):
        """Provision before publishing; incompatible existing declarations fail."""
        self._ready()
        _name(topic)
        _name(queue_name)
        arguments = {'x-queue-type': 'classic', 'x-max-length': self.queue_limit,
                     'x-max-length-bytes': self.queue_limit * MAX_BODY_BYTES,
                     'x-overflow': 'reject-publish', 'x-single-active-consumer': True}
        async with asyncio.timeout(self.timeout):
            queue = await self.channel.declare_queue(queue_name, durable=True, auto_delete=False, arguments=arguments)
            await queue.bind(self.exchange, routing_key=topic)
            await self.channel.declare_queue(queue_name + '.quarantine', durable=True, auto_delete=False, arguments=arguments)
        return queue

    async def _send(self, exchange, topic, message):
        self._ready()
        try:
            async with asyncio.timeout(self.timeout):
                confirmation = await exchange.publish(message, routing_key=topic, mandatory=True, timeout=self.timeout)
                if not isinstance(confirmation, Basic.Ack):
                    raise BusUnavailable('RabbitMQ did not confirm the message')
        except (*aio_pika.exceptions.CONNECTION_EXCEPTIONS, TimeoutError):
            raise BusUnavailable('RabbitMQ publish was rejected or its outcome is uncertain; retain the message ID') from None

    async def publish(self, topic: str, message: dict, *, message_id: str):
        _name(topic)
        _name(message_id)
        if not isinstance(message, dict):
            raise ValueError('Bus payload must be a JSON object')
        body = json.dumps({'version': 1, 'id': message_id, 'payload': message},
                          allow_nan=False, sort_keys=True, separators=(',', ':')).encode()
        if len(body) > MAX_BODY_BYTES:
            raise ValueError('Bus envelope exceeds 65536 bytes')
        outgoing = aio_pika.Message(body, message_id=message_id, content_type='application/json',
                                   delivery_mode=aio_pika.DeliveryMode.PERSISTENT)
        # Sequential confirms bound in-flight writes; no internal publish tasks accumulate.
        async with self._publishing:
            await self._send(self.exchange, topic, outgoing)

    @staticmethod
    def _decode(message, topic):
        if len(message.body) > MAX_BODY_BYTES:
            raise BusUnavailable('Oversized incoming envelope retained unacknowledged; operator reconciliation required')
        try:
            document = json.loads(message.body, object_pairs_hook=_object, parse_constant=_constant)
            if (not isinstance(document, dict) or set(document) != {'version', 'id', 'payload'}
                    or type(document['version']) is not int or document['version'] != 1
                    or not isinstance(document['payload'], dict) or document['id'] != message.message_id
                    or message.content_type != 'application/json' or message.routing_key != topic):
                raise RejectMessageError('Invalid bus envelope')
            _name(document['id'])
            json.dumps(document, allow_nan=False)
            return BusDelivery(document['id'], topic, document['payload'], message.redelivered)
        except (ValueError, TypeError, RecursionError, UnicodeDecodeError):
            raise RejectMessageError('Invalid bus envelope') from None

    async def _quarantine(self, message, queue_name, reason):
        identity = message.message_id if isinstance(message.message_id, str) and NAME.fullmatch(message.message_id) else hashlib.sha256(message.body).hexdigest()
        outgoing = aio_pika.Message(message.body, message_id=identity, content_type=message.content_type,
                                   delivery_mode=aio_pika.DeliveryMode.PERSISTENT,
                                   headers={'autosdn-reason': reason})
        await self._send(self.channel.default_exchange, queue_name + '.quarantine', outgoing)
        async with asyncio.timeout(self.timeout):
            await message.ack()
        LOG.warning('Bus message quarantined: id=%s reason=%s', identity, reason)

    async def _dispatch(self, message, topic, queue_name, handler):
        try:
            delivery = self._decode(message, topic)
            async with asyncio.timeout(self.timeout):
                await handler(delivery)
        except RejectMessageError:
            await self._quarantine(message, queue_name, 'invalid')
        except RetryableMessageError:
            if message.redelivered:
                await self._quarantine(message, queue_name, 'retry_exhausted')
            else:
                async with asyncio.timeout(self.timeout):
                    await message.reject(requeue=True)
                LOG.warning('Bus handler retry requested: id=%s', message.message_id)
        else:
            async with asyncio.timeout(self.timeout):
                await message.ack()

    async def subscribe(self, topic: str, queue_name: str, handler: Callable[[BusDelivery], Awaitable[None]]):
        """Run in the caller's task until cancellation/failure; close requeues unacked input."""
        if self.consuming:
            raise BusUnavailable('Use one supervised consumer per bus connection')
        self.consuming = True
        try:
            queue = await self.declare(topic, queue_name)
            async with queue.iterator(no_ack=False) as messages:
                async for message in messages:
                    await self._dispatch(message, topic, queue_name, handler)
            raise BusUnavailable('RabbitMQ consumer stopped; supervision/reconciliation required')
        finally:
            self.consuming = False
            await self.close()

    async def close(self):
        connection, self.connection = self.connection, None
        self.channel = self.exchange = None
        if connection is not None:
            async with asyncio.timeout(self.timeout):
                await connection.close()
