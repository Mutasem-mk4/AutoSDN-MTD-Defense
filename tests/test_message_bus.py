"""AMQP SDK boundaries are doubled; envelopes, confirmation and ack logic are real."""
import asyncio
import json
import ssl
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from pamqp.commands import Basic

from agents.message_bus import (
    BusDelivery,
    BusUnavailable,
    MessageBus,
    RejectMessageError,
    RetryableMessageError,
)

URL = 'amqp://unit:private-test-password@127.0.0.1/'


@pytest.fixture
def broker(monkeypatch):
    sent, queues = [], {}
    deliveries = []

    class Iterator:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *exception):
            return False

        def __aiter__(self):
            return self

        async def __anext__(self):
            if not deliveries:
                raise StopAsyncIteration
            return deliveries.pop(0)

    async def publish(message, **kwargs):
        sent.append((kwargs['routing_key'], message))
        return Basic.Ack()

    exchange = SimpleNamespace(publish=AsyncMock(side_effect=publish))

    async def declare(name, **kwargs):
        queue = SimpleNamespace(name=name, options=kwargs, bind=AsyncMock(), iterator=lambda **kwargs: Iterator())
        queues[name] = queue
        return queue

    channel = SimpleNamespace(is_closed=False, set_qos=AsyncMock(),
                              declare_exchange=AsyncMock(return_value=exchange),
                              declare_queue=AsyncMock(side_effect=declare), default_exchange=exchange)
    connection = SimpleNamespace(is_closed=False, channel=AsyncMock(return_value=channel), close=AsyncMock())
    connect = AsyncMock(return_value=connection)
    monkeypatch.setattr('agents.message_bus.aio_pika.connect', connect)
    return SimpleNamespace(sent=sent, queues=queues, exchange=exchange, channel=channel,
                           connection=connection, connect=connect, deliveries=deliveries)


async def consume(bus, broker, message, handler):
    if bus.connection is None:
        await bus.connect()
    broker.deliveries.append(message)
    try:
        await bus.subscribe('telemetry', 'test-inbox', handler)
    except BusUnavailable as failure:
        # The finite SDK iterator models broker cancellation after this input.
        if str(failure) != 'RabbitMQ consumer stopped; supervision/reconciliation required':
            raise
    assert bus.connection is None


def incoming(body=None, *, redelivered=False):
    if body is None:
        body = json.dumps({'version': 1, 'id': 'event-1', 'payload': {'value': 42}}).encode()
    return SimpleNamespace(body=body, message_id='event-1', content_type='application/json',
                           routing_key='telemetry', redelivered=redelivered,
                           ack=AsyncMock(), reject=AsyncMock())


@pytest.mark.asyncio
async def test_disconnected_bus_cannot_report_a_published_or_subscribed_message():
    bus = MessageBus(URL)
    with pytest.raises(BusUnavailable, match='not connected'):
        await bus.publish('telemetry', {}, message_id='event-1')
    with pytest.raises(BusUnavailable, match='not connected'):
        await bus.subscribe('telemetry', 'test-inbox', AsyncMock())


@pytest.mark.asyncio
async def test_broker_connection_failure_is_visible_without_credentials_in_error(broker):
    broker.connect.side_effect = OSError(URL)
    with pytest.raises(BusUnavailable) as failure:
        await MessageBus(URL).connect()
    assert 'private-test-password' not in str(failure.value)


@pytest.mark.asyncio
async def test_cancelled_partial_connection_is_closed(broker):
    broker.channel.set_qos.side_effect = asyncio.CancelledError
    bus = MessageBus(URL)
    with pytest.raises(asyncio.CancelledError):
        await bus.connect()
    assert bus.connection is None and broker.connection.close.await_count == 1


@pytest.mark.parametrize('url', [
    'amqp://guest:guest@127.0.0.1/', 'amqp://unit:autosdn_mtd_2026@127.0.0.1/',
    'amqp://unit:secret@192.0.2.1/', 'amqp://unit:secret@localhost/',
    'amqps://unit:secret@host/?no_verify_ssl=1',
])
def test_default_credentials_and_unsafe_transports_are_refused(url):
    with pytest.raises(ValueError):
        MessageBus(url)


def test_amqps_cannot_disable_certificate_or_hostname_checks():
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with pytest.raises(ValueError, match='verification'):
        MessageBus('amqps://unit:secret@broker/', ssl_context=context)


@pytest.mark.asyncio
async def test_published_envelope_keeps_identity_and_requires_bounded_durable_queues(broker):
    bus = MessageBus(URL, queue_limit=2)
    await bus.connect()
    await bus.declare('telemetry', 'test-inbox')
    await bus.publish('telemetry', {'value': 42}, message_id='event-1')
    key, message = broker.sent[0]
    assert key == 'telemetry' and message.message_id == 'event-1'
    assert json.loads(message.body) == {'version': 1, 'id': 'event-1', 'payload': {'value': 42}}
    assert message.delivery_mode == 2
    for queue in broker.queues.values():
        assert queue.options['durable'] and not queue.options['auto_delete']
        assert queue.options['arguments']['x-overflow'] == 'reject-publish'
        assert queue.options['arguments']['x-queue-type'] == 'classic'
        assert queue.options['arguments']['x-max-length'] == 2


@pytest.mark.asyncio
@pytest.mark.parametrize('confirmation', [None, Basic.Nack()])
async def test_missing_or_negative_confirmation_is_never_publish_success(broker, confirmation):
    broker.exchange.publish.side_effect = None
    broker.exchange.publish.return_value = confirmation
    bus = MessageBus(URL)
    await bus.connect()
    with pytest.raises(BusUnavailable):
        await bus.publish('telemetry', {}, message_id='event-1')


@pytest.mark.asyncio
async def test_oversized_outgoing_envelope_never_reaches_the_broker(broker):
    bus = MessageBus(URL)
    await bus.connect()
    with pytest.raises(ValueError, match='65536'):
        await bus.publish('telemetry', {'large': 'x' * 65536}, message_id='event-1')
    assert broker.sent == []


@pytest.mark.asyncio
async def test_unfinished_handler_is_not_acknowledged_and_timeout_is_not_automatic_retry(broker):
    bus = MessageBus(URL, timeout=.05)
    await bus.connect()
    message = incoming()
    started, release = asyncio.Event(), asyncio.Event()

    async def handle(delivery):
        assert delivery == BusDelivery('event-1', 'telemetry', {'value': 42}, False)
        started.set()
        await release.wait()

    task = asyncio.create_task(consume(bus, broker, message, handle))
    await started.wait()
    assert not message.ack.called
    with pytest.raises(TimeoutError):
        await task
    assert not message.ack.called and not message.reject.called and broker.sent == []


@pytest.mark.asyncio
async def test_success_acknowledges_only_after_handler_returns(broker):
    bus = MessageBus(URL)
    await bus.connect()
    message = incoming()

    async def handle(delivery):
        assert not message.ack.called
        assert delivery.payload == {'value': 42}

    await consume(bus, broker, message, handle)
    assert message.ack.await_count == 1 and not message.reject.called


@pytest.mark.asyncio
async def test_retry_is_bounded_and_quarantine_is_confirmed_before_original_ack(broker):
    bus = MessageBus(URL)
    await bus.connect()
    first, second = incoming(), incoming(redelivered=True)
    handler = AsyncMock(side_effect=RetryableMessageError('transient'))
    await consume(bus, broker, first, handler)
    assert first.reject.await_args.kwargs == {'requeue': True} and not first.ack.called
    await consume(bus, broker, second, handler)
    key, retained = broker.sent[0]
    assert key == 'test-inbox.quarantine' and retained.body == second.body
    assert retained.message_id == 'event-1' and retained.headers['autosdn-reason'] == 'retry_exhausted'
    assert second.ack.await_count == 1 and not second.reject.called


@pytest.mark.asyncio
@pytest.mark.parametrize('body', [b'\xff', b'[]', b'{"version":1,"version":2}',
                                    b'{"version":1,"id":"another-id","payload":{}}',
                                    b'{"version":true,"id":"event-1","payload":{}}',
                                    b'{"version":1,"id":"event-1","payload":{"n":NaN}}',
                                    b'{"version":1,"id":"event-1","payload":{"n":1e999}}'])
async def test_invalid_envelopes_are_retained_in_quarantine_without_handler_dispatch(broker, body):
    bus = MessageBus(URL)
    await bus.connect()
    message, handler = incoming(body), AsyncMock()
    await consume(bus, broker, message, handler)
    assert not handler.called and broker.sent[0][1].body == body
    assert message.ack.await_count == 1


@pytest.mark.asyncio
async def test_unconfirmed_quarantine_leaves_original_unacknowledged(broker):
    bus = MessageBus(URL)
    await bus.connect()
    broker.exchange.publish.side_effect = TimeoutError
    message = incoming(b'bad-json')
    with pytest.raises(BusUnavailable):
        await consume(bus, broker, message, AsyncMock())
    assert not message.ack.called and not message.reject.called


@pytest.mark.asyncio
@pytest.mark.parametrize('problem', [RuntimeError('unexpected'), asyncio.CancelledError()])
async def test_unknown_handler_failure_or_cancellation_preserves_input_without_retry(broker, problem):
    bus = MessageBus(URL)
    await bus.connect()
    message = incoming()
    with pytest.raises(type(problem)):
        await consume(bus, broker, message, AsyncMock(side_effect=problem))
    assert not message.ack.called and not message.reject.called and broker.sent == []


@pytest.mark.asyncio
async def test_oversized_input_stays_unacknowledged_instead_of_truncated_quarantine(broker):
    bus = MessageBus(URL)
    await bus.connect()
    message = incoming(b'x' * 65537)
    with pytest.raises(BusUnavailable, match='Oversized'):
        await consume(bus, broker, message, AsyncMock())
    assert not message.ack.called and broker.sent == []


@pytest.mark.asyncio
async def test_invalid_domain_input_is_quarantined_without_exposing_exception_text(broker):
    bus = MessageBus(URL)
    await bus.connect()
    await consume(bus, broker, incoming(), AsyncMock(side_effect=RejectMessageError('private-content')))
    assert 'private-content' not in str(broker.sent[0][1].headers)
