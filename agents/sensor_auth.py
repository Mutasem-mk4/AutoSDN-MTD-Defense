"""Per-sensor HMAC authentication and explicit observation scope, before ingestion.

Keys are shared with the verifier: this proves key possession, not independent
non-repudiation or the truth of a compromised sensor's observations.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path

from agents.message_bus import BusDelivery, RejectMessageError, _name, _object
from controller.state_store import ControllerStateStore
from telemetry.log_stream import open_sensor_file
from telemetry.zeek_parser import ZeekParser
from topology.model import DEFAULT_MODEL

MAX_RECORD_BYTES = 16384
DOMAIN = b'AutoSDN-MTD/Zeek/HMAC-SHA256/v1\0'


@dataclass(frozen=True)
class AuthenticatedRecord:
    message_id: str
    digest: str
    raw: bytes
    payload: dict


def canonical(document):
    return json.dumps(document, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def record_identity(raw):
    if not isinstance(raw, bytes) or not 1 <= len(raw) <= MAX_RECORD_BYTES:
        raise RejectMessageError('Sensor record size is outside the allowed bound')
    try:
        line = raw.removesuffix(b'\n').removesuffix(b'\r')
        if b'\n' in line or b'\r' in line:
            raise ValueError('Only one complete source record is permitted')
        text = raw.decode('utf-8')
        if text.lstrip().startswith('{'):
            document = json.loads(text, object_pairs_hook=_object)
            uid, encoded = document.get('uid'), canonical(document)
        else:
            fields = text.strip().split('\t')
            uid, encoded = fields[1], '\t'.join(fields).encode()
        if not isinstance(uid, str) or re.fullmatch(r'[A-Za-z0-9]{1,128}', uid) is None:
            raise ValueError('Invalid UID')
        record = ZeekParser().parse_line(text)
        if (record is None or not math.isfinite(record.timestamp) or record.protocol not in ('tcp', 'udp', 'icmp')
                or record.dst_port is None or not 0 <= record.dst_port <= 65535
                or DEFAULT_MODEL.host_by_ip(record.src_ip) is None or DEFAULT_MODEL.host_by_ip(record.dst_ip) is None):
            raise ValueError('Invalid normalized record')
        return uid, hashlib.sha256(encoded).hexdigest(), record
    except (ValueError, TypeError, IndexError, AttributeError, RecursionError, UnicodeDecodeError):
        raise RejectMessageError('Invalid or out-of-topology Zeek record') from None


@dataclass(frozen=True)
class SensorPolicy:
    sensor_id: str
    key_id: str
    audience: str
    topic: str
    queue: str
    observed_ips: tuple[str, ...]
    secret: bytes = field(repr=False)

    def __post_init__(self):
        for name in (self.sensor_id, self.key_id, self.audience, self.topic, self.queue):
            _name(name)
        if (not isinstance(self.secret, bytes) or len(self.secret) != 32 or not self.observed_ips
                or len(set(self.observed_ips)) != len(self.observed_ips)
                or any(DEFAULT_MODEL.host_by_ip(ip) is None for ip in self.observed_ips)):
            raise ValueError('Sensor policy requires a 32-byte private key and distinct known observation IPs')

    @classmethod
    def load(cls, path: Path):
        ControllerStateStore.validate_path(path.parent)
        with open_sensor_file(path) as source:
            if os.name != 'nt' and os.fstat(source.fileno()).st_mode & 0o077:
                raise PermissionError('Sensor key must not be readable by group/others')
            raw = source.read(4097)
        if len(raw) > 4096:
            raise ValueError('Sensor policy exceeds 4096 bytes')
        body = json.loads(raw, object_pairs_hook=_object)
        fields = {'sensor_id', 'key_id', 'audience', 'topic', 'queue', 'observed_ips', 'secret_hex'}
        if not isinstance(body, dict) or set(body) != fields or not isinstance(body['observed_ips'], list):
            raise ValueError('Invalid sensor policy fields')
        secret = body.pop('secret_hex')
        if not isinstance(secret, str) or re.fullmatch(r'[0-9a-f]{64}', secret) is None:
            raise ValueError('Sensor key must contain exactly 64 lowercase hexadecimal characters')
        body['observed_ips'] = tuple(body['observed_ips'])
        return cls(**body, secret=bytes.fromhex(secret))

    def public(self):
        return {'sensor_id': self.sensor_id, 'key_id': self.key_id, 'audience': self.audience,
                'topic': self.topic, 'queue': self.queue, 'observed_ips': sorted(self.observed_ips),
                'key_fingerprint': hashlib.sha256(self.secret).hexdigest()}

    @property
    def fingerprint(self):
        return hashlib.sha256(canonical(self.public())).hexdigest()

    def identity(self, raw):
        uid, digest, record = record_identity(raw)
        if not {record.src_ip, record.dst_ip} & set(self.observed_ips):
            raise RejectMessageError('Sensor is not enrolled to observe this endpoint')
        identity = hashlib.sha256((self.sensor_id + '\0' + uid).encode()).hexdigest()
        return identity, digest

    def sign(self, raw: bytes):
        identity, _ = self.identity(raw)
        body = {'version': 1, 'sensor_id': self.sensor_id, 'key_id': self.key_id, 'audience': self.audience,
                'event_id': identity, 'issued_at_ms': int(time.time() * 1000),
                'record': base64.b64encode(raw).decode('ascii')}
        return dict(body, mac=hmac.digest(self.secret, DOMAIN + canonical(body), 'sha256').hex())

    def authenticate(self, delivery: BusDelivery):
        body = delivery.payload
        fields = {'version', 'sensor_id', 'key_id', 'audience', 'event_id', 'issued_at_ms', 'record', 'mac'}
        try:
            if (set(body) != fields or type(body['version']) is not int or body['version'] != 1
                    or body['sensor_id'] != self.sensor_id or body['key_id'] != self.key_id or body['audience'] != self.audience
                    or delivery.topic != self.topic or type(body['issued_at_ms']) is not int
                    or not isinstance(body['mac'], str) or re.fullmatch(r'[0-9a-f]{64}', body['mac']) is None
                    or not isinstance(body['record'], str) or len(body['record']) > 4 * ((MAX_RECORD_BYTES + 2) // 3)):
                raise ValueError('Sensor metadata mismatch')
            unsigned = {key: value for key, value in body.items() if key != 'mac'}
            expected = hmac.digest(self.secret, DOMAIN + canonical(unsigned), 'sha256').hex()
            if not hmac.compare_digest(expected, body['mac']):
                raise ValueError('Sensor authentication failed')
            raw = base64.b64decode(body['record'], validate=True)
            identity, digest = self.identity(raw)
            if delivery.message_id != identity or body['event_id'] != identity:
                raise ValueError('Sensor event identity mismatch')
            return AuthenticatedRecord(identity, digest, raw, body)
        except (ValueError, TypeError, KeyError, RecursionError):
            raise RejectMessageError('Sensor identity, authentication or observation scope rejected') from None

    @staticmethod
    def require_age(body, *, known=False):
        age = int(time.time() * 1000) - body['issued_at_ms']
        if age < 0 or (not known and age > 60000):
            raise RejectMessageError('New sensor envelope is expired or future-dated')

    def verify_saved(self, connection, batch_id):
        rows = connection.execute('SELECT * FROM sensor_deliveries WHERE batch_id<=?', (batch_id,)).fetchall()
        count = connection.execute('SELECT count(*) FROM sensor_records WHERE batch_id<=?', (batch_id,)).fetchone()[0]
        if len(rows) != count:
            raise ValueError('Durable sensor records lack authenticated delivery lineage')
        for row in rows:
            try:
                evidence = self.authenticate(BusDelivery(row['message_id'], self.topic, json.loads(row['envelope']), False))
            except RejectMessageError:
                # This is storage/recovery corruption, not a newly received poison message.
                raise ValueError('Persisted sensor authentication failed; preserve input and reconcile') from None
            stored = connection.execute('SELECT raw,event_key FROM sensor_records WHERE batch_id=?', (row['batch_id'],)).fetchall()
            uid, _, _ = record_identity(evidence.raw)
            if (evidence.digest != row['digest'] or len(stored) != 1 or stored[0]['raw'] != evidence.raw
                    or stored[0]['event_key'] != self.sensor_id + ':uid:' + uid):
                raise ValueError('Durable sensor bytes differ from authenticated delivery')
