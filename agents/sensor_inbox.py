"""Durable local Zeek inbox, UID deduplication and pre-effect decision plans."""
from __future__ import annotations

import hashlib
import json
import math
import re
import time
from dataclasses import asdict

from agents.rda.schemas import ThreatEvent
from telemetry.zeek_parser import ZeekParser
from topology.model import DEFAULT_MODEL

MAX_RECORDS = 20000


class SensorInbox:
    def __init__(self, connection, config):
        self.connection, self.config = connection, config
        self.parser = ZeekParser()
        self.contract = json.dumps({'version': 2, 'window': config.window_sec, 'confidence': config.min_confidence,
                                    'thresholds': asdict(config.thresholds)}, sort_keys=True)
        connection.executescript('''
            CREATE TABLE IF NOT EXISTS sensor_cursor (singleton INTEGER PRIMARY KEY CHECK(singleton=1), body TEXT NOT NULL, contract TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS sensor_batches (id INTEGER PRIMARY KEY, before_cursor TEXT NOT NULL,
                after_cursor TEXT NOT NULL, statistics TEXT NOT NULL, state TEXT NOT NULL, plan TEXT, planned_at REAL,
                staged_at REAL NOT NULL);
            CREATE TABLE IF NOT EXISTS sensor_records (event_key TEXT PRIMARY KEY, digest TEXT NOT NULL,
                raw BLOB NOT NULL, disposition TEXT NOT NULL, normalized TEXT, batch_id INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS sensor_decisions (cycle_id TEXT PRIMARY KEY, batch_id INTEGER NOT NULL,
                threat TEXT NOT NULL, input_keys TEXT NOT NULL, outcome TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS sensor_deliveries (message_id TEXT PRIMARY KEY, digest TEXT NOT NULL,
                batch_id INTEGER NOT NULL, envelope TEXT NOT NULL, received_at REAL NOT NULL,
                replays INTEGER NOT NULL DEFAULT 0);
            CREATE INDEX IF NOT EXISTS sensor_record_batch ON sensor_records(batch_id);
            CREATE INDEX IF NOT EXISTS sensor_delivery_batch ON sensor_deliveries(batch_id);
        ''')

    def cursor(self):
        row = self.connection.execute('SELECT body,contract FROM sensor_cursor').fetchone()
        if row is None:
            if (self.connection.execute('SELECT 1 FROM defense_requests LIMIT 1').fetchone()
                    or self.connection.execute('SELECT 1 FROM defense_audits LIMIT 1').fetchone()):
                raise ValueError('Legacy defense journal has no sensor position; explicit migration is required')
            return None
        if row['contract'] != self.contract:
            raise ValueError('Durable sensor/detection contract changed; migration required')
        return json.loads(row['body'])

    def bind(self, cursor):
        if self.cursor() is None:
            with self.connection:
                self.connection.execute('INSERT INTO sensor_cursor VALUES (1,?,?)', (json.dumps(cursor), self.contract))

    def _normalize(self, raw):
        fallback = 'invalid:' + hashlib.sha256(raw).hexdigest()
        event = fallback
        try:
            text = raw.decode('utf-8')
            if not text.strip() or text.startswith('#'):
                return fallback, hashlib.sha256(raw).hexdigest(), 'ignored', None
            if text.lstrip().startswith('{'):
                body = json.loads(text)
                uid = body.get('uid') if isinstance(body, dict) else None
            else:
                fields = text.strip().split('\t')
                uid = fields[1] if len(fields) > 1 else None
            if not isinstance(uid, str) or re.fullmatch(r'[A-Za-z0-9]{1,128}', uid) is None:
                return fallback, hashlib.sha256(raw).hexdigest(), 'rejected_uid', None
            event = 'uid:' + uid
            canonical = (json.dumps(body, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()
                         if text.lstrip().startswith('{') else '\t'.join(fields).encode())
            record = self.parser.parse_line(text)
            if record is None:
                return 'uid:' + uid, hashlib.sha256(canonical).hexdigest(), 'rejected_format', None
            now = time.time()
            valid = (math.isfinite(record.timestamp) and now - self.config.window_sec <= record.timestamp <= now
                     and DEFAULT_MODEL.host_by_ip(record.src_ip) is not None and DEFAULT_MODEL.host_by_ip(record.dst_ip) is not None
                     and record.protocol in ('tcp', 'udp', 'icmp') and record.dst_port is not None and 0 <= record.dst_port <= 65535)
            return ('uid:' + uid, hashlib.sha256(canonical).hexdigest(),
                    'accepted' if valid else 'rejected_scope', asdict(record) if valid else None)
        except (UnicodeDecodeError, ValueError, TypeError, RecursionError):
            return event, hashlib.sha256(raw).hexdigest(), 'rejected_format', None

    def stage(self, batch, delivery=None):
        if self.pending() is not None or self.cursor() != batch.before:
            raise ValueError('Sensor position changed or a prior batch is unfinished')
        if self.connection.execute('SELECT count(*) FROM sensor_batches').fetchone()[0] >= MAX_RECORDS:
            raise ValueError('Durable sensor batch capacity exceeded')
        statistics = {'accepted': 0, 'rejected': 0, 'ignored': 0, 'duplicates': 0}
        with self.connection:
            row = self.connection.execute('INSERT INTO sensor_batches (before_cursor,after_cursor,statistics,state,staged_at) VALUES (?,?,?,?,?)',
                                           (json.dumps(batch.before), json.dumps(batch.after), '{}', 'pending', time.time()))
            batch_id = row.lastrowid
            for index, raw in enumerate(batch.lines):
                event, digest, disposition, normalized = self._normalize(raw)
                if index == 0 and batch.before['skip_fragment']:
                    disposition, normalized = 'ignored', None
                key = batch.before['source_id'] + ':' + event
                previous = self.connection.execute('SELECT digest FROM sensor_records WHERE event_key=?', (key,)).fetchone()
                if previous is not None:
                    if previous['digest'] != digest:
                        raise ValueError('Zeek UID reused with different content; source investigation required')
                    statistics['duplicates'] += 1
                    continue
                if self.connection.execute('SELECT count(*) FROM sensor_records').fetchone()[0] >= MAX_RECORDS:
                    raise ValueError('Durable sensor record capacity exceeded')
                self.connection.execute('INSERT INTO sensor_records VALUES (?,?,?,?,?,?)',
                                        (key, digest, raw, disposition, json.dumps(normalized) if normalized else None, batch_id))
                statistics[disposition if disposition in ('accepted', 'ignored') else 'rejected'] += 1
            self.connection.execute('UPDATE sensor_batches SET statistics=? WHERE id=?', (json.dumps(statistics), batch_id))
            self.connection.execute('UPDATE sensor_cursor SET body=? WHERE singleton=1', (json.dumps(batch.after),))
            if delivery is not None:
                self.connection.execute('INSERT INTO sensor_deliveries (message_id,digest,batch_id,envelope,received_at) VALUES (?,?,?,?,?)',
                                        (delivery.message_id, delivery.digest, batch_id, json.dumps(delivery.payload), time.time()))
        return statistics

    def pending(self):
        return self.connection.execute("SELECT * FROM sensor_batches WHERE state='pending' ORDER BY id LIMIT 1").fetchone()

    def window(self, batch_id):
        now = time.time()
        source = self.cursor()['source_id']
        records = []
        for row in self.connection.execute("SELECT * FROM sensor_records WHERE disposition='accepted' AND batch_id<=?", (batch_id,)):
            event, digest, _, _ = self._normalize(row['raw'])
            record = self.parser.parse_line(row['raw'].decode('utf-8'))
            if (row['event_key'] != source + ':' + event or row['digest'] != digest or record is None
                    or asdict(record) != json.loads(row['normalized'])):
                raise ValueError('Durable sensor record differs from its captured source bytes')
            if now - self.config.window_sec <= record.timestamp <= now:
                records.append((row['event_key'], record))
        return records

    def plan(self, batch_id, threats, records):
        batch = self.pending()
        if batch is None or batch['id'] != batch_id or time.time() < batch['staged_at']:
            raise ValueError('Sensor analysis clock or pending batch changed')
        statistics = json.loads(batch['statistics'])
        fresh = {key for key, _ in records}
        new_keys = {row['event_key'] for row in self.connection.execute(
            "SELECT event_key FROM sensor_records WHERE batch_id=? AND disposition='accepted'", (batch_id,))}
        statistics.update(window_records=len(records), expired_before_analysis=len(new_keys - fresh))
        digests = {}
        with self.connection:
            for threat in threats:
                keys = [key for key, record in records if record.src_ip == threat.source_ip]
                threat.evidence.raw_indicators['sensor_valid_until'] = max(
                    record.timestamp for _, record in records if record.src_ip == threat.source_ip) + self.config.window_sec
                body, encoded_keys = threat.model_dump_json(), json.dumps(keys)
                digests[threat.event_id] = hashlib.sha256((body + '\n' + encoded_keys).encode()).hexdigest()
                self.connection.execute('INSERT INTO sensor_decisions VALUES (?,?,?,?,?)',
                                        (threat.event_id, batch_id, body, encoded_keys, 'pending'))
            self.connection.execute('UPDATE sensor_batches SET plan=?,planned_at=?,statistics=? WHERE id=? AND plan IS NULL',
                                    (json.dumps(digests), time.time(), json.dumps(statistics), batch_id))

    def decisions(self, batch_id):
        row = self.connection.execute('SELECT plan FROM sensor_batches WHERE id=?', (batch_id,)).fetchone()
        digests = json.loads(row['plan']) if row['plan'] is not None else {}
        decisions = []
        for row in self.connection.execute("SELECT * FROM sensor_decisions WHERE batch_id=? AND outcome='pending' ORDER BY cycle_id", (batch_id,)):
            digest = hashlib.sha256((row['threat'] + '\n' + row['input_keys']).encode()).hexdigest()
            if digests.get(row['cycle_id']) != digest:
                raise ValueError('Durable sensor decision differs from its committed plan')
            decisions.append((row['cycle_id'], ThreatEvent.model_validate_json(row['threat'])))
        return decisions

    def complete(self, cycle_id, outcome):
        with self.connection:
            self.connection.execute("UPDATE sensor_decisions SET outcome=? WHERE cycle_id=? AND outcome='pending'", (outcome, cycle_id))

    def finish(self, batch_id):
        with self.connection:
            if self.decisions(batch_id):
                raise ValueError('Cannot acknowledge a sensor batch with unfinished decisions')
            self.connection.execute("UPDATE sensor_batches SET state='done' WHERE id=? AND plan IS NOT NULL", (batch_id,))
