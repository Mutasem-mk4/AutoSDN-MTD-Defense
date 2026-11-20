"""Explicit runner mode and crash-conservative per-journal API request allowance."""
import hashlib
import json
import os
import time
from dataclasses import asdict, dataclass

from agents.msa.agent import MSA_SYSTEM_PROMPT, MUTATION_INTENT_SCHEMA, MSAConfig


@dataclass(frozen=True)
class StrategySettings:
    mode: str = 'rule_based'
    model: str | None = None
    max_requests: int = 3
    max_tokens: int = 512
    timeout_sec: float = 10

    def config(self):
        if self.mode not in ('rule_based', 'llm'):
            raise ValueError('MSA mode must be rule_based or llm')
        if self.mode == 'rule_based':
            if self.model is not None:
                raise ValueError('Select llm mode explicitly before setting a model')
            return MSAConfig(api_key='')
        if self.model is None or not os.getenv('ANTHROPIC_API_KEY', '').strip():
            raise ValueError('LLM mode requires an explicit model and private ANTHROPIC_API_KEY')
        return MSAConfig(model=self.model, api_key=os.environ['ANTHROPIC_API_KEY'],
                         max_tokens=self.max_tokens, timeout_sec=self.timeout_sec,
                         max_requests=self.max_requests)


class StrategyBudget:
    def __init__(self, connection, settings):
        self.connection, self.settings = connection, settings
        contract = asdict(settings) if settings.mode == 'llm' else {'mode': 'rule_based'}
        contract.update(version=1, sampling='provider_default', sdk_retries=0, max_prompt_bytes=32768,
                        max_response_text_bytes=32768,
                        prompt_sha256=hashlib.sha256(MSA_SYSTEM_PROMPT.encode()).hexdigest(),
                        schema_sha256=hashlib.sha256(json.dumps(MUTATION_INTENT_SCHEMA, sort_keys=True).encode()).hexdigest())
        encoded = json.dumps(contract, sort_keys=True)
        connection.executescript('''
            CREATE TABLE IF NOT EXISTS msa_runtime (singleton INTEGER PRIMARY KEY CHECK(singleton=1), contract TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS msa_calls (number INTEGER PRIMARY KEY, event_id TEXT NOT NULL, reserved_at REAL NOT NULL);
        ''')
        saved = connection.execute('SELECT contract FROM msa_runtime WHERE singleton=1').fetchone()
        if saved is None:
            if connection.execute('SELECT 1 FROM msa_calls LIMIT 1').fetchone():
                raise ValueError('Durable MSA allowance has no settings contract; reconcile before restart')
            occupied = any(connection.execute('SELECT 1 FROM ' + table + ' LIMIT 1').fetchone()
                           for table in ('sensor_records', 'sensor_decisions', 'defense_requests', 'defense_audits'))
            if occupied and settings.mode != 'rule_based':
                raise ValueError('Legacy rule-based journal cannot switch to LLM; explicit migration required')
            with connection:
                connection.execute('INSERT INTO msa_runtime VALUES (1,?)', (encoded,))
        elif saved['contract'] != encoded:
            raise ValueError('Durable MSA settings changed; explicit migration required')

    def reserve(self, event_id):
        with self.connection:
            used = self.connection.execute('SELECT count(*) FROM msa_calls').fetchone()[0]
            if used >= self.settings.max_requests:
                return None
            cursor = self.connection.execute('INSERT INTO msa_calls (event_id,reserved_at) VALUES (?,?)', (event_id, time.time()))
        return cursor.lastrowid


def add_strategy_arguments(parser):
    parser.add_argument('--msa-mode', choices=('rule_based', 'llm'), default='rule_based')
    parser.add_argument('--msa-model')
    parser.add_argument('--msa-max-requests', type=int, default=3)
    parser.add_argument('--msa-max-tokens', type=int, default=512)
    parser.add_argument('--msa-timeout', type=float, default=10)


def strategy_settings(arguments):
    return StrategySettings(arguments.msa_mode, arguments.msa_model, arguments.msa_max_requests,
                            arguments.msa_max_tokens, arguments.msa_timeout)
