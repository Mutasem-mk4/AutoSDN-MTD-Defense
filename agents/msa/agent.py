"""MSA chooses a high-level intent; the topology compiler produces flow rules."""
from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import math
import os
import time

from agents.msa.compiler import CompilationError, MutationCompiler
from agents.msa.schemas import (
    MutationIntent,
    MutationProposal,
    NetworkContext,
    StrategyGeneration,
    StrategyType,
)
from agents.rda.schemas import ThreatEvent
from topology.model import DEFAULT_MODEL, NetworkModel

LOG = logging.getLogger(__name__)

MSA_SYSTEM_PROMPT = """You are the MTD Strategy Agent in AutoSDN-MTD.
Choose a minimal, justified MutationIntent to counter the detected reconnaissance.
Return ONLY JSON matching the supplied MutationIntent schema.
Never output OpenFlow rules, match fields, actions, MAC addresses, switch DPIDs,
switch IDs, output ports, rollback rules, or impact estimates. A deterministic
compiler resolves all forwarding details and QVA computes the impact.

Choose only decoy_redirect, ip_mutation, or path_reroute.
Use the threat source as attacker_ip and known, unprotected hosts as target_ips.
Never target the attacker, management hosts, or decoys.
decoy_redirect supports exactly one target; prefer it for ambiguous threats.
path_reroute requires a target on a different switch from the attacker.
Preserve legitimate sessions and consider recent mutations.
If verification feedback is supplied, adjust the intent to resolve its reasons.
Explain why the intent counters the observed threat.
"""

MUTATION_INTENT_SCHEMA = MutationIntent.model_json_schema()


class MSAConfig:
    """Configuration for the MSA agent."""
    def __init__(
        self,
        model: str = "claude-sonnet-4-20250514",
        max_tokens: int = 2048,
        api_key: str | None = None,
        timeout_sec: float = 10.0,
        max_requests: int = 3,
    ):
        self.model = model
        self.max_tokens = max_tokens
        self.api_key = api_key if api_key is not None else os.getenv('ANTHROPIC_API_KEY', '')
        self.timeout_sec = timeout_sec
        self.max_requests = max_requests
        if (not isinstance(model, str) or not model.strip() or len(model) > 128
                or type(max_tokens) is not int or not 32 <= max_tokens <= 2048
                or type(max_requests) is not int or not 1 <= max_requests <= 100
                or not math.isfinite(timeout_sec) or not .05 <= timeout_sec <= 20):
            raise ValueError('Invalid bounded MSA settings')


class MTDStrategyAgent:
    """Choose LLM or fallback intents and compile them before sending to QVA."""

    def __init__(self, config: MSAConfig | None = None, *, reserve_request=None,
                 network_model: NetworkModel = DEFAULT_MODEL):
        self.config = config or MSAConfig()
        self.compiler = MutationCompiler(network_model)
        self._closed = False
        self._requests = 0
        self._reserve_request = reserve_request
        self.generations: list[StrategyGeneration] = []
        LOG.info(f'MSA initialized (model={self.config.model})')

    async def generate_proposal(
        self,
        threat_event: ThreatEvent,
        network_context: NetworkContext | None = None,
    ) -> MutationProposal:
        """Compile an intent, falling back on unavailable or invalid LLM output."""
        if self._closed:
            raise ValueError('MSA is closed')
        if not threat_event.target_ips:
            raise CompilationError('Observed threat targets are required; no arbitrary fallback target is allowed')
        if self.generations and self.generations[-1].trigger_event_id != threat_event.event_id:
            self.generations.clear()
        trace = StrategyGeneration(trigger_event_id=threat_event.event_id,
                                   requested_model=self.config.model if self.config.api_key else None)
        started = time.monotonic()
        try:
            return await self._generate(threat_event, network_context, trace)
        finally:
            trace.elapsed_ms = (time.monotonic() - started) * 1000
            self.generations.append(trace)
            self.generations[:] = self.generations[-3:]

    async def _generate(self, threat_event, network_context, trace):
        response = await self._call_llm(self._build_prompt(threat_event, network_context), trace)
        if response is not None:
            try:
                intent = self._parse_response(response)
                if intent.attacker_ip != threat_event.source_ip:
                    raise ValueError('Intent attacker_ip must match the threat source')
                if not set(intent.target_ips).issubset(threat_event.target_ips):
                    raise ValueError('Intent targets must be observed in the triggering threat')
                proposal = self.compiler.compile(intent, threat_event.event_id)
                trace.source, trace.reason = 'llm', 'accepted'
                return proposal
            except (ValueError, TypeError):
                trace.reason = 'invalid_intent'
                LOG.warning('LLM intent rejected; using rule-based intent')
        intent = self._mock_intent(threat_event, network_context)
        return self.compiler.compile(intent, threat_event.event_id)

    def _build_prompt(self, threat: ThreatEvent, context: NetworkContext | None) -> str:
        hosts = [
            {'ip': host.ip, 'role': host.role}
            for host in self.compiler.model.hosts.values()
        ]
        prompt = {
            'threat': threat.model_dump(mode='json'),
            'known_hosts': hosts,
            'protected_resources': context.protected_resources if context else [],
            'active_sessions': [
                session.model_dump(mode='json') for session in context.active_sessions
            ] if context else [],
            'recent_mutations': context.recent_mutations if context else [],
            'verification_feedback': context.verification_feedback if context else '',
            'intent_schema': MUTATION_INTENT_SCHEMA,
        }
        return json.dumps(prompt)

    def _reserve(self, event_id):
        if self._reserve_request is not None:
            return self._reserve_request(event_id)
        if self._requests >= self.config.max_requests:
            return None
        self._requests += 1
        return self._requests

    async def _call_llm(self, user_prompt: str, trace: StrategyGeneration) -> dict | None:
        prompt = user_prompt.encode()
        trace.prompt_bytes, trace.prompt_sha256 = len(prompt), hashlib.sha256(prompt).hexdigest()
        if not self.config.api_key:
            return None
        if len(prompt) > 32768:
            trace.reason = 'prompt_too_large'
            return None
        trace.request_number = self._reserve(trace.trigger_event_id)
        if trace.request_number is None:
            trace.reason = 'budget_exhausted'
            return None
        trace.reason = 'interrupted'
        try:
            import anthropic
        except ImportError:
            trace.reason = 'sdk_unavailable'
            return None
        try:
            async with asyncio.timeout(self.config.timeout_sec):
                async with anthropic.AsyncAnthropic(
                    api_key=self.config.api_key, base_url='https://api.anthropic.com',
                    max_retries=0, timeout=self.config.timeout_sec,
                    http_client=anthropic.DefaultAsyncHttpxClient(follow_redirects=False),
                ) as client:
                    message = await client.messages.create(
                        model=self.config.model, max_tokens=self.config.max_tokens,
                        system=MSA_SYSTEM_PROMPT,
                        messages=[{'role': 'user', 'content': user_prompt}],
                    )
            trace.returned_model = message.model[:128]
            trace.input_tokens, trace.output_tokens = message.usage.input_tokens, message.usage.output_tokens
            response_text = ''.join(block.text for block in message.content if block.type == 'text')
            if message.stop_reason != 'end_turn' or len(response_text.encode()) > 32768:
                raise ValueError('Incomplete or oversized intent response')
            return self._decode_response(response_text)
        except (TimeoutError, anthropic.APITimeoutError):
            trace.reason = 'timeout'
        except anthropic.APIError:
            trace.reason = 'api_error'
        except (ValueError, TypeError, RecursionError):
            trace.reason = 'invalid_response'
        LOG.warning('LLM did not produce an intent (%s); using rule-based intent', trace.reason)
        return None

    @staticmethod
    def _decode_response(response_text: str) -> dict:
        if '```' in response_text:
            response_text = response_text.split('```', 2)[1]
            response_text = response_text.removeprefix('json')
        return json.loads(response_text.strip())

    @staticmethod
    def _parse_response(response: dict) -> MutationIntent:
        if not isinstance(response, dict):
            raise TypeError('Expected a MutationIntent JSON object')
        unexpected_fields = set(response) - set(MutationIntent.model_fields)
        if unexpected_fields:
            raise ValueError(f'Unexpected intent fields: {sorted(unexpected_fields)}')
        return MutationIntent.model_validate({**response, 'source': 'llm'})

    def _mock_intent(self, threat: ThreatEvent, context: NetworkContext | None) -> MutationIntent:
        protected = set(context.protected_resources) if context else set()
        candidates = threat.target_ips
        for ip in candidates:
            host = self.compiler.model.host_by_ip(ip)
            if (host and host.role not in ('management', 'decoy', 'attacker')
                    and ip != threat.source_ip and ip not in protected):
                return MutationIntent(
                    strategy_type=StrategyType.DECOY_REDIRECT,
                    attacker_ip=threat.source_ip, target_ips=[ip],
                    justification=(
                        f'Redirect reconnaissance from {threat.source_ip} against {ip} '
                        f'to a decoy while preserving legitimate forwarding. {threat.evidence.summary}'
                    ),
                )
        raise CompilationError('No known, unprotected mutation target is available')

    def close(self) -> None:
        # Each asynchronous request owns/closes its HTTP client before returning.
        self._closed = True
