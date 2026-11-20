"""Tests for the intent-only MSA and deterministic compilation boundary."""
import asyncio
import json

import anthropic
import httpx
import httpx2
import pytest

from agents.msa.agent import MSAConfig, MTDStrategyAgent
from agents.msa.compiler import CompilationError
from agents.msa.schemas import MutationIntent, NetworkContext, StrategyType
from agents.qva.verifier import ForwardingVerifier
from topology.model import DEFAULT_MODEL


@pytest.mark.asyncio
@pytest.mark.parametrize('target_ips, expected_target', [
    (['10.0.2.1'], '10.0.2.1'),
    (['10.0.1.100', '10.0.2.200', '10.0.3.99', '10.0.2.2'], '10.0.2.2'),
])
async def test_fallback_compiles_safe_target_from_threat(threat_event, target_ips, expected_target):
    threat_event.target_ips = target_ips
    msa = MTDStrategyAgent(MSAConfig(api_key=''))
    proposal = await msa.generate_proposal(threat_event)

    assert isinstance(proposal.intent, MutationIntent)
    assert proposal.intent.source == 'rule_based'
    assert proposal.attacker_ip == threat_event.source_ip
    assert proposal.target_hosts == [expected_target]
    assert proposal.trigger_event_id == threat_event.event_id
    assert proposal.strategy_type == StrategyType.DECOY_REDIRECT
    assert len(proposal.proposed_changes) == len(proposal.rollback_plan) == 2
    verifier = ForwardingVerifier(DEFAULT_MODEL)
    forward = verifier.trace(DEFAULT_MODEL.hosts['atk1'], expected_target, proposal.proposed_changes)
    reverse = verifier.trace(DEFAULT_MODEL.hosts['decoy1'], proposal.attacker_ip, proposal.proposed_changes)
    assert forward.delivered_to == 'decoy1'
    assert reverse.delivered_to == 'atk1'
    assert reverse.final_src == expected_target
    for rule, rollback in zip(proposal.proposed_changes, proposal.rollback_plan):
        assert rule.hard_timeout == proposal.intent.ttl_sec
        assert rollback.action.value == 'delete'
        assert rollback.match_fields == rule.match_fields
        assert rollback.priority == rule.priority
        assert rollback.switch_id == rule.switch_id


@pytest.mark.asyncio
async def test_fallback_skips_context_protected_targets(threat_event):
    threat_event.target_ips = ['10.0.2.1', '10.0.2.2']
    proposal = await MTDStrategyAgent(MSAConfig(api_key='')).generate_proposal(
        threat_event, NetworkContext(protected_resources=['10.0.2.1']),
    )
    assert proposal.target_hosts == ['10.0.2.2']


@pytest.mark.asyncio
@pytest.mark.parametrize('source_ip, target_ips', [
    ('10.0.3.99', ['10.0.1.100', '10.0.2.200', '10.0.3.99']),
    ('10.0.3.99', ['10.9.9.9']),
    ('10.0.3.99', []),
    ('10.9.9.9', ['10.0.2.1']),
])
async def test_unrealizable_fallback_fails_explicitly(threat_event, source_ip, target_ips):
    threat_event.source_ip = source_ip
    threat_event.target_ips = target_ips
    with pytest.raises(CompilationError):
        await MTDStrategyAgent(MSAConfig(api_key='')).generate_proposal(threat_event)


@pytest.mark.asyncio
@pytest.mark.parametrize('strategy, rule_count', [
    (StrategyType.DECOY_REDIRECT, 2),
    (StrategyType.IP_MUTATION, 3),
    (StrategyType.PATH_REROUTE, 1),
])
async def test_llm_intents_compile_all_supported_strategies(threat_event, llm_response, strategy, rule_count):
    intent = MutationIntent(
        strategy_type=strategy, attacker_ip=threat_event.source_ip,
        target_ips=threat_event.target_ips, justification='Counter the observed scan', ttl_sec=120,
    )
    llm_response('```json\n' + intent.model_dump_json() + '\n```')
    msa = MTDStrategyAgent(MSAConfig(api_key='test-key'))
    try:
        proposal = await msa.generate_proposal(threat_event)
    finally:
        msa.close()

    assert proposal.intent.source == 'llm'
    assert proposal.strategy_type == strategy
    assert proposal.trigger_event_id == threat_event.event_id
    assert len(proposal.proposed_changes) == rule_count
    assert len(proposal.rollback_plan) == rule_count
    assert all(rule.hard_timeout == 120 for rule in proposal.proposed_changes)
    assert not ForwardingVerifier(DEFAULT_MODEL).validate_rules(proposal.proposed_changes)
    if strategy == StrategyType.IP_MUTATION:
        assert proposal.proposed_changes[0].actions == []
        assert proposal.arp_entries[0].ip not in DEFAULT_MODEL.used_ips()
        assert proposal.arp_entries[0].only_for_requester == threat_event.source_ip


@pytest.mark.asyncio
@pytest.mark.parametrize('invalid_response', [
    'not JSON',
    '[]',
    '{}',
    {'strategy_type': 'address_rotation'},
    {'attacker_ip': '10.0.1.1'},
    {'target_ips': ['10.9.9.9']},
    {'target_ips': ['10.0.2.2']},
    {'target_ips': ['10.0.2.1', '10.0.2.2']},
    {'strategy_type': 'path_reroute', 'target_ips': ['10.0.3.1']},
    {'proposed_changes': [{'switch_id': 's1', 'actions': ['output:999']}]},
])
async def test_invalid_llm_output_falls_back_to_compiled_intent(threat_event, llm_response, invalid_response):
    response = {
        'strategy_type': 'decoy_redirect', 'attacker_ip': threat_event.source_ip,
        'target_ips': threat_event.target_ips, 'justification': 'Counter scan',
    }
    response_text = json.dumps({**response, **invalid_response}) if isinstance(invalid_response, dict) else invalid_response
    llm_response(response_text)
    msa = MTDStrategyAgent(MSAConfig(api_key='test-key'))
    try:
        proposal = await msa.generate_proposal(threat_event)
    finally:
        msa.close()

    assert proposal.intent.source == 'rule_based'
    assert proposal.attacker_ip == threat_event.source_ip
    assert proposal.target_hosts == threat_event.target_ips
    assert len(proposal.proposed_changes) == 2
    assert not ForwardingVerifier(DEFAULT_MODEL).validate_rules(proposal.proposed_changes)


@pytest.mark.asyncio
async def test_api_failure_falls_back_to_compiled_intent(monkeypatch, threat_event):
    async def unavailable_api(_client, **_kwargs):
        raise anthropic.APIConnectionError(request=httpx.Request('POST', 'https://example.invalid'))
    monkeypatch.setattr(anthropic.resources.messages.AsyncMessages, 'create', unavailable_api)
    msa = MTDStrategyAgent(MSAConfig(api_key='test-key'))
    try:
        proposal = await msa.generate_proposal(threat_event)
    finally:
        msa.close()
    assert proposal.intent.source == 'rule_based'
    assert proposal.target_hosts == threat_event.target_ips
    assert len(proposal.proposed_changes) == 2
    assert msa.generations[-1].reason == 'api_error'


@pytest.mark.asyncio
async def test_total_inference_deadline_cancels_request_without_blocking_loop(monkeypatch, threat_event):
    cancelled, pulse = asyncio.Event(), asyncio.Event()
    async def stalled_request(_client, **_request):
        asyncio.get_running_loop().call_soon(pulse.set)
        try:
            await asyncio.Event().wait()
        finally:
            cancelled.set()
    monkeypatch.setattr(anthropic.resources.messages.AsyncMessages, 'create', stalled_request)
    msa = MTDStrategyAgent(MSAConfig(api_key='test-key', timeout_sec=.2))
    try:
        proposal = await asyncio.wait_for(msa.generate_proposal(threat_event), 3)
    finally:
        msa.close()
    assert proposal.intent.source == 'rule_based' and msa.generations[-1].reason == 'timeout'
    assert pulse.is_set() and cancelled.is_set()


@pytest.mark.asyncio
async def test_oversized_prompt_uses_no_api_allowance(monkeypatch, threat_event, llm_response):
    def forbidden_request(_prompt):
        raise AssertionError('Oversized input must not reach provider')
    llm_response(forbidden_request)
    msa = MTDStrategyAgent(MSAConfig(api_key='test-key'))
    proposal = await msa.generate_proposal(threat_event, NetworkContext(verification_feedback='x' * 32768))
    assert proposal.intent.source == 'rule_based'
    assert msa.generations[-1].reason == 'prompt_too_large'
    assert msa.generations[-1].request_number is None


@pytest.mark.asyncio
async def test_provider_failure_body_is_not_copied_into_logs(monkeypatch, threat_event, caplog):
    async def rejected_request(_client, **_request):
        raise anthropic.APIStatusError('private-canary-token', response=httpx.Response(429,
            request=httpx.Request('POST', 'https://example.invalid')), body={'secret': 'private-canary-token'})
    monkeypatch.setattr(anthropic.resources.messages.AsyncMessages, 'create', rejected_request)
    msa = MTDStrategyAgent(MSAConfig(api_key='test-key'))
    proposal = await msa.generate_proposal(threat_event)
    assert proposal.intent.source == 'rule_based' and msa.generations[-1].reason == 'api_error'
    assert 'private-canary-token' not in caplog.text


@pytest.mark.asyncio
@pytest.mark.parametrize('status', [429, 500])
async def test_sdk_sends_only_one_request_and_pins_provider_origin(monkeypatch, threat_event, status):
    requests = []
    async def unavailable_endpoint(_transport, request, **_options):
        requests.append(request)
        return httpx2.Response(status, request=request, json={
            'type': 'error', 'error': {'type': 'api_error', 'message': 'Boundary failure'}})
    monkeypatch.setenv('ANTHROPIC_BASE_URL', 'https://unexpected.invalid')
    monkeypatch.setattr(httpx2.AsyncClient, 'send', unavailable_endpoint)
    msa = MTDStrategyAgent(MSAConfig(api_key='test-key'))
    proposal = await msa.generate_proposal(threat_event)
    assert proposal.intent.source == 'rule_based' and msa.generations[-1].reason == 'api_error'
    assert len(requests) == 1 and str(requests[0].url) == 'https://api.anthropic.com/v1/messages'


@pytest.mark.asyncio
async def test_oversized_valid_intent_response_is_rejected(threat_event, llm_response):
    intent = MutationIntent(strategy_type=StrategyType.DECOY_REDIRECT, attacker_ip=threat_event.source_ip,
                            target_ips=threat_event.target_ips, justification='x' * 32768)
    llm_response(intent.model_dump_json())
    msa = MTDStrategyAgent(MSAConfig(api_key='test-key'))
    proposal = await msa.generate_proposal(threat_event)
    assert proposal.intent.source == 'rule_based' and msa.generations[-1].reason == 'invalid_response'


@pytest.mark.asyncio
async def test_real_sdk_parses_http_response_into_compiled_intent_and_usage(monkeypatch, threat_event):
    intent = MutationIntent(strategy_type=StrategyType.PATH_REROUTE, attacker_ip=threat_event.source_ip,
                            target_ips=threat_event.target_ips, justification='Transport boundary control')
    async def provider_response(_transport, request, **_options):
        submitted = json.loads(request.content)
        assert submitted['max_tokens'] == 512 and 'temperature' not in submitted
        return httpx2.Response(200, request=request, json={
            'id': 'local-boundary-response', 'type': 'message', 'role': 'assistant', 'model': 'test-model-revision',
            'content': [{'type': 'text', 'text': intent.model_dump_json()}],
            'stop_reason': 'end_turn', 'stop_sequence': None, 'usage': {'input_tokens': 23, 'output_tokens': 47}})
    monkeypatch.setattr(httpx2.AsyncClient, 'send', provider_response)
    msa = MTDStrategyAgent(MSAConfig(api_key='test-key', max_tokens=512))
    proposal = await msa.generate_proposal(threat_event)
    assert proposal.intent.source == 'llm' and proposal.strategy_type == StrategyType.PATH_REROUTE
    trace, = msa.generations
    assert trace.reason == 'accepted' and trace.returned_model == 'test-model-revision'
    assert (trace.input_tokens, trace.output_tokens) == (23, 47)
    assert not ForwardingVerifier(DEFAULT_MODEL).validate_rules(proposal.proposed_changes)
