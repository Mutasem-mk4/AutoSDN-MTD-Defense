"""HTTP acceptance must never be reported as switch installation."""
import json

import httpx
import pytest
import respx

from agents.msa.compiler import MutationCompiler
from agents.msa.schemas import MutationIntent, MutationProposal, StrategyType
from agents.orchestrator import Orchestrator
from controller.flow_manager import FlowManager
from controller.mutation_service import MUTATION_COOKIE, proposal_digest
from topology.model import DEFAULT_MODEL


def test_http_success_without_installation_receipt_is_not_enforcement_success(monkeypatch):
    # Regression: the old client accepted every 2xx response as installed flows.
    monkeypatch.setenv('AUTOSDN_API_TOKEN', 'a' * 64)
    proposal = MutationCompiler(DEFAULT_MODEL).compile(MutationIntent(
        strategy_type=StrategyType.DECOY_REDIRECT, attacker_ip='10.0.3.99',
        target_ips=['10.0.2.1'], justification='Receipt regression',
    ), 'receipt-test')
    with respx.mock(base_url='http://localhost:8080') as api:
        api.get('/api/v1/flows').mock(return_value=httpx.Response(200, json={
            'state_epoch': '00000000-0000-0000-0000-000000000001',
            'state_version': 0, 'verified': True, 'active_proposals': [],
        }))
        api.post('/api/v1/mutate').mock(return_value=httpx.Response(200, json={
            'proposal_id': proposal.proposal_id, 'applied': 2,
        }))
        manager = FlowManager()
        try:
            outcome = manager.enforce_mutation(proposal)
        finally:
            manager.close()
    assert not outcome.success
    assert not outcome.rollback_triggered


@pytest.mark.parametrize('verified,rollback_expected', [(True, True), (False, False)])
def test_partial_install_failure_reports_rollback_only_with_verified_receipt(monkeypatch, verified, rollback_expected):
    monkeypatch.setenv('AUTOSDN_API_TOKEN', 'a' * 64)
    proposal = MutationCompiler(DEFAULT_MODEL).compile(MutationIntent(
        strategy_type=StrategyType.DECOY_REDIRECT, attacker_ip='10.0.3.99',
        target_ips=['10.0.2.1'], justification='Partial installation regression',
    ), 'failure-test')
    snapshot = {'state_epoch': '00000000-0000-0000-0000-000000000001',
                'state_version': 0, 'verified': True, 'active_proposals': []}
    receipt = {'proposal_id': proposal.proposal_id, 'proposal_digest': proposal_digest(proposal),
               'state_epoch': snapshot['state_epoch'], 'state_version': 1, 'verified': verified,
               'installed_rules': 0, 'status': 'rolled_back' if verified else 'uncertain',
               'receipt_id': '00000000-0000-0000-0000-000000000002', 'cookie': f'{MUTATION_COOKIE | 1:016x}'}
    with respx.mock(base_url='http://localhost:8080') as api:
        api.get('/api/v1/flows').respond(200, json=snapshot)
        api.post('/api/v1/mutate').respond(502, json={'error': 'Switch install failed', 'receipt': receipt})
        manager = FlowManager()
        try:
            outcome = manager.enforce_mutation(proposal)
        finally:
            manager.close()
    assert not outcome.success
    assert outcome.rollback_triggered is rollback_expected
    assert outcome.flows_added == 0


def test_lost_http_response_recovers_installed_receipt_without_blind_rollback(monkeypatch):
    monkeypatch.setenv('AUTOSDN_API_TOKEN', 'a' * 64)
    proposal = MutationCompiler(DEFAULT_MODEL).compile(MutationIntent(
        strategy_type=StrategyType.PATH_REROUTE, attacker_ip='10.0.3.99',
        target_ips=['10.0.2.1'], justification='Response loss regression',
    ), 'response-loss')
    snapshot = {'state_epoch': '00000000-0000-0000-0000-000000000001',
                'state_version': 0, 'verified': True, 'active_proposals': []}
    receipt = {'proposal_id': proposal.proposal_id, 'proposal_digest': proposal_digest(proposal),
               'state_epoch': snapshot['state_epoch'], 'state_version': 1, 'verified': True,
               'installed_rules': len(proposal.proposed_changes), 'status': 'installed',
               'receipt_id': '00000000-0000-0000-0000-000000000002', 'cookie': f'{MUTATION_COOKIE | 1:016x}'}
    with respx.mock(base_url='http://localhost:8080') as api:
        api.get('/api/v1/flows').respond(200, json=snapshot)
        api.post('/api/v1/mutate').mock(side_effect=httpx.ReadTimeout('Response was lost'))
        api.get('/api/v1/receipts/' + proposal.proposal_id).respond(200, json=receipt)
        manager = FlowManager()
        try:
            outcome = manager.enforce_mutation(proposal)
        finally:
            manager.close()
    assert outcome.success and outcome.receipt_id == receipt['receipt_id']
    assert not outcome.rollback_triggered


@pytest.mark.asyncio
async def test_audit_does_not_equate_verified_installation_with_measured_recon_invalidation(
        monkeypatch, tmp_path, threat_event):
    monkeypatch.setenv('AUTOSDN_API_TOKEN', 'a' * 64)
    snapshot = {'state_epoch': '00000000-0000-0000-0000-000000000001',
                'state_version': 0, 'verified': True, 'active_proposals': []}

    async def candidate(threat, _context):
        return MutationCompiler(DEFAULT_MODEL).compile(MutationIntent(
            strategy_type=StrategyType.DECOY_REDIRECT, attacker_ip=threat.source_ip,
            target_ips=threat.target_ips, justification='Audit measurement regression',
        ), threat.event_id)

    def installed_response(request):
        proposal = MutationProposal.model_validate(json.loads(request.content)['proposal'])
        return httpx.Response(200, json={
            'proposal_id': proposal.proposal_id, 'proposal_digest': proposal_digest(proposal),
            'state_epoch': snapshot['state_epoch'], 'state_version': 1, 'verified': True,
            'installed_rules': len(proposal.proposed_changes), 'status': 'installed',
            'receipt_id': '00000000-0000-0000-0000-000000000002', 'cookie': f'{MUTATION_COOKIE | 1:016x}',
        })

    with respx.mock(base_url='http://localhost:8080') as api:
        api.get('/api/v1/flows').respond(200, json=snapshot)
        api.post('/api/v1/mutate').mock(side_effect=installed_response)
        manager = FlowManager()
        orchestrator = Orchestrator(audit_db_path=str(tmp_path / 'audit.db'),
                                    msa_callback=candidate, flow_manager=manager)
        try:
            audit = await orchestrator.handle_threat(threat_event)
        finally:
            orchestrator.close()
            manager.close()
    assert audit.enforcement.success and audit.enforcement.receipt_id
    assert audit.recon_invalidated is None and audit.sessions_disrupted is None
