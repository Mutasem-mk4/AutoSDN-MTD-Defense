"""Authenticated client: enforcement succeeds only with an observed receipt."""
from __future__ import annotations

import logging
import os
import time
import uuid
from dataclasses import dataclass

import httpx

from agents.msa.schemas import MutationProposal
from agents.qva.schemas import EnforcementResult
from controller.mutation_service import MUTATION_COOKIE, proposal_digest

LOG = logging.getLogger(__name__)


@dataclass
class FlowManagerConfig:
    ryu_base_url: str = 'http://localhost:8080'
    timeout_sec: float = 20.0
    api_token: str | None = None


class FlowManager:
    def __init__(self, config: FlowManagerConfig | None = None):
        self.config = config or FlowManagerConfig()
        token = self.config.api_token or os.environ.get('AUTOSDN_API_TOKEN', '')
        url = httpx.URL(self.config.ryu_base_url)
        if len(token) < 32 or url.username or url.password or url.query or url.fragment:
            raise ValueError('A controller token and a plain base URL are required')
        if url.scheme != 'https' and (url.scheme != 'http' or url.host not in ('localhost', '127.0.0.1', '::1')):
            raise ValueError('Remote controller connections require HTTPS')
        self._client = httpx.Client(base_url=url, timeout=self.config.timeout_sec, trust_env=False,
                                    headers={'Authorization': 'Bearer ' + token})
        self._receipts = {}

    def save_snapshot(self) -> dict:
        response = self._client.get('/api/v1/flows')
        response.raise_for_status()
        snapshot = response.json()
        if (not isinstance(snapshot, dict) or snapshot.get('verified') is not True
                or type(snapshot.get('state_version')) is not int or snapshot['state_version'] < 0):
            raise ValueError('Controller did not provide verified installed state')
        if not isinstance(snapshot.get('state_epoch'), str):
            raise TypeError('Missing controller epoch')
        uuid.UUID(snapshot['state_epoch'])
        return snapshot

    def enforce_mutation(self, proposal: MutationProposal, *, snapshot: dict | None = None) -> EnforcementResult:
        started = time.monotonic()
        try:
            snapshot = self.save_snapshot() if snapshot is None else snapshot
            payload = {'proposal': proposal.model_dump(mode='json'),
                       'state_epoch': snapshot['state_epoch'], 'state_version': snapshot['state_version']}
            try:
                response = self._client.post('/api/v1/mutate', json=payload)
                if response.status_code == 502:
                    failure = response.json()
                    receipt = failure['receipt']
                    self.validate_receipt(receipt, proposal, snapshot, 'rolled_back')
                    return EnforcementResult(
                        proposal_id=proposal.proposal_id, success=False, rollback_triggered=True,
                        error_message=failure['error'], receipt_id=receipt['receipt_id'],
                        installed_state_version=receipt['state_version'],
                        enforcement_latency_ms=(time.monotonic() - started) * 1000,
                    )
                response.raise_for_status()
            except httpx.TransportError:
                # A lost HTTP response may follow a successful transaction. Read, never blindly delete.
                response = self._client.get('/api/v1/receipts/' + proposal.proposal_id)
                response.raise_for_status()
            receipt = response.json()
            self.validate_receipt(receipt, proposal, snapshot, 'installed')
            self._receipts[proposal.proposal_id] = receipt
            return EnforcementResult(
                proposal_id=proposal.proposal_id, success=True,
                flows_added=len(proposal.proposed_changes),
                enforcement_latency_ms=(time.monotonic() - started) * 1000,
                receipt_id=receipt['receipt_id'], installed_state_version=receipt['state_version'],
            )
        except (httpx.HTTPError, ValueError, TypeError, KeyError) as exc:
            LOG.error('Enforcement could not be verified: %s', exc)
            return EnforcementResult(proposal_id=proposal.proposal_id, success=False,
                                     enforcement_latency_ms=(time.monotonic() - started) * 1000,
                                     error_message=str(exc))

    @staticmethod
    def validate_receipt(receipt, proposal, snapshot, expected_status):
        if (not isinstance(receipt, dict) or receipt.get('verified') is not True
                or receipt.get('status') != expected_status or receipt.get('proposal_id') != proposal.proposal_id
                or receipt.get('proposal_digest') != proposal_digest(proposal)
                or receipt.get('state_epoch') != snapshot['state_epoch']
                or type(receipt.get('installed_rules')) is not int
                or receipt['installed_rules'] != (len(proposal.proposed_changes) if expected_status == 'installed' else 0)
                or type(receipt.get('state_version')) is not int
                or receipt['state_version'] < snapshot['state_version']):
            raise ValueError('Missing or mismatched switch installation receipt')
        if not isinstance(receipt.get('receipt_id'), str):
            raise TypeError('Missing receipt identity')
        uuid.UUID(receipt['receipt_id'])
        cookie = receipt['cookie']
        if not isinstance(cookie, str) or len(cookie) != 16 or int(cookie, 16) >> 48 != MUTATION_COOKIE >> 48:
            raise ValueError('Invalid receipt ownership cookie')

    def rollback(self, proposal_id: str) -> bool:
        receipt = self._receipts.get(proposal_id)
        if receipt is None:
            return False

        try:
            response = self._client.post('/api/v1/rollback', json={
                'proposal_id': proposal_id, 'receipt_id': receipt['receipt_id'],
                'state_epoch': receipt['state_epoch'],
            })
            response.raise_for_status()
            outcome = response.json()
            return (isinstance(outcome, dict) and outcome.get('verified') is True
                    and outcome.get('status') in ('rolled_back', 'expired')
                    and outcome.get('receipt_id') == receipt['receipt_id']
                    and outcome.get('state_epoch') == receipt['state_epoch']
                    and outcome.get('installed_rules') == 0)
        except (httpx.HTTPError, ValueError, TypeError):
            LOG.exception('Receipt-scoped rollback could not be verified')
            return False

    def adopt_receipt(self, proposal: MutationProposal, snapshot: dict, receipt: dict) -> None:
        """Restore ownership only from matching, observed installed state."""
        self.validate_receipt(receipt, proposal, snapshot, 'installed')
        self._receipts[proposal.proposal_id] = receipt

    def get_topology(self) -> dict:
        response = self._client.get('/api/v1/topology')
        response.raise_for_status()
        return response.json()

    def get_hosts(self) -> list:
        response = self._client.get('/api/v1/hosts')
        response.raise_for_status()
        return response.json()

    def health_check(self) -> bool:
        try:
            response = self._client.get('/api/v1/health')
            response.raise_for_status()
            result = response.json()
            return isinstance(result, dict) and result.get('status') == 'ready'
        except (httpx.HTTPError, ValueError, TypeError):
            return False

    def close(self):
        self._client.close()
