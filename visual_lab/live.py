"""Read-only view of one operator-pinned loopback controller, never a browser URL."""
from __future__ import annotations

import json
import os
import re
import stat
import threading
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path

import httpx

from agents.msa.schemas import MutationProposal
from controller.flow_manager import FlowManager
from controller.mutation_service import require_compiled_proposal

MAX_SNAPSHOT_BYTES = 1_048_576
BACKENDS = {'ryu-legacy-lab', 'odl-sr1-candidate'}


def private_text(path: Path) -> str:
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError('Live configuration and token must be regular private files')
    with path.open('rb') as source:
        metadata = os.fstat(source.fileno())
        if not stat.S_ISREG(metadata.st_mode) or (os.name != 'nt' and metadata.st_mode & 0o077):
            raise ValueError('Live configuration and token must be private')
        encoded = source.read(8193)
    if len(encoded) > 8192:
        raise ValueError('Live configuration or token exceeds its size bound')
    return encoded.decode('utf-8')


class LiveController:
    def __init__(self, config_path: Path):
        config = json.loads(private_text(config_path))
        if (not isinstance(config, dict) or set(config) != {'base_url', 'token_file', 'backend'}
                or not isinstance(config['backend'], str) or config['backend'] not in BACKENDS):
            raise ValueError('Specify base_url, token_file and an experimental backend')
        url = httpx.URL(config['base_url'])
        if (url.scheme != 'http' or url.host not in ('127.0.0.1', '::1') or url.path not in ('', '/')
                or url.username or url.password or url.query or url.fragment):
            raise ValueError('Live view requires a pinned loopback HTTP controller or SSH tunnel')
        token_path = Path(config['token_file'])
        token = private_text(token_path if token_path.is_absolute() else config_path.parent / token_path).strip()
        if re.fullmatch(r'[A-Za-z0-9_-]{32,256}', token) is None:
            raise ValueError('A private controller token is required')
        self.backend = config['backend']
        self.lock = threading.Lock()
        self.client = httpx.Client(base_url=url, timeout=3, trust_env=False, follow_redirects=False,
                                   headers={'Authorization': 'Bearer ' + token, 'Accept-Encoding': 'identity'})

    def snapshot(self):
        deadline = time.monotonic() + 3
        with self.lock, self.client.stream('GET', '/api/v1/flows') as response:
            response.raise_for_status()
            if response.headers.get('Content-Encoding', 'identity') != 'identity':
                raise ValueError('Encoded controller snapshots are not supported')
            encoded = bytearray()
            for chunk in response.iter_raw():
                encoded.extend(chunk)
                if len(encoded) > MAX_SNAPSHOT_BYTES or time.monotonic() > deadline:
                    raise ValueError('Controller snapshot exceeds the view size or time bound')
        return observed_document(json.loads(encoded), self.backend)

    def close(self):
        self.client.close()


def observed_document(snapshot, backend):
    if (not isinstance(snapshot, dict) or snapshot.get('verified') is not True
            or type(snapshot.get('state_version')) is not int or snapshot['state_version'] < 0
            or not isinstance(snapshot.get('state_epoch'), str)):
        raise ValueError('Unverified installed state')
    uuid.UUID(snapshot['state_epoch'])
    proposals, receipts = snapshot['active_proposals'], snapshot['receipts']
    if (not isinstance(proposals, list) or len(proposals) > 64
            or not isinstance(receipts, list) or len(receipts) > 1024):
        raise ValueError('Invalid snapshot collections')
    if any(not isinstance(receipt, dict) or receipt.get('verified') is not True
           or receipt.get('status') not in ('installed', 'rolled_back', 'expired')
           or receipt.get('state_epoch') != snapshot['state_epoch']
           or type(receipt.get('state_version')) is not int
           or receipt['state_version'] != snapshot['state_version'] for receipt in receipts):
        raise ValueError('Unverified or inconsistent receipt collection')
    by_id = {receipt['proposal_id']: receipt for receipt in receipts}
    if len(by_id) != len(receipts):
        raise ValueError('Duplicate controller receipts')
    active, reserved_vips = [], set()
    for document in proposals:
        proposal = MutationProposal.model_validate(document)
        require_compiled_proposal(proposal, reserved_vips)
        reserved_vips.update(entry.ip for entry in proposal.arp_entries)
        receipt = by_id[proposal.proposal_id]
        FlowManager.validate_receipt(receipt, proposal, snapshot, 'installed')
        if receipt['state_version'] != snapshot['state_version']:
            raise ValueError('Receipt and snapshot versions differ')
        active.append({'proposal_id': proposal.proposal_id, 'receipt_id': receipt['receipt_id'],
                       'strategy': proposal.strategy_type.value, 'attacker_ip': proposal.attacker_ip,
                       'target_hosts': proposal.target_hosts,
                       'rules': [rule.model_dump(mode='json') for rule in proposal.proposed_changes]})
    identifiers = [proposal['proposal_id'] for proposal in active]
    if (len(set(identifiers)) != len(identifiers)
            or set(identifiers) != {receipt['proposal_id'] for receipt in receipts if receipt['status'] == 'installed'}):
        raise ValueError('Active proposals and installed receipts differ')
    return {'mode': 'observed', 'backend': backend, 'observed_at': datetime.now(UTC).isoformat(),
            'state_epoch': snapshot['state_epoch'], 'state_version': snapshot['state_version'],
            'active_proposals': active, 'active_rule_count': sum(len(proposal['rules']) for proposal in active)}
