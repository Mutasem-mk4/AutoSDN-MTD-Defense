"""Compiled intent admission and ownership-scoped, observed flow transactions.

The transport reads actual switches. The caller serializes these operations;
Ryu supplies its green-thread lock. Receipts belong to one controller epoch.
"""
from __future__ import annotations

import hashlib
import json
import math
import secrets
import sqlite3
import time
import uuid
from collections import Counter, deque
from dataclasses import dataclass
from ipaddress import IPv4Address

from agents.msa.compiler import MutationCompiler
from agents.msa.schemas import MutationProposal
from agents.qva.agent import QoSVerificationAgent
from agents.qva.schemas import VerificationStatus
from topology.model import DEFAULT_MODEL, NetworkModel

BASE_COOKIE = 0xA5D0000000000000
MUTATION_COOKIE = 0xA5D1000000000000
COOKIE_MASK = 0xFFFFFFFFFFFFFFFF
OWNER_MASK = 0xFFFF000000000000
CONTROLLER_PORT = 0xFFFFFFFD


class AdmissionError(ValueError):
    def __init__(self, reason, status=409):
        super().__init__(reason)
        self.status = status


class SwitchUnavailable(RuntimeError):
    """A switch operation failed or has no observed completion."""


class InstallationFailure(SwitchUnavailable):
    def __init__(self, reason, receipt):
        super().__init__(reason)
        self.receipt = receipt


@dataclass(frozen=True)
class SwitchFlow:
    dpid: int
    cookie: int
    priority: int
    match: tuple
    actions: tuple
    hard_timeout: int = 0
    idle_timeout: int = 0
    table_id: int = 0


def baseline_flows(dpid, network_model: NetworkModel = DEFAULT_MODEL):
    switch = network_model.switch_by_dpid(dpid)
    if switch is None:
        raise AdmissionError('Unknown switch', 400)
    rules = [SwitchFlow(dpid, BASE_COOKIE, 0, (), ()),
             SwitchFlow(dpid, BASE_COOKIE, 0, (), (), table_id=1)]
    rules.append(SwitchFlow(dpid, BASE_COOKIE, 100, (('eth_type', 2054),),
                            (f'output:{CONTROLLER_PORT}:65535',)))
    for host in network_model.hosts.values():
        if host.switch == switch.name:
            rules.append(SwitchFlow(dpid, BASE_COOKIE, 20,
                                    tuple(sorted({'eth_type': 2048, 'in_port': host.port,
                                                  'ipv4_src': host.ip, 'eth_src': host.mac}.items())),
                                    ('goto:1',)))
        rules.append(SwitchFlow(dpid, BASE_COOKIE, 10,
                                (('eth_type', 2048), ('ipv4_dst', host.ip)),
                                (f'set_field:eth_dst={host.mac}',
                                 f'output:{network_model.next_hop_port(switch.name, host)}'), table_id=1))
    for port in network_model.neighbors(switch.name).values():
        rules.append(SwitchFlow(dpid, BASE_COOKIE, 20,
                                (('eth_type', 2048), ('in_port', port)), ('goto:1',)))
    return rules


def mutation_flows(proposal, cookie, network_model: NetworkModel = DEFAULT_MODEL):
    return [SwitchFlow(network_model.resolve_switch(rule.switch_id).dpid, cookie,
                       rule.priority, tuple(sorted(rule.match_fields.items())),
                       tuple(rule.actions), rule.hard_timeout, rule.idle_timeout, table_id=1)
            for rule in proposal.proposed_changes]


def proposal_digest(proposal):
    payload = json.dumps(proposal.model_dump(mode='json'), sort_keys=True, separators=(',', ':'))
    return hashlib.sha256(payload.encode()).hexdigest()


def _normalized_rules(rules, vip_mapping):
    normalized = []
    for rule in rules:
        record = rule.model_dump(mode='json')
        record['match_fields'] = {field: vip_mapping.get(value, value)
                                  for field, value in record['match_fields'].items()}
        record['actions'] = [
            action.split('=', 1)[0] + '=' + vip_mapping.get(action.split('=', 1)[1], action.split('=', 1)[1])
            if action.startswith('set_field:ipv4_') else action for action in record['actions']
        ]
        normalized.append(record)
    return normalized


def require_compiled_proposal(proposal, reserved_vips, network_model: NetworkModel = DEFAULT_MODEL):
    if proposal.intent is None:
        raise AdmissionError('A compiled MutationIntent is required', 400)
    expected = MutationCompiler(network_model, seed=0).compile(proposal.intent, proposal.trigger_event_id)
    if (proposal.attacker_ip != expected.attacker_ip or proposal.target_hosts != expected.target_hosts
            or proposal.strategy_type != expected.strategy_type):
        raise AdmissionError('Proposal identity does not match its intent', 400)
    mapping = _vip_mapping(proposal.arp_entries, expected.arp_entries, reserved_vips | network_model.used_ips())
    for actual, compiled in ((proposal.proposed_changes, expected.proposed_changes),
                             (proposal.rollback_plan, expected.rollback_plan)):
        if _normalized_rules(actual, mapping) != _normalized_rules(compiled, {}):
            raise AdmissionError('Rules differ from the frozen compiler output', 400)


def _vip_mapping(actual_entries, expected_entries, unavailable):
    if len(actual_entries) != len(expected_entries):
        raise AdmissionError('Proxy ARP entries differ from compiler output', 400)
    mapping = {}
    for actual, expected in zip(actual_entries, expected_entries):
        address = str(IPv4Address(actual.ip))
        zone, suffix = address.rsplit('.', 1)
        if (zone != expected.ip.rsplit('.', 1)[0] or not 50 <= int(suffix) < 200
                or address in unavailable or address in mapping
                or actual.mac != expected.mac or actual.only_for_requester != expected.only_for_requester):
            raise AdmissionError('Invalid, conflicting or unscoped virtual IP', 400)
        mapping[address] = expected.ip
    return mapping


@dataclass
class Receipt:
    proposal: MutationProposal
    receipt_id: str
    cookie: int
    digest: str
    flows: list
    expires_at: float
    status: str = 'installing'
    expires_wall: float = 0.0

    def wire(self, epoch, version):
        return {'proposal_id': self.proposal.proposal_id, 'receipt_id': self.receipt_id,
                'cookie': f'{self.cookie:016x}', 'proposal_digest': self.digest,
                'status': self.status,
                'installed_rules': (len(self.flows) if self.status == 'installed'
                                    else 0 if self.status in ('rolled_back', 'expired') else None),
                'state_epoch': epoch, 'state_version': version,
                'verified': self.status in ('installed', 'rolled_back', 'expired')}


class MutationService:
    def __init__(self, transport, policy_config=None, state_store=None, *,
                 network_model: NetworkModel = DEFAULT_MODEL):
        self.transport = transport
        self.network_model = network_model
        self.qva = QoSVerificationAgent(policy_config, network_model=network_model)
        self.epoch = str(uuid.uuid4())
        self.version = 0
        self.receipts = {}
        self.applied_times = deque()
        self.quarantined = False
        self.state_store = state_store
        self.recovering = state_store is not None
        self.reservations = deque()
        self.last_wall = 0.0
        if state_store is not None:
            saved = state_store.load()
            if saved is not None:
                self._restore(saved)
            self._checkpoint('opened')

    def _document(self):
        return {'format': 1, 'model': self.network_model.to_dict(), 'policy': self.qva.config.model_dump(mode='json'),
                'epoch': self.epoch, 'version': self.version, 'last_wall': self.last_wall,
                'reservations': list(self.reservations),
                'receipts': [{'proposal': receipt.proposal.model_dump(mode='json'),
                              'receipt_id': receipt.receipt_id, 'cookie': receipt.cookie, 'digest': receipt.digest,
                              'status': receipt.status, 'expires_wall': receipt.expires_wall}
                             for receipt in self.receipts.values()]}

    def _checkpoint(self, phase):
        if self.state_store is None:
            return
        try:
            now = time.time()
            if not math.isfinite(now) or now < self.last_wall:
                raise ValueError('Controller wall clock moved backwards; reconciliation required')
            self.last_wall = now
            self.state_store.save(self._document(), phase)
        except (sqlite3.Error, OSError, ValueError, TypeError) as failure:
            self.quarantined = True
            raise SwitchUnavailable('Durable controller checkpoint failed; admission stopped') from failure

    def _restore(self, saved):
        if (saved['format'] != 1 or saved['model'] != self.network_model.to_dict()
                or saved['policy'] != self.qva.config.model_dump(mode='json')):
            raise ValueError('Controller journal model/policy/schema differs from the running contract')
        uuid.UUID(saved['epoch'])
        if type(saved['version']) is not int or saved['version'] < 0 or len(saved['receipts']) > 1024:
            raise ValueError('Invalid saved controller version/capacity')
        if not math.isfinite(saved['last_wall']) or not 0 <= saved['last_wall'] <= time.time():
            raise ValueError('Saved clock cannot be reconciled')
        reservations = saved['reservations']
        if (len(reservations) > 1024 or reservations != sorted(reservations)
                or any(not math.isfinite(stamp) or not 0 < stamp <= saved['last_wall'] for stamp in reservations)):
            raise ValueError('Invalid saved mutation rate window')
        self.epoch, self.version, self.last_wall = saved['epoch'], saved['version'], saved['last_wall']
        self.reservations = deque(reservations)
        for record in saved['receipts']:
            self._restore_receipt(record)

    def _restore_receipt(self, record):
        proposal = MutationProposal.model_validate(record['proposal'])
        require_compiled_proposal(proposal, set(), self.network_model)
        uuid.UUID(record['receipt_id'])
        uuid.UUID(proposal.proposal_id)
        cookie = record['cookie']
        if (type(cookie) is not int or not 0 <= cookie < 2**64 or cookie & OWNER_MASK != MUTATION_COOKIE
                or any(receipt.cookie == cookie for receipt in self.receipts.values())
                or proposal.proposal_id in self.receipts or record['digest'] != proposal_digest(proposal)
                or record['status'] not in ('installing', 'installed', 'removing', 'uncertain', 'expired', 'rolled_back')
                or not math.isfinite(record['expires_wall']) or record['expires_wall'] <= 0):
            raise ValueError('Invalid saved controller receipt')
        self.receipts[proposal.proposal_id] = Receipt(
            proposal, record['receipt_id'], cookie, record['digest'], mutation_flows(proposal, cookie, self.network_model),
            time.monotonic(), record['status'], record['expires_wall'])

    def recover(self):
        """Retire verified journal-owned leases; never resume a saved timer or resend ADDs."""
        if not self.recovering:
            return
        observed = Counter(self.transport.snapshot())
        baseline = self._baseline()
        if baseline - observed:
            self._desynchronized('Recovery baseline is missing or changed')
        observed.subtract(baseline)
        for receipt in self.receipts.values():
            owned = Counter({flow: count for flow, count in observed.items() if flow.cookie == receipt.cookie and count > 0})
            if (owned - Counter(receipt.flows)
                    or owned and receipt.status in ('expired', 'rolled_back')):
                self._desynchronized('Recovery found changed or resurrected owned rules')
            observed.subtract(owned)
        if any(count > 0 for count in observed.values()):
            self._desynchronized('Recovery found unjournaled rules; no deletion performed')
        for receipt in self.receipts.values():
            if receipt.status not in ('rolled_back', 'expired') and not self._remove(receipt):
                raise SwitchUnavailable('Controller recovery cleanup remains uncertain')
        if Counter(self.transport.snapshot()) != baseline:
            self._desynchronized('Controller recovery did not return the exact baseline')
        self.version += 1
        self._checkpoint('recovered')
        self.recovering = False

    def snapshot(self):
        self._reconcile()
        return {'state_epoch': self.epoch, 'state_version': self.version, 'verified': True,
                'active_proposals': [receipt.proposal.model_dump(mode='json')
                                     for receipt in self._active()],
                'receipts': [receipt.wire(self.epoch, self.version) for receipt in self.receipts.values()]}

    def _baseline(self):
        return Counter(flow for switch in self.network_model.switches.values()
                       for flow in baseline_flows(switch.dpid, self.network_model))

    def _active(self):
        return [receipt for receipt in self.receipts.values() if receipt.status == 'installed']

    def _reconcile(self):
        if self.quarantined or self.recovering:
            raise SwitchUnavailable('Controller state is quarantined; operator reconciliation is required')
        observed = Counter(self.transport.snapshot())
        baseline = self._baseline()
        if baseline - observed:
            self._desynchronized('Baseline rules are missing or changed')
        observed.subtract(baseline)
        now = time.monotonic()
        for receipt in [record for record in self.receipts.values()
                        if record.status in ('installed', 'installing')]:
            installed = Counter({flow: count for flow, count in observed.items()
                                 if flow.cookie == receipt.cookie and count > 0})
            if not installed and receipt.status == 'installed' and now >= receipt.expires_at:
                receipt.status = 'expired'
                self.version += 1
                self._checkpoint('expired')
            elif installed != Counter(receipt.flows):
                self._desynchronized('Installed mutation differs from its receipt')
            else:
                observed.subtract(installed)
        if any(count > 0 for count in observed.values()):
            self._desynchronized('Unowned or unexpected switch rules exist')

    def _desynchronized(self, reason):
        self.quarantined = True
        self._checkpoint('quarantined')
        raise SwitchUnavailable(reason)

    def apply(self, proposal, epoch, version):
        self._reconcile()
        if epoch != self.epoch:
            raise AdmissionError('Controller epoch changed; fetch a new snapshot')
        previous = self.receipts.get(proposal.proposal_id)
        if previous:
            if previous.digest != proposal_digest(proposal) or previous.status != 'installed':
                raise AdmissionError('Proposal identifier was already used for different or terminal state')
            return previous.wire(self.epoch, self.version)
        if type(version) is not int or version != self.version:
            raise AdmissionError('Installed state changed; fetch a new snapshot')
        self._admit(proposal)
        cookie = MUTATION_COOKIE | secrets.randbits(48)
        while any(receipt.cookie == cookie for receipt in self.receipts.values()):
            cookie = MUTATION_COOKIE | secrets.randbits(48)
        receipt = Receipt(proposal.model_copy(deep=True), str(uuid.uuid4()), cookie,
                          proposal_digest(proposal), mutation_flows(proposal, cookie, self.network_model),
                          time.monotonic() + proposal.intent.ttl_sec, expires_wall=time.time() + proposal.intent.ttl_sec)
        self.receipts[proposal.proposal_id] = receipt
        if self.state_store is not None:
            self.reservations.append(time.time())
        self._checkpoint('prepared')
        return self._install(receipt)

    def _admit(self, proposal):
        if len(self.receipts) >= 1024:
            raise AdmissionError('Controller receipt capacity reached', 429)
        reserved = {entry.ip for receipt in self._active() for entry in receipt.proposal.arp_entries}
        require_compiled_proposal(proposal, reserved, self.network_model)
        report = self.qva.verify(proposal, active_proposals=[receipt.proposal for receipt in self._active()])
        if report.status != VerificationStatus.APPROVED:
            raise AdmissionError(report.overall_reason, 403)
        window = self.reservations if self.state_store is not None else self.applied_times
        now = time.time() if self.state_store is not None else time.monotonic()
        if self.state_store is not None and now < self.last_wall:
            self._desynchronized('Controller clock moved backwards')
        while window and now - window[0] >= 60:
            window.popleft()
        if len(window) >= self.qva.config.max_mutations_per_minute:
            raise AdmissionError('Mutation rate limit exceeded', 429)

    def _install(self, receipt):
        try:
            self.transport.add(receipt.flows)
            self._reconcile()
        except (SwitchUnavailable, OSError) as exc:
            restored = self._remove(receipt)
            raise InstallationFailure(
                f'Installation failed; ownership rollback verified={restored}: {exc}',
                receipt.wire(self.epoch, self.version),
            ) from exc
        self.applied_times.append(time.monotonic())
        receipt.status = 'installed'
        self.version += 1
        self._checkpoint('installed')
        return receipt.wire(self.epoch, self.version)

    def rollback(self, proposal_id, receipt_id, epoch):
        receipt = self.receipts.get(proposal_id)
        if epoch != self.epoch or receipt is None or receipt.receipt_id != receipt_id:
            raise AdmissionError('Rollback requires a matching receipt from this controller epoch', 403)
        if receipt.status in ('rolled_back', 'expired'):
            if any(flow.cookie == receipt.cookie for flow in self.transport.snapshot()):
                self._desynchronized('Terminal receipt still owns installed rules')
            return receipt.wire(self.epoch, self.version)
        if not self._remove(receipt):
            raise SwitchUnavailable('Ownership rollback could not be verified')
        return receipt.wire(self.epoch, self.version)

    def _remove(self, receipt):
        if self.state_store is not None:
            receipt.status = 'removing'
            self._checkpoint('removing')
        try:
            self.transport.remove(receipt.cookie, {flow.dpid for flow in receipt.flows})
            if any(flow.cookie == receipt.cookie for flow in self.transport.snapshot()):
                raise SwitchUnavailable('Owned flows remain after rollback')
        except (SwitchUnavailable, OSError):
            receipt.status = 'uncertain'
            self.quarantined = True
            self._checkpoint('uncertain')
            return False
        receipt.status = 'rolled_back'
        self.version += 1
        self._checkpoint('rolled_back')
        return True

    def get_receipt(self, proposal_id):
        self._reconcile()
        receipt = self.receipts.get(proposal_id)
        if receipt is None:
            raise AdmissionError('Receipt not found', 404)
        return receipt.wire(self.epoch, self.version)

    def proxy_destination(self, requester, target_ip):
        for receipt in ([] if self.quarantined or self.recovering else self._active()):
            if time.monotonic() >= receipt.expires_at:
                continue
            for entry in receipt.proposal.arp_entries:
                if entry.ip == target_ip and entry.only_for_requester == requester:
                    return entry.mac
        target = self.network_model.host_by_ip(target_ip)
        return target.mac if target else None
