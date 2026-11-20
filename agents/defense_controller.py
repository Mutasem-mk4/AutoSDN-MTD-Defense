"""Pinned installed-state context and same-epoch recovery; no guessed rollback."""
from __future__ import annotations

import math
import time

from agents.aea.schemas import AuditRecord, MitreMapping
from agents.defense_journal import DefenseJournal
from agents.msa.schemas import MutationProposal, NetworkContext, TopologySnapshot
from agents.qva.agent import QoSVerificationAgent
from agents.qva.schemas import EnforcementResult, VerificationResult, VerificationStatus
from agents.rda.schemas import ThreatEvent
from controller.flow_manager import FlowManager
from controller.mutation_service import require_compiled_proposal


class DefenseController:
    def __init__(self, manager: FlowManager, journal: DefenseJournal, qva: QoSVerificationAgent):
        self.manager, self.journal, self.qva = manager, journal, qva
        self.snapshot = None
        self.sampled_at = 0.0
        self.threat = None

    def state(self) -> dict:
        snapshot = self.manager.save_snapshot()
        active = [MutationProposal.model_validate(proposal) for proposal in snapshot['active_proposals']]
        receipts = snapshot['receipts']
        by_id = {receipt['proposal_id']: receipt for receipt in receipts}
        if len(by_id) != len(receipts) or len({p.proposal_id for p in active}) != len(active):
            raise ValueError('Duplicate installed-state identities')
        if {p.proposal_id for p in active} != {r['proposal_id'] for r in receipts if r['status'] == 'installed'}:
            raise ValueError('Installed proposals and receipts disagree')
        known = {r['proposal']['proposal_id'] for r in self.journal.requests()}
        if any(proposal.proposal_id not in known for proposal in active):
            raise ValueError('Unowned active proposal; operator reconciliation required')
        for proposal in active:
            require_compiled_proposal(proposal, set(), self.qva.network_model)
            self.manager.adopt_receipt(proposal, snapshot, by_id[proposal.proposal_id])
        return snapshot

    async def context(self, threat: ThreatEvent) -> NetworkContext:
        topology = self.manager.get_topology()
        expected = self.qva.network_model.to_dict()
        if (any(topology.get(key) != document for key, document in expected.items())
                or topology.get('connected') != sorted(s.dpid for s in self.qva.network_model.switches.values())):
            raise ValueError('Controller topology/connected switches differ from the frozen model')
        self.snapshot = self.state()
        self.sampled_at, self.threat = time.monotonic(), threat
        return NetworkContext(
            topology=TopologySnapshot.model_validate(expected), host_registry=expected['hosts'],
            active_mutations=[MutationProposal.model_validate(p) for p in self.snapshot['active_proposals']],
            protected_resources=list(self.qva.config.protected_resources), threat_event_id=threat.event_id,
        )

    def enforce_mutation(self, proposal: MutationProposal) -> EnforcementResult:
        if (self.snapshot is None or self.threat is None or time.monotonic() - self.sampled_at > 5
                or proposal.trigger_event_id != self.threat.event_id):
            raise ValueError('Missing, stale or mismatched installed-state context')
        self._evidence_age()
        snapshot, self.snapshot = self.snapshot, None
        active = [MutationProposal.model_validate(p) for p in snapshot['active_proposals']]
        verified = self.qva.verify(proposal, active_proposals=active)
        if verified.status != VerificationStatus.APPROVED:
            raise ValueError('Pinned combined state did not pass deterministic verification')
        self.journal.prepare({'threat': self.threat.model_dump(mode='json'),
                              'proposal': proposal.model_dump(mode='json'),
                              'verification': verified.model_dump(mode='json'), 'snapshot': snapshot})
        self._evidence_age()
        outcome = self.manager.enforce_mutation(proposal, snapshot=snapshot)
        phase = 'installed' if outcome.success else 'rolled_back' if outcome.rollback_triggered else 'uncertain'
        self.journal.event(proposal.proposal_id, phase, outcome.model_dump(mode='json'))
        return outcome

    def _evidence_age(self):
        deadline = self.threat.evidence.raw_indicators.get('sensor_valid_until')
        if deadline is not None and (not math.isfinite(deadline) or time.time() >= deadline):
            raise ValueError('Durable sensor evidence expired before switch submission')

    def recover(self) -> None:
        """On start/stop, observe and retire only journal-owned leases before new work."""
        snapshot = self.state()
        for request in self.journal.requests():
            if request['snapshot']['state_epoch'] != snapshot['state_epoch']:
                raise ValueError('Controller epoch changed; automatic recovery is refused')
        for request in self.journal.requests():
            proposal = MutationProposal.model_validate(request['proposal'])
            receipt = next((r for r in snapshot['receipts'] if r['proposal_id'] == proposal.proposal_id), None)
            self._recover_request(request, proposal, receipt, snapshot)

    def _recover_request(self, request, proposal, receipt, snapshot):
        if receipt is None:
            if self.journal.last_phase(proposal.proposal_id) not in ('requested', 'uncertain', 'recovered_not_installed'):
                raise ValueError('A previously observed receipt disappeared in the same epoch')
            phase, outcome = 'not_installed', EnforcementResult(proposal_id=proposal.proposal_id, success=False,
                                                               error_message='No receipt in the same observed epoch')
        else:
            phase = receipt['status']
            if phase not in ('installed', 'rolled_back', 'expired'):
                raise ValueError('Uncertain receipt; operator reconciliation required')
            self.manager.validate_receipt(receipt, proposal, snapshot, phase)
            if phase == 'installed':
                if not self.manager.rollback(proposal.proposal_id):
                    raise ValueError('Owned recovery rollback could not be verified')
                latest = self.state()
                receipt = next(r for r in latest['receipts'] if r['proposal_id'] == proposal.proposal_id)
                phase = receipt['status']
                if phase not in ('rolled_back', 'expired'):
                    raise ValueError('Recovery rollback did not terminate the owned lease')
                self.manager.validate_receipt(receipt, proposal, latest, phase)
            outcome = EnforcementResult(proposal_id=proposal.proposal_id, success=False, rollback_triggered=phase == 'rolled_back',
                                        receipt_id=receipt['receipt_id'], installed_state_version=receipt['state_version'],
                                        error_message='Recovery observed lease termination: ' + phase)
        self.journal.event(proposal.proposal_id, 'recovered_' + phase, receipt or {})
        if not self.journal.has_audit(request['threat']['event_id']):
            recorded = self.journal.saved_pipeline_audit(request['threat']['event_id'])
            if recorded is not None and (recorded.proposal != proposal
                                         or recorded.trigger != ThreatEvent.model_validate(request['threat'])):
                raise ValueError('Saved pipeline audit differs from the durable request')
            self.journal.audit(recorded or self._recovery_audit(request, proposal, outcome))

    @staticmethod
    def _recovery_audit(request, proposal, outcome):
        threat = ThreatEvent.model_validate(request['threat'])
        return AuditRecord(
            cycle_id=threat.event_id, trigger=threat, proposal=proposal, execution_mode='controller',
            measurement_version=1,
            mitre_mapping=MitreMapping(technique_id=threat.mitre_technique,
                                      technique_name='Network Service Discovery', tactic=threat.mitre_tactic),
            verification=VerificationResult.model_validate(request['verification']), enforcement=outcome,
            human_readable_summary='Recovered interrupted attempt; original completion/latency was not observed. '
                                   + (outcome.error_message or ''),
        )
