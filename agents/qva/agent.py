"""QVA computes forwarding safety and impact without LLM reasoning."""
from __future__ import annotations

import logging
from ipaddress import IPv4Address, IPv4Network

from agents.msa.schemas import MutationProposal, Session
from agents.qva.policies import PolicyConfig
from agents.qva.rule_contract import RuleContract
from agents.qva.schemas import PolicyCheckResult, VerificationResult, VerificationStatus
from agents.qva.verifier import ForwardingVerifier, VerificationReport
from topology.model import DEFAULT_MODEL, NetworkModel

LOG = logging.getLogger(__name__)


class QoSVerificationAgent:
    """The deterministic safety boundary before mutations reach the network."""

    def __init__(self, config: PolicyConfig | None = None, *, network_model: NetworkModel = DEFAULT_MODEL):
        self.config = config if config is not None else PolicyConfig.from_yaml()
        self.network_model = network_model
        self.verifier = ForwardingVerifier(network_model)
        self.rule_contract = RuleContract(network_model)
        LOG.info('QVA initialized (deterministic mode)')

    def verify(self, proposal: MutationProposal,
               active_sessions: list[Session] | None = None,
               *, active_proposals: list[MutationProposal] | None = None) -> VerificationResult:
        """Verify the candidate together with caller-supplied, currently installed mutations.

        The caller owns expiry, receipts and concurrency. This method makes no
        claim that an absent snapshot represents the current data plane.
        """
        try:
            report = self._verify_state([*(active_proposals or []), proposal], active_sessions or [])
            if not proposal.proposed_changes:
                report.invalid_rules.append('Mutation proposal must contain at least one rule')
        except (ValueError, TypeError) as exc:
            return VerificationResult(
                proposal_id=proposal.proposal_id, status=VerificationStatus.HARD_REJECT,
                overall_reason=f'Invalid flow rule: {exc}',
            )
        verification = self._report_result(proposal, report)
        LOG.info(f'Proposal {proposal.proposal_id} {verification.status.value}: {verification.overall_reason}')
        return verification

    def _verify_state(self, proposals: list[MutationProposal], sessions: list[Session]) -> VerificationReport:
        rules = [rule for proposal in proposals for rule in proposal.proposed_changes]
        errors = self.rule_contract.validate(rules) + self._endpoint_errors(proposals, sessions)
        if len(rules) > self.config.max_affected_flows:
            errors.append(f'{len(rules)} active/candidate rules exceed maximum {self.config.max_affected_flows}')
        if errors:
            return VerificationReport(invalid_rules=errors)
        rule_switches = {self.network_model.resolve_switch(rule.switch_id).dpid for rule in rules}
        if len(rule_switches) > self.config.max_affected_switches:
            return VerificationReport(invalid_rules=[
                f'{len(rule_switches)} rule-hosting switches exceed maximum {self.config.max_affected_switches}'
            ])
        networks = self.config.protected_networks + [
            IPv4Network(host.ip) for host in self.network_model.hosts.values() if host.role == 'management'
        ]
        protected_ips = {
            host.ip for host in self.network_model.hosts.values()
            if any(IPv4Address(host.ip) in network for network in networks)
        }
        threat_sources = {proposal.attacker_ip for proposal in proposals if proposal.attacker_ip}
        report = self.verifier.verify(rules, threat_sources, protected_ips)
        report.protected_touched.extend(self.rule_contract.protected_references(rules, networks))
        return report

    def _endpoint_errors(self, proposals: list[MutationProposal], sessions: list[Session]) -> list[str]:
        errors = []
        for proposal in proposals:
            if proposal.attacker_ip and self.network_model.host_by_ip(proposal.attacker_ip) is None:
                errors.append(f'Unknown threat source {proposal.attacker_ip}')
        for session in sessions:
            for endpoint in (session.src_ip, session.dst_ip):
                if self.network_model.host_by_ip(endpoint) is None:
                    errors.append(f'Active session endpoint {endpoint} is outside the forwarding model')
        return errors

    def _report_result(self, proposal: MutationProposal,
                       report: VerificationReport) -> VerificationResult:
        checks = self._report_checks(report)
        if (report.invalid_rules or report.protected_touched or report.loops
                or report.blast_radius > self.config.max_blast_radius):
            status = VerificationStatus.HARD_REJECT
        elif report.legit_violations:
            status = VerificationStatus.SOFT_REJECT
        else:
            status = VerificationStatus.APPROVED
        return VerificationResult(
            proposal_id=proposal.proposal_id, status=status, policy_checks=checks,
            overall_reason='; '.join(check.reason for check in checks if not check.passed) or 'All checks passed',
            blast_radius=report.blast_radius,
            approved_changes=[rule.model_dump(mode='json') for rule in proposal.proposed_changes]
            if status == VerificationStatus.APPROVED else None,
        )

    def _report_checks(self, report: VerificationReport) -> list[PolicyCheckResult]:
        violations = [
            ('flow_validation', report.invalid_rules),
            ('protected_resources', report.protected_touched),
            ('forwarding_loops', [f'Forwarding loop: {pair}' for pair in report.loops]),
            ('blast_radius', [
                f'Blast radius {report.blast_radius} exceeds maximum {self.config.max_blast_radius}'
            ] if report.blast_radius > self.config.max_blast_radius else []),
            ('legitimate_forwarding', report.legit_violations),
        ]
        return [
            PolicyCheckResult(policy_name=name, passed=not reasons, reason='; '.join(reasons))
            for name, reasons in violations
        ]
