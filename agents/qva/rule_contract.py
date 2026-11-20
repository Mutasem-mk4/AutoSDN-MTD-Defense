"""Fail-closed input contract for the frozen IPv4 forwarding simulator.

This restricts mutation semantics; it does not implement a second forwarding model.
Rollback DELETE operations require an execution receipt and are not new proposals.
"""
from __future__ import annotations

import re
from ipaddress import IPv4Address, IPv4Network
from itertools import combinations

from agents.msa.schemas import FlowAction, FlowChange
from agents.qva.verifier import BASELINE_PRIORITY, IPV4_ETHERTYPE, MODELED_MATCH_FIELDS
from topology.model import NetworkModel


class RuleContract:
    def __init__(self, model: NetworkModel):
        self.model = model

    def validate(self, rules: list[FlowChange]) -> list[str]:
        errors = []
        for index, rule in enumerate(rules):
            try:
                self._validate_rule(rule)
            except ValueError as exc:
                errors.append(f'rule#{index}: {exc}')
        if not errors:
            errors.extend(self._overlap_errors(rules))
        return errors

    def _validate_rule(self, rule: FlowChange) -> None:
        switch = self.model.resolve_switch(rule.switch_id)
        if switch is None:
            raise ValueError(f"unknown switch '{rule.switch_id}'")
        if rule.action != FlowAction.ADD:
            raise ValueError('Only ADD mutations are modeled; DELETE/MODIFY require a separate execution contract')
        if rule.priority <= BASELINE_PRIORITY or not 30 <= rule.hard_timeout <= 3600:
            raise ValueError('Mutation requires priority above baseline and hard_timeout between 30 and 3600')
        if rule.idle_timeout != 0:
            raise ValueError('Only hard_timeout expiry is modeled; idle_timeout must be zero')
        self._validate_match(rule, switch.name)
        sets = self._validate_actions(rule, switch.name)
        self._validate_mac_rewrites(sets)

    def _validate_match(self, rule: FlowChange, switch: str) -> None:
        match = rule.match_fields
        if set(match) - MODELED_MATCH_FIELDS:
            raise ValueError('Match contains fields outside the forwarding model')
        if type(match.get('eth_type')) is not int or match['eth_type'] != IPV4_ETHERTYPE:
            raise ValueError('Must match eth_type=0x0800')
        if not {'ipv4_src', 'ipv4_dst'} & set(match):
            raise ValueError('wildcard rule without an IPv4 address is not allowed')
        if 'in_port' in match and (type(match['in_port']) is not int
                                  or match['in_port'] not in self.model.valid_ports(switch)):
            raise ValueError('in_port must be an existing integer port on the switch')
        for field in ('ipv4_src', 'ipv4_dst'):
            if field in match:
                if not isinstance(match[field], str):
                    raise ValueError(f'{field} must be an IPv4 address or network string')
                IPv4Network(match[field], strict=False)

    def _validate_actions(self, rule: FlowChange, switch: str) -> dict[str, str]:
        if not rule.actions:
            return {}
        if not re.fullmatch(r'output:[0-9]+', rule.actions[-1]):
            raise ValueError('Invalid flow rule: unsupported action or output; exactly one output must be final')
        output = int(rule.actions[-1].split(':')[1])
        if output not in self.model.valid_ports(switch):
            raise ValueError(f'output port {output} does not exist on {switch}')
        return self._rewrite_fields(rule.actions[:-1])

    @staticmethod
    def _rewrite_fields(actions: list[str]) -> dict[str, str]:
        sets = {}
        for action in actions:
            rewrite = re.fullmatch(r'set_field:(ipv4_src|ipv4_dst|eth_src|eth_dst)=([^\s=]+)', action)
            if rewrite is None:
                raise ValueError(f"unsupported action '{action}'")
            field, replacement = rewrite.groups()
            if field in sets:
                raise ValueError(f'Duplicate rewrite for {field}')
            if field.startswith('ipv4_'):
                IPv4Address(replacement)
            sets[field] = replacement
        return sets

    def _validate_mac_rewrites(self, sets: dict[str, str]) -> None:
        for direction in ('src', 'dst'):
            mac = sets.get(f'eth_{direction}')
            if mac is None:
                continue
            host = self.model.host_by_ip(sets.get(f'ipv4_{direction}', ''))
            if host is None or host.mac != mac:
                raise ValueError('MAC rewrite must agree with a modeled host IPv4 rewrite')

    def _overlap_errors(self, rules: list[FlowChange]) -> list[str]:
        errors = []
        for (left_index, left), (right_index, right) in combinations(enumerate(rules), 2):
            if self.model.resolve_switch(left.switch_id) != self.model.resolve_switch(right.switch_id):
                continue
            if left.priority == right.priority and self._matches_overlap(left.match_fields, right.match_fields):
                errors.append(f'rule#{left_index} and rule#{right_index}: equal-priority match overlap')
        return errors

    @staticmethod
    def _matches_overlap(left: dict, right: dict) -> bool:
        if 'in_port' in left and 'in_port' in right and left['in_port'] != right['in_port']:
            return False
        for field in ('ipv4_src', 'ipv4_dst'):
            if (field in left and field in right
                    and not IPv4Network(left[field], strict=False).overlaps(IPv4Network(right[field], strict=False))):
                return False
        return True

    @staticmethod
    def protected_references(rules: list[FlowChange], networks: list[IPv4Network]) -> list[str]:
        errors = []
        for index, rule in enumerate(rules):
            references = [rule.match_fields[field] for field in ('ipv4_src', 'ipv4_dst') if field in rule.match_fields]
            references.extend(action.split('=', 1)[1] for action in rule.actions if action.startswith('set_field:ipv4_'))
            for reference in references:
                if any(IPv4Network(reference, strict=False).overlaps(network) for network in networks):
                    errors.append(f'rule#{index} references protected address/network {reference}')
        return errors
