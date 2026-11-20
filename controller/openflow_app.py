"""Model routing, source-bound Proxy ARP and observed OpenFlow transactions.

Initialization waits in a separate green thread so replies can reach the Ryu
event loop. Switch disconnects disable admission for the controller epoch.
"""
from __future__ import annotations

import hmac
import json
import logging
import os
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import ClassVar

from pydantic import ValidationError
from ryu.app.wsgi import ControllerBase, WSGIApplication, route
from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import (
    CONFIG_DISPATCHER,
    DEAD_DISPATCHER,
    MAIN_DISPATCHER,
    set_ev_cls,
)
from ryu.lib import hub
from ryu.lib.packet import arp, ethernet, packet
from ryu.ofproto import ofproto_v1_3
from webob import Response

from agents.msa.schemas import MutationProposal
from controller.mutation_service import (
    BASE_COOKIE,
    COOKIE_MASK,
    MUTATION_COOKIE,
    OWNER_MASK,
    AdmissionError,
    InstallationFailure,
    MutationService,
    SwitchFlow,
    SwitchUnavailable,
    baseline_flows,
)
from controller.state_store import ControllerStateStore
from topology.profiles import configured_model

APP_NAME = 'autosdn_mtd_controller'
LOG = logging.getLogger(APP_NAME)
MAX_REQUEST_BYTES = 65536


@dataclass
class PendingReply:
    event: object = field(default_factory=hub.Event)
    rows: list = field(default_factory=list)
    errors: list = field(default_factory=list)


class OpenFlowTransport:
    def __init__(self, application):
        self.app = application

    def snapshot(self):
        self.app.require_ready()
        observed = []
        for datapath in self.app.datapaths.values():
            parser, ofp = datapath.ofproto_parser, datapath.ofproto
            request = parser.OFPFlowStatsRequest(datapath, table_id=ofp.OFPTT_ALL)
            observed.extend(self._flow_record(datapath.id, row)
                            for row in self.app.request(datapath, request))
        return observed

    @staticmethod
    def _flow_record(dpid, row):
        actions = []
        for instruction in row.instructions:
            if instruction.type == ofproto_v1_3.OFPIT_GOTO_TABLE:
                actions.append(f'goto:{instruction.table_id}')
            elif instruction.type == ofproto_v1_3.OFPIT_APPLY_ACTIONS:
                actions.extend(_action_text(action) for action in instruction.actions)
            else:
                actions.append(f'unsupported-instruction:{instruction.type}')
        return SwitchFlow(dpid, row.cookie, row.priority, tuple(sorted(row.match.items())),
                          tuple(actions), row.hard_timeout, row.idle_timeout, row.table_id)

    def add(self, flows):
        self.app.require_ready()
        for dpid in sorted({flow.dpid for flow in flows}):
            datapath = self.app.datapaths[dpid]
            messages = [_flow_mod(datapath, flow) for flow in flows if flow.dpid == dpid]
            self.app.batch(datapath, messages)

    def remove(self, cookie, dpids):
        for dpid in sorted(dpids):
            datapath = self.app.datapaths.get(dpid)
            if datapath is None:
                raise SwitchUnavailable('A rollback switch disconnected')
            parser, ofp = datapath.ofproto_parser, datapath.ofproto
            message = parser.OFPFlowMod(datapath, cookie=cookie, cookie_mask=COOKIE_MASK,
                                        table_id=ofp.OFPTT_ALL, command=ofp.OFPFC_DELETE,
                                        out_port=ofp.OFPP_ANY, out_group=ofp.OFPG_ANY,
                                        match=parser.OFPMatch())
            self.app.batch(datapath, [message])


def _action_text(action):
    if action.type == ofproto_v1_3.OFPAT_OUTPUT:
        suffix = f':{action.max_len}' if action.port == ofproto_v1_3.OFPP_CONTROLLER else ''
        return f'output:{action.port}{suffix}'
    if action.type == ofproto_v1_3.OFPAT_SET_FIELD:
        return f'set_field:{action.key}={action.value}'
    return f'unsupported-action:{action.type}'


def _instructions(datapath, actions):
    parser, ofp = datapath.ofproto_parser, datapath.ofproto
    if actions and actions[0].startswith('goto:'):
        return [parser.OFPInstructionGotoTable(int(actions[0].split(':')[1]))]
    encoded = []
    for action in actions:
        if action.startswith('output:'):
            parts = action.split(':')
            options = {'max_len': int(parts[2])} if len(parts) == 3 else {}
            encoded.append(parser.OFPActionOutput(int(parts[1]), **options))
        else:
            name, value = action[len('set_field:'):].split('=', 1)
            encoded.append(parser.OFPActionSetField(**{name: value}))
    return [parser.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, encoded)] if encoded else []


def _flow_mod(datapath, flow):
    return datapath.ofproto_parser.OFPFlowMod(
        datapath, cookie=flow.cookie, table_id=flow.table_id, command=datapath.ofproto.OFPFC_ADD,
        priority=flow.priority, match=datapath.ofproto_parser.OFPMatch(**dict(flow.match)),
        instructions=_instructions(datapath, flow.actions), idle_timeout=flow.idle_timeout,
        hard_timeout=flow.hard_timeout, flags=datapath.ofproto.OFPFF_SEND_FLOW_REM,
    )


class AutoSDNController(app_manager.RyuApp):
    OFP_VERSIONS: ClassVar = [ofproto_v1_3.OFP_VERSION]
    _CONTEXTS: ClassVar = {'wsgi': WSGIApplication}

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.api_token = os.environ.get('AUTOSDN_API_TOKEN', '')
        if len(self.api_token) < 32:
            raise ValueError('AUTOSDN_API_TOKEN must contain at least 32 characters')
        self.network_model = configured_model()
        self.expected_dpids = {switch.dpid for switch in self.network_model.switches.values()}
        self.datapaths = {}
        self.ready = set()
        self.disconnected = False
        self.pending = {}
        self.lock = hub.Semaphore()
        journal = os.environ.get('AUTOSDN_CONTROLLER_DB')
        self.state_store = ControllerStateStore(Path(journal)) if journal else None
        self.mutations = MutationService(OpenFlowTransport(self), state_store=self.state_store,
                                         network_model=self.network_model)
        kwargs['wsgi'].register(AutoSDNRestAPI, {APP_NAME: self})

    def require_ready(self):
        if self.disconnected or self.ready != self.expected_dpids:
            raise SwitchUnavailable('All modeled switches must be ready in this controller epoch')

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        datapath = ev.msg.datapath
        if self.network_model.switch_by_dpid(datapath.id) is None or datapath.id in self.datapaths:
            datapath.close()
            return
        self.datapaths[datapath.id] = datapath
        hub.spawn(self._initialize_switch, datapath)

    def _initialize_switch(self, datapath):
        with self.lock:
            try:
                self._check_ports(datapath)
                if self.state_store is None:
                    self._reset_owned_flows(datapath)
                    baseline = baseline_flows(datapath.id, self.network_model)
                    self.batch(datapath, [_flow_mod(datapath, flow) for flow in baseline])
                else:
                    self._initialize_durable(datapath)
                self.ready.add(datapath.id)
                if self.state_store is not None and self.ready == self.expected_dpids:
                    self.mutations.recover()
                LOG.info('Modeled baseline installed on switch %s', datapath.id)
            except (SwitchUnavailable, OSError):
                LOG.exception('Switch baseline could not be confirmed')

    def _initialize_durable(self, datapath):
        parser, ofp = datapath.ofproto_parser, datapath.ofproto
        rows = self.request(datapath, parser.OFPFlowStatsRequest(datapath, table_id=ofp.OFPTT_ALL))
        observed = Counter(OpenFlowTransport._flow_record(datapath.id, row) for row in rows)
        baseline = baseline_flows(datapath.id, self.network_model)
        if not observed:
            self.batch(datapath, [_flow_mod(datapath, flow) for flow in baseline])
            return
        permitted = baseline + [flow for receipt in self.mutations.receipts.values()
                                if receipt.status not in ('rolled_back', 'expired')
                                for flow in receipt.flows if flow.dpid == datapath.id]
        if Counter(baseline) - observed or observed - Counter(permitted):
            raise SwitchUnavailable('Persistent startup found unknown or changed switch rules; no reset performed')

    def _check_ports(self, datapath):
        request = datapath.ofproto_parser.OFPPortDescStatsRequest(datapath)
        ports = {row.port_no for row in self.request(datapath, request)
                 if row.port_no < datapath.ofproto.OFPP_MAX}
        switch = self.network_model.switch_by_dpid(datapath.id)
        if ports != self.network_model.valid_ports(switch.name):
            raise SwitchUnavailable('Switch ports do not match the configured topology')

    def _reset_owned_flows(self, datapath):
        parser, ofp = datapath.ofproto_parser, datapath.ofproto
        rows = self.request(datapath, parser.OFPFlowStatsRequest(datapath, table_id=ofp.OFPTT_ALL))
        if any(row.cookie & OWNER_MASK not in (BASE_COOKIE, MUTATION_COOKIE) for row in rows):
            raise SwitchUnavailable('Unexpected existing flows; baseline installation refused')
        deletes = [parser.OFPFlowMod(datapath, cookie=owner, cookie_mask=OWNER_MASK,
                                    table_id=ofp.OFPTT_ALL, command=ofp.OFPFC_DELETE,
                                    out_port=ofp.OFPP_ANY, out_group=ofp.OFPG_ANY,
                                    match=parser.OFPMatch()) for owner in (BASE_COOKIE, MUTATION_COOKIE)]
        self.batch(datapath, deletes)

    def request(self, datapath, message):
        pending = PendingReply()
        key = self._send_tracked(datapath, message, pending)
        try:
            self._wait_reply(pending)
            return pending.rows
        finally:
            self.pending.pop(key, None)

    def batch(self, datapath, messages):
        pending = PendingReply()
        keys = []
        try:
            for message in [*messages, datapath.ofproto_parser.OFPBarrierRequest(datapath)]:
                keys.append(self._send_tracked(datapath, message, pending))
            self._wait_reply(pending)
        finally:
            for key in keys:
                self.pending.pop(key, None)

    def _send_tracked(self, datapath, message, pending):
        datapath.set_xid(message)
        key = (id(datapath), message.xid)
        self.pending[key] = pending
        try:
            if datapath.send_msg(message) is False:
                raise SwitchUnavailable('OpenFlow connection is closed')
        except (OSError, SwitchUnavailable):
            self.pending.pop(key, None)
            raise
        return key

    @staticmethod
    def _wait_reply(pending):
        if not pending.event.wait(timeout=5):
            raise SwitchUnavailable('OpenFlow response timed out')
        if pending.errors:
            raise SwitchUnavailable('; '.join(pending.errors))

    @set_ev_cls(ofp_event.EventOFPBarrierReply, [CONFIG_DISPATCHER, MAIN_DISPATCHER])
    def barrier_reply(self, ev):
        pending = self.pending.get((id(ev.msg.datapath), ev.msg.xid))
        if pending and not pending.event.is_set():
            pending.event.set()

    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, [CONFIG_DISPATCHER, MAIN_DISPATCHER])
    @set_ev_cls(ofp_event.EventOFPPortDescStatsReply, [CONFIG_DISPATCHER, MAIN_DISPATCHER])
    def multipart_reply(self, ev):
        pending = self.pending.get((id(ev.msg.datapath), ev.msg.xid))
        if pending:
            pending.rows.extend(ev.msg.body)
            if not ev.msg.flags & ev.msg.datapath.ofproto.OFPMPF_REPLY_MORE and not pending.event.is_set():
                pending.event.set()

    @set_ev_cls(ofp_event.EventOFPErrorMsg, [CONFIG_DISPATCHER, MAIN_DISPATCHER])
    def openflow_error(self, ev):
        reason = f'OpenFlow error type={ev.msg.type} code={ev.msg.code}'
        LOG.error(reason)
        pending = self.pending.get((id(ev.msg.datapath), ev.msg.xid))
        if pending:
            pending.errors.append(reason)

    @set_ev_cls(ofp_event.EventOFPStateChange, DEAD_DISPATCHER)
    def switch_disconnected(self, ev):
        if self.datapaths.get(ev.datapath.id) is not ev.datapath:
            return
        self.datapaths.pop(ev.datapath.id)
        self.ready.discard(ev.datapath.id)
        self.disconnected = True
        self.mutations.quarantined = True
        for (identity, _), pending in list(self.pending.items()):
            if identity == id(ev.datapath):
                pending.errors.append('Switch disconnected')
                if not pending.event.is_set():
                    pending.event.set()

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):
        datapath = ev.msg.datapath
        if datapath.id not in self.ready:
            return
        pkt = packet.Packet(ev.msg.data)
        request, frame = pkt.get_protocol(arp.arp), pkt.get_protocol(ethernet.ethernet)
        if request is None or frame is None or request.opcode != arp.ARP_REQUEST:
            return
        source = self.network_model.host_by_ip(request.src_ip)
        if (source is None or source.switch != self.network_model.switch_by_dpid(datapath.id).name
                or source.port != ev.msg.match.get('in_port')
                or source.mac != request.src_mac or source.mac != frame.src):
            return
        destination = self.mutations.proxy_destination(source.ip, request.dst_ip)
        if destination:
            self._proxy_reply(datapath, source.port, request, destination)

    @staticmethod
    def _proxy_reply(datapath, port, request, destination):
        reply = packet.Packet()
        reply.add_protocol(ethernet.ethernet(dst=request.src_mac, src=destination, ethertype=2054))
        reply.add_protocol(arp.arp(opcode=arp.ARP_REPLY, src_mac=destination, src_ip=request.dst_ip,
                                   dst_mac=request.src_mac, dst_ip=request.src_ip))
        reply.serialize()
        message = datapath.ofproto_parser.OFPPacketOut(
            datapath, buffer_id=datapath.ofproto.OFP_NO_BUFFER,
            in_port=datapath.ofproto.OFPP_CONTROLLER,
            actions=[datapath.ofproto_parser.OFPActionOutput(port)], data=reply.data)
        datapath.send_msg(message)


class AutoSDNRestAPI(ControllerBase):
    def __init__(self, req, link, data, **config):
        super().__init__(req, link, data, **config)
        self.controller = data[APP_NAME]

    def _authorized(self, req):
        supplied = req.headers.get('Authorization', '')
        return hmac.compare_digest(supplied.encode(), ('Bearer ' + self.controller.api_token).encode())

    @staticmethod
    def _response(payload, status=200):
        return Response(status=status, content_type='application/json', charset='utf-8', text=json.dumps(payload))

    def _execute(self, req, operation):
        if not self._authorized(req):
            return self._response({'error': 'Authentication required'}, 401)
        with self.controller.lock:
            try:
                return self._response(operation())
            except AdmissionError as exc:
                return self._response({'error': str(exc)}, exc.status)
            except InstallationFailure as exc:
                return self._response({'error': str(exc), 'receipt': exc.receipt}, 502)
            except (ValidationError, ValueError, TypeError, KeyError):
                return self._response({'error': 'Invalid request or uncompileable intent'}, 400)
            except (SwitchUnavailable, OSError) as exc:
                return self._response({'error': str(exc)}, 503)

    @staticmethod
    def _body(req, expected_keys):
        if req.content_length is None or req.content_length > MAX_REQUEST_BYTES:
            raise AdmissionError('A bounded Content-Length is required', 413)
        payload = json.loads(req.body)
        if not isinstance(payload, dict) or set(payload) != set(expected_keys):
            raise AdmissionError('Unexpected request fields', 400)
        return payload

    @route('autosdn', '/api/v1/topology', methods=['GET'])
    def get_topology(self, req, **kwargs):
        return self._execute(req, lambda: dict(self.controller.network_model.to_dict(),
                                               connected=sorted(self.controller.ready)))

    @route('autosdn', '/api/v1/hosts', methods=['GET'])
    def get_hosts(self, req, **kwargs):
        return self._execute(req, lambda: self.controller.network_model.to_dict()['hosts'])

    @route('autosdn', '/api/v1/flows', methods=['GET'])
    def get_flows(self, req, **kwargs):
        return self._execute(req, self.controller.mutations.snapshot)

    @route('autosdn', '/api/v1/receipts/{proposal_id}', methods=['GET'])
    def get_receipt(self, req, proposal_id, **kwargs):
        return self._execute(req, lambda: self.controller.mutations.get_receipt(proposal_id))

    @route('autosdn', '/api/v1/mutate', methods=['POST'])
    def apply_mutation(self, req, **kwargs):
        def apply():
            payload = self._body(req, ('proposal', 'state_epoch', 'state_version'))
            proposal = MutationProposal.model_validate(payload['proposal'])
            return self.controller.mutations.apply(proposal, payload['state_epoch'], payload['state_version'])
        return self._execute(req, apply)

    @route('autosdn', '/api/v1/rollback', methods=['POST'])
    def rollback_mutation(self, req, **kwargs):
        def rollback():
            payload = self._body(req, ('proposal_id', 'receipt_id', 'state_epoch'))
            return self.controller.mutations.rollback(payload['proposal_id'], payload['receipt_id'], payload['state_epoch'])
        return self._execute(req, rollback)

    @route('autosdn', '/api/v1/health', methods=['GET'])
    def health_check(self, req, **kwargs):
        def health():
            self.controller.require_ready()
            self.controller.mutations.snapshot()
            return {'status': 'ready', 'state_epoch': self.controller.mutations.epoch}
        return self._execute(req, health)
