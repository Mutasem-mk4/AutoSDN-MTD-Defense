"""Real Zeek evidence must survive normalization and reach a compiled intent."""
import json
import time

import pytest

from agents.msa.agent import MSAConfig, MTDStrategyAgent
from agents.qva.agent import QoSVerificationAgent
from agents.qva.schemas import VerificationStatus
from agents.rda.agent import RDAConfig, ReconnaissanceDetectionAgent
from agents.rda.features import FeatureExtractor
from telemetry.zeek_parser import ZeekParser


@pytest.mark.parametrize('protocol, state, history, expected_syn_ratio', [
    ('tcp', 'S0', '', 1.0),
    ('tcp', 'REJ', 'Sr', 1.0),
    ('tcp', 'RSTOS0', '', 1.0),
    ('tcp', 'SH', '', 1.0),
    ('tcp', 'SF', 'ShADadFf', 0.0),
    ('tcp', 'SF', '', 0.0),
    ('tcp', 'OTH', 'Dd', 0.0),
    ('udp', 'S0', '', 0.0),
])
def test_zeek_connection_evidence_drives_syn_feature(protocol, state, history, expected_syn_ratio):
    record = ZeekParser()._parse_line(json.dumps({
        'ts': 100.0, 'id.orig_h': '10.0.3.99', 'id.resp_h': '10.0.2.1',
        'id.resp_p': 80, 'proto': protocol, 'conn_state': state, 'history': history,
    }))
    features = FeatureExtractor().extract([record], '10.0.3.99')
    assert features.syn_ratio == expected_syn_ratio
    assert record.flags == state


def test_tsv_scan_evidence_drives_syn_feature():
    record = ZeekParser()._parse_line('100\tuid\t10.0.3.99\t1234\t10.0.2.1\t80\ttcp\t-\t-\t0\t0\tREJ\t-\t-\t0\tSr')
    assert FeatureExtractor().extract([record], '10.0.3.99').syn_ratio == 1.0


@pytest.mark.asyncio
async def test_detected_scan_targets_reach_compiler_without_manual_population(monkeypatch):
    monkeypatch.setattr(time, 'time', lambda: 1000.0)
    rda = ReconnaissanceDetectionAgent(RDAConfig(min_confidence=0.5))
    for port in range(1, 51):
        rda.ingest(ZeekParser()._parse_line(json.dumps({
            'ts': 990 + port * 0.1, 'id.orig_h': '10.0.3.99', 'id.resp_h': '10.0.2.1',
            'id.resp_p': port, 'proto': 'tcp', 'conn_state': 'S0',
        })))
    threats = rda.analyze_now()
    assert len(threats) == 1
    assert threats[0].target_ips == ['10.0.2.1']
    assert threats[0].target_ports == list(range(1, 51))
    assert threats[0].feature_vector.syn_ratio == 1.0
    proposal = await MTDStrategyAgent(MSAConfig(api_key='')).generate_proposal(threats[0])
    assert proposal.target_hosts == threats[0].target_ips
    assert QoSVerificationAgent().verify(proposal).status == VerificationStatus.APPROVED


def test_future_timestamp_cannot_shift_other_sources_detection_window(monkeypatch):
    monkeypatch.setattr(time, 'time', lambda: 1000.0)
    rda = ReconnaissanceDetectionAgent(RDAConfig(min_confidence=0.5))
    parser = ZeekParser()
    for port in range(1, 51):
        rda.ingest(parser._parse_line(json.dumps({
            'ts': 990 + port * 0.1, 'id.orig_h': '10.0.3.99', 'id.resp_h': '10.0.2.1',
            'id.resp_p': port, 'proto': 'tcp', 'conn_state': 'S0',
        })))
    rda.ingest(parser._parse_line(json.dumps({
        'ts': 1000000.0, 'id.orig_h': '10.0.1.1', 'id.resp_h': '10.0.2.2',
        'id.resp_p': 80, 'proto': 'tcp', 'conn_state': 'SF',
    })))
    threats = rda.analyze_now()
    assert len(threats) == 1
    assert threats[0].source_ip == '10.0.3.99'
    assert threats[0].target_ips == ['10.0.2.1']
