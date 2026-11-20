"""Real threat events shared by pipeline and audit tests."""
import anthropic
import pytest
from anthropic.types import Message, TextBlock, Usage

from agents.rda.schemas import (
    ConfidenceLevel,
    Evidence,
    FeatureVector,
    ThreatEvent,
    ThreatType,
)


@pytest.fixture
def threat_event():
    return ThreatEvent(
        event_id='test-threat-001',
        threat_type=ThreatType.TCP_PORT_SCAN,
        confidence=0.85, confidence_level=ConfidenceLevel.HIGH,
        source_ip='10.0.3.99', target_ips=['10.0.2.1'], target_ports=[80, 443, 22],
        evidence=Evidence(
            zeek_connections=100, openflow_packet_ins=100,
            summary='High rate of SYN packets',
        ),
        observation_window_sec=60,
        feature_vector=FeatureVector(
            unique_dst_ports=100, unique_dst_hosts=1, conn_frequency=10.0,
            syn_ratio=0.9, port_entropy=4.5, temporal_burst=True,
            failed_conn_ratio=0.8, suricata_alert_count=5,
        ),
    )


@pytest.fixture
def llm_response(monkeypatch):
    def install_response(response_text):
        async def create_message(_client, **request):
            reply_text = response_text(request['messages'][0]['content']) if callable(response_text) else response_text
            return Message(
                id='test-message', model='test-model', role='assistant', type='message',
                content=[TextBlock(type='text', text=reply_text)],
                stop_reason='end_turn', stop_sequence=None,
                usage=Usage(input_tokens=10, output_tokens=10),
            )
        monkeypatch.setattr(anthropic.resources.messages.AsyncMessages, 'create', create_message)
    return install_response
