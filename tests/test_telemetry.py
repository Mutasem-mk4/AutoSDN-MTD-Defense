"""Unit tests for the Telemetry package."""
from __future__ import annotations
import asyncio
import json
import tempfile
from pathlib import Path
import pytest
import respx
import httpx

from telemetry.zeek_parser import ZeekParser
from telemetry.suricata_parser import SuricataParser, SuricataAlert
from telemetry.openflow_collector import OpenFlowCollector
from telemetry.telemetry_aggregator import TelemetryAggregator
from agents.rda.features import TelemetryRecord


class TestZeekParser:
    """Tests for ZeekParser."""

    def test_parse_json_line(self):
        parser = ZeekParser()
        json_line = json.dumps({
            "ts": 1710000000.123,
            "id.orig_h": "10.0.1.10",
            "id.resp_h": "10.0.2.20",
            "id.resp_p": 80,
            "proto": "tcp",
            "conn_state": "SF",
        })
        record = parser._parse_line(json_line)
        assert record is not None
        assert record.timestamp == 1710000000.123
        assert record.src_ip == "10.0.1.10"
        assert record.dst_ip == "10.0.2.20"
        assert record.dst_port == 80
        assert record.protocol == "tcp"
        assert record.flags == "SF"
        assert record.success is True
        assert record.source == "zeek"

    def test_parse_tsv_line(self):
        parser = ZeekParser()
        # Zeek TSV format conn.log columns (sample 12+ columns):
        # ts, uid, id.orig_h, id.orig_p, id.resp_h, id.resp_p, proto, service, duration, orig_bytes, resp_bytes, conn_state, ...
        tsv_line = "1710000005.456\tC12345\t10.0.1.50\t45678\t10.0.2.80\t443\ttcp\tssl\t0.5\t100\t200\tREJ"
        record = parser._parse_line(tsv_line)
        assert record is not None
        assert record.timestamp == 1710000005.456
        assert record.src_ip == "10.0.1.50"
        assert record.dst_ip == "10.0.2.80"
        assert record.dst_port == 443
        assert record.flags == "REJ"
        assert record.success is False
        assert record.source == "zeek"

    def test_parse_comment_and_empty_line(self):
        parser = ZeekParser()
        assert parser._parse_line("#fields ts uid id.orig_h ...") is None
        assert parser._parse_line("#separator \\x09") is None
        assert parser._parse_line("") is None
        assert parser._parse_line("   \n") is None

    def test_parse_malformed_line(self):
        parser = ZeekParser()
        assert parser._parse_line("{malformed-json") is None
        assert parser._parse_line("short\ttsv") is None


class TestSuricataParser:
    """Tests for SuricataParser and SuricataAlert."""

    def test_parse_alert_line(self):
        parser = SuricataParser()
        alert_line = json.dumps({
            "timestamp": "2026-09-08T00:00:00.000Z",
            "event_type": "alert",
            "src_ip": "10.0.3.99",
            "dest_ip": "10.0.1.10",
            "dest_port": 22,
            "proto": "TCP",
            "alert": {
                "action": "allowed",
                "signature": "ET SCAN Potential SSH Scan",
                "severity": 2,
            }
        })
        alert = parser.parse_line(alert_line)
        assert alert is not None
        assert isinstance(alert, SuricataAlert)
        assert alert.src_ip == "10.0.3.99"
        assert alert.dest_ip == "10.0.1.10"
        assert alert.dest_port == 22
        assert alert.signature == "ET SCAN Potential SSH Scan"
        assert alert.severity == 2

    def test_parse_non_alert_line(self):
        parser = SuricataParser()
        flow_line = json.dumps({
            "timestamp": "2026-09-08T00:00:00.000Z",
            "event_type": "flow",
            "src_ip": "10.0.1.1",
            "dest_ip": "10.0.1.2",
        })
        assert parser.parse_line(flow_line) is None

    def test_parse_invalid_json(self):
        parser = SuricataParser()
        assert parser.parse_line("invalid json string") is None
        assert parser.parse_line("") is None


class TestOpenFlowCollector:
    """Tests for OpenFlowCollector."""

    @pytest.mark.asyncio
    @respx.mock
    async def test_poll_packet_ins_success(self):
        collector = OpenFlowCollector(controller_url="http://testcontroller:8080")
        respx.get("http://testcontroller:8080/api/v1/topology").respond(
            status_code=200,
            json={"packet_ins_total": 142, "switches": [1, 2]}
        )
        packet_ins = await collector.poll_packet_ins()
        assert packet_ins == 142

    @pytest.mark.asyncio
    @respx.mock
    async def test_poll_packet_ins_failure(self):
        collector = OpenFlowCollector(controller_url="http://testcontroller:8080")
        respx.get("http://testcontroller:8080/api/v1/topology").respond(status_code=500)
        packet_ins = await collector.poll_packet_ins()
        assert packet_ins == 0

    @pytest.mark.asyncio
    @respx.mock
    async def test_poll_topology_and_flows(self):
        collector = OpenFlowCollector(controller_url="http://testcontroller:8080")
        respx.get("http://testcontroller:8080/api/v1/topology").respond(
            status_code=200,
            json={"switches": [1]}
        )
        respx.get("http://testcontroller:8080/api/v1/flows").respond(
            status_code=200,
            json=[{"dpid": 1, "action": "add"}]
        )
        topo = await collector.poll_topology()
        assert topo == {"switches": [1]}
        flows = await collector.poll_flows()
        assert len(flows) == 1


class TestTelemetryAggregator:
    """Tests for TelemetryAggregator."""

    @pytest.mark.asyncio
    async def test_aggregator_lifecycle_and_queue(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            zeek_log = Path(tmpdir) / "conn.log"
            suricata_log = Path(tmpdir) / "eve.json"

            # Write initial empty files
            zeek_log.touch()
            suricata_log.touch()

            aggregator = TelemetryAggregator({
                "zeek_log_path": str(zeek_log),
                "suricata_log_path": str(suricata_log),
                "ryu_url": "http://localhost:8080",
            })

            await aggregator.start()
            assert len(aggregator._tasks) == 2

            # Simulate events being pushed into queue
            test_record = TelemetryRecord(
                timestamp=100.0,
                src_ip="10.0.0.1",
                dst_ip="10.0.0.2",
                dst_port=80,
            )
            await aggregator.unified_queue.put(("zeek", test_record))

            test_alert = SuricataAlert({"event_type": "alert", "src_ip": "10.0.0.5"})
            await aggregator.unified_queue.put(("suricata", test_alert))

            # Retrieve events
            src1, event1 = await aggregator.get_next_event()
            assert src1 == "zeek"
            assert event1.src_ip == "10.0.0.1"

            src2, event2 = await aggregator.get_next_event()
            assert src2 == "suricata"
            assert event2.src_ip == "10.0.0.5"

            await aggregator.stop()
            assert len(aggregator._tasks) == 0
