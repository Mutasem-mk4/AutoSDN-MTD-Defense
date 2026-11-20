"""Tests for the Reconnaissance Detection Agent."""
import time
import pytest

from agents.rda.features import FeatureExtractor, TelemetryRecord
from agents.rda.detectors import ReconDetector, DetectionThresholds
from agents.rda.schemas import ThreatType, ConfidenceLevel


# --- Feature Extraction Tests ---

class TestFeatureExtractor:
    """Tests for the FeatureExtractor."""

    def setup_method(self):
        self.extractor = FeatureExtractor(window_sec=60)

    def _make_records(self, count: int, src_ip: str = '10.0.3.99',
                      port_start: int = 1, flags: str = 'SYN',
                      success: bool = False) -> list[TelemetryRecord]:
        now = time.time()
        return [
            TelemetryRecord(
                timestamp=now - (count - i),
                src_ip=src_ip,
                dst_ip='10.0.2.1',
                dst_port=port_start + i,
                flags=flags,
                success=success,
            )
            for i in range(count)
        ]

    def test_empty_records(self):
        features = self.extractor.extract([], '10.0.3.99')
        assert features.unique_dst_ports == 0
        assert features.conn_frequency == 0.0

    def test_port_scan_features(self):
        records = self._make_records(50)
        features = self.extractor.extract(records, '10.0.3.99')
        assert features.unique_dst_ports == 50
        assert features.syn_ratio > 0.9
        assert features.failed_conn_ratio > 0.9

    def test_normal_traffic_features(self):
        now = time.time()
        records = [
            TelemetryRecord(
                timestamp=now - i * 10,
                src_ip='10.0.1.1',
                dst_ip='10.0.2.1',
                dst_port=80,
                flags='SYN,ACK',
                success=True,
            )
            for i in range(5)
        ]
        features = self.extractor.extract(records, '10.0.1.1')
        assert features.unique_dst_ports == 1
        assert features.failed_conn_ratio == 0.0


# --- Detection Tests ---

class TestReconDetector:
    """Tests for the ReconDetector."""

    def setup_method(self):
        self.detector = ReconDetector(min_confidence=0.3)
        self.extractor = FeatureExtractor(window_sec=60)

    def test_detects_port_scan(self):
        now = time.time()
        records = [
            TelemetryRecord(
                timestamp=now - (50 - i),
                src_ip='10.0.3.99',
                dst_ip='10.0.2.1',
                dst_port=i + 1,
                flags='SYN',
                success=False,
            )
            for i in range(50)
        ]
        features = self.extractor.extract(records, '10.0.3.99')
        threat = self.detector.analyze(features, '10.0.3.99')
        assert threat is not None
        assert threat.confidence > 0.5
        assert threat.source_ip == '10.0.3.99'

    def test_ignores_normal_traffic(self):
        now = time.time()
        records = [
            TelemetryRecord(
                timestamp=now - i * 10,
                src_ip='10.0.1.1',
                dst_ip='10.0.2.1',
                dst_port=80,
                flags='SYN,ACK',
                success=True,
            )
            for i in range(3)
        ]
        features = self.extractor.extract(records, '10.0.1.1')
        threat = self.detector.analyze(features, '10.0.1.1')
        assert threat is None

    def test_confidence_levels(self):
        from agents.rda.schemas import FeatureVector

        high_features = FeatureVector(
            unique_dst_ports=100, unique_dst_hosts=1,
            conn_frequency=50.0, syn_ratio=0.95,
            port_entropy=5.0, temporal_burst=True,
            failed_conn_ratio=0.9, suricata_alert_count=3,
        )
        threat = self.detector.analyze(high_features, '10.0.3.99')
        assert threat is not None
        assert threat.confidence_level == ConfidenceLevel.HIGH
