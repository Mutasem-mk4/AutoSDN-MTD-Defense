"""Reconnaissance Detection Agent (RDA).

The RDA continuously monitors network telemetry from OpenFlow,
Zeek, and Suricata, extracts detection features, and emits
ThreatEvents when reconnaissance activity is identified.
"""
from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import AsyncIterator
from typing import Callable

from agents.rda.detectors import DetectionThresholds, ReconDetector
from agents.rda.features import FeatureExtractor, TelemetryRecord
from agents.rda.schemas import ThreatEvent

LOG = logging.getLogger(__name__)


class RDAConfig:
    """Configuration for the RDA agent."""
    def __init__(
        self,
        window_sec: int = 60,
        poll_interval_sec: float = 5.0,
        min_confidence: float = 0.3,
        thresholds: DetectionThresholds | None = None,
    ):
        self.window_sec = window_sec
        self.poll_interval_sec = poll_interval_sec
        self.min_confidence = min_confidence
        self.thresholds = thresholds or DetectionThresholds()


class ReconnaissanceDetectionAgent:
    """The RDA agent — first stage of the AutoSDN-MTD pipeline.

    Responsibilities:
    1. Collect telemetry from OpenFlow, Zeek, and Suricata
    2. Extract features per source IP within sliding windows
    3. Run detection algorithms on extracted features
    4. Emit ThreatEvents to the orchestrator/MSA
    """

    def __init__(self, config: RDAConfig | None = None):
        self.config = config or RDAConfig()
        self.feature_extractor = FeatureExtractor(window_sec=self.config.window_sec)
        self.detector = ReconDetector(
            thresholds=self.config.thresholds,
            min_confidence=self.config.min_confidence,
        )
        self._telemetry_buffer: list[TelemetryRecord] = []
        self._threat_callbacks: list[Callable[[ThreatEvent], None]] = []
        self._running = False

        LOG.info(f'RDA initialized (window={self.config.window_sec}s, '
                 f'min_confidence={self.config.min_confidence})')

    def on_threat(self, callback: Callable[[ThreatEvent], None]) -> None:
        """Register a callback for when threats are detected."""
        self._threat_callbacks.append(callback)

    def ingest(self, record: TelemetryRecord) -> None:
        """Ingest a single telemetry record into the buffer."""
        self._telemetry_buffer.append(record)

        # Trim old records outside the window
        cutoff = time.time() - (self.config.window_sec * 2)
        self._telemetry_buffer = [
            r for r in self._telemetry_buffer
            if r.timestamp > cutoff
        ]

    def analyze_now(self) -> list[ThreatEvent]:
        """Run detection on current buffer and return any threats."""
        if not self._telemetry_buffer:
            return []

        # Get unique source IPs in current window
        now = time.time()
        window_start = now - self.config.window_sec
        recent = [r for r in self._telemetry_buffer if window_start <= r.timestamp <= now]

        source_ips = {r.src_ip for r in recent}
        threats = []

        for src_ip in source_ips:
            features = self.feature_extractor.extract(recent, src_ip)
            threat = self.detector.analyze(
                features, src_ip, self.config.window_sec
            )
            if threat:
                source_records = [record for record in recent if record.src_ip == src_ip]
                threat.evidence.zeek_connections = sum(record.source == 'zeek' for record in source_records)
                threat.evidence.suricata_alerts = sorted({
                    record.alert_signature for record in source_records
                    if record.source == 'suricata' and record.alert_signature
                })
                # Generic flow/telemetry records are not Packet-In observations.
                threat.evidence.openflow_packet_ins = 0
                threat.evidence.raw_indicators['telemetry_records'] = float(len(source_records))
                threat.target_ips = sorted({record.dst_ip for record in source_records if record.dst_ip})
                threat.target_ports = sorted({record.dst_port for record in source_records if record.dst_port is not None})
                threats.append(threat)
                # Notify callbacks
                for cb in self._threat_callbacks:
                    try:
                        cb(threat)
                    except Exception as e:  # noqa: BLE001 - isolate notification subscribers without losing detections
                        LOG.error(f'Threat callback error: {e}')

        return threats

    def replace_window(self, records: list[TelemetryRecord]) -> None:
        """Restore an inbox-normalized window without appending replayed records twice."""
        self._telemetry_buffer = list(records)

    async def run(self) -> AsyncIterator[ThreatEvent]:
        """Run the RDA in continuous monitoring mode."""
        self._running = True
        LOG.info('RDA starting continuous monitoring')

        while self._running:
            threats = self.analyze_now()
            for threat in threats:
                yield threat

            await asyncio.sleep(self.config.poll_interval_sec)

    def stop(self) -> None:
        """Stop the continuous monitoring loop."""
        self._running = False
        LOG.info('RDA stopped')

    @property
    def buffer_size(self) -> int:
        """Current number of records in the telemetry buffer."""
        return len(self._telemetry_buffer)
