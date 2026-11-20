"""RDA Detection Algorithms.

Implements the multi-stage detection logic that classifies
telemetry features into threat types with confidence levels.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass

from agents.rda.schemas import (
    ConfidenceLevel,
    Evidence,
    FeatureVector,
    ThreatEvent,
    ThreatType,
)

LOG = logging.getLogger(__name__)


@dataclass
class DetectionThresholds:
    """Configurable thresholds for detection."""
    min_unique_ports: int = 15
    min_unique_hosts: int = 5
    high_syn_ratio: float = 0.8
    high_failed_ratio: float = 0.7
    high_port_entropy: float = 3.0
    high_conn_frequency: float = 10.0
    burst_multiplier: float = 3.0


class ReconDetector:
    """Multi-stage reconnaissance detection engine.

    Detection Flow:
    1. Check if activity exceeds minimum thresholds (gate)
    2. Classify threat type based on feature patterns
    3. Assign confidence based on corroborating evidence
    4. Emit ThreatEvent if confidence exceeds minimum
    """

    def __init__(
        self,
        thresholds: DetectionThresholds | None = None,
        min_confidence: float = 0.3,
    ):
        self.thresholds = thresholds or DetectionThresholds()
        self.min_confidence = min_confidence

    def analyze(self, features: FeatureVector, source_ip: str,
                observation_window_sec: int = 60) -> ThreatEvent | None:
        """Analyze features and return a ThreatEvent if threat detected."""

        # Gate check: minimum activity threshold
        if (features.unique_dst_ports < self.thresholds.min_unique_ports
                and features.unique_dst_hosts < self.thresholds.min_unique_hosts):
            # Below threshold — check if Suricata flagged it anyway
            if features.suricata_alert_count == 0:
                return None  # Normal traffic

        # Classify and score
        threat_type, confidence = self._classify(features)

        if confidence < self.min_confidence:
            return None

        # Determine confidence level
        confidence_level = self._confidence_level(confidence)

        # Build evidence summary
        evidence = Evidence(
            # Sensor counts require raw records; RDA fills them after classification.
            zeek_connections=0,
            suricata_alerts=[],
            openflow_packet_ins=0,
            raw_indicators={
                'unique_dst_ports': features.unique_dst_ports,
                'unique_dst_hosts': features.unique_dst_hosts,
                'conn_frequency': features.conn_frequency,
                'syn_ratio': features.syn_ratio,
                'port_entropy': features.port_entropy,
                'failed_conn_ratio': features.failed_conn_ratio,
            },
            summary=self._build_summary(features, threat_type, confidence),
        )

        LOG.info(
            f'Threat detected: {threat_type.value} from {source_ip} '
            f'(confidence: {confidence:.2f})'
        )

        return ThreatEvent(
            threat_type=threat_type,
            confidence=round(confidence, 3),
            confidence_level=confidence_level,
            source_ip=source_ip,
            target_ips=[],  # Would be populated from telemetry
            target_ports=[],  # Would be populated from telemetry
            evidence=evidence,
            observation_window_sec=observation_window_sec,
            feature_vector=features,
        )

    def _classify(self, f: FeatureVector) -> tuple[ThreatType, float]:
        """Classify threat type and compute confidence score."""

        # Pattern 1: High SYN ratio + high failure → TCP SYN Scan
        if f.syn_ratio > self.thresholds.high_syn_ratio and \
           f.failed_conn_ratio > self.thresholds.high_failed_ratio:
            base_confidence = 0.85
            if f.suricata_alert_count > 0:
                base_confidence = min(base_confidence + 0.1, 1.0)
            return ThreatType.SYN_STEALTH_SCAN, base_confidence

        # Pattern 2: High port entropy + high frequency → Systematic scan
        if f.port_entropy > self.thresholds.high_port_entropy and \
           f.conn_frequency > self.thresholds.high_conn_frequency:
            base_confidence = 0.75
            if f.suricata_alert_count > 0:
                base_confidence = min(base_confidence + 0.1, 1.0)
            return ThreatType.TCP_PORT_SCAN, base_confidence

        # Pattern 3: Many unique hosts + few ports → Host sweep
        if f.unique_dst_hosts > self.thresholds.min_unique_hosts and \
           f.unique_dst_ports <= 5:
            base_confidence = 0.70
            return ThreatType.HOST_SWEEP, base_confidence

        # Pattern 4: Many unique ports → Port scan (generic)
        if f.unique_dst_ports > self.thresholds.min_unique_ports:
            base_confidence = 0.60
            if f.suricata_alert_count > 0:
                base_confidence = min(base_confidence + 0.15, 1.0)
            return ThreatType.TCP_PORT_SCAN, base_confidence

        # Pattern 5: Suricata alert without clear scan pattern → IDS-corroborated
        if f.suricata_alert_count > 0:
            base_confidence = 0.50
            return ThreatType.SERVICE_ENUMERATION, base_confidence

        # Pattern 6: Temporal burst + low overall volume → Slow recon
        if f.temporal_burst and f.conn_frequency < 2.0:
            base_confidence = 0.35
            return ThreatType.SLOW_RECONNAISSANCE, base_confidence

        # Default: general port scan if we got past the gate
        return ThreatType.TCP_PORT_SCAN, 0.40

    def _confidence_level(self, confidence: float) -> ConfidenceLevel:
        """Map numeric confidence to categorical level."""
        if confidence > 0.8:
            return ConfidenceLevel.HIGH
        elif confidence > 0.6:
            return ConfidenceLevel.MEDIUM_HIGH
        elif confidence > 0.4:
            return ConfidenceLevel.MEDIUM
        else:
            return ConfidenceLevel.LOW_MEDIUM

    def _build_summary(self, f: FeatureVector, threat_type: ThreatType,
                       confidence: float) -> str:
        """Build a human-readable evidence summary."""
        parts = [f"Detected {threat_type.value} (confidence: {confidence:.0%})."]

        if f.unique_dst_ports > 0:
            parts.append(f"{f.unique_dst_ports} unique destination ports targeted.")
        if f.unique_dst_hosts > 0:
            parts.append(f"{f.unique_dst_hosts} unique hosts contacted.")
        if f.conn_frequency > 0:
            parts.append(f"Connection rate: {f.conn_frequency:.1f}/sec.")
        if f.syn_ratio > 0.5:
            parts.append(f"SYN ratio: {f.syn_ratio:.0%} (indicative of SYN scan).")
        if f.suricata_alert_count > 0:
            parts.append(f"Corroborated by {f.suricata_alert_count} Suricata alerts.")

        return " ".join(parts)
