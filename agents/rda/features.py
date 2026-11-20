"""RDA Feature Extraction Engine.

Extracts 8 detection features from telemetry events
within a configurable sliding window.
"""
from __future__ import annotations

import math
from collections import Counter
from dataclasses import dataclass

from agents.rda.schemas import FeatureVector


@dataclass
class TelemetryRecord:
    """A single telemetry event from any source."""
    timestamp: float
    src_ip: str
    dst_ip: str | None = None
    dst_port: int | None = None
    protocol: str = "tcp"
    flags: str = ""          # TCP flags (SYN, ACK, RST, etc.)
    success: bool = True     # Whether connection succeeded
    source: str = "openflow" # openflow, zeek, suricata
    alert_signature: str = ""  # Suricata alert signature if any
    syn_without_ack: bool | None = None  # Normalized connection evidence; None uses packet flags.


def _shannon_entropy(values: list[int]) -> float:
    """Calculate Shannon entropy of a distribution."""
    if not values:
        return 0.0
    total = len(values)
    counter = Counter(values)
    entropy = 0.0
    for count in counter.values():
        if count > 0:
            prob = count / total
            entropy -= prob * math.log2(prob)
    return entropy


class FeatureExtractor:
    """Extracts detection features from telemetry records.

    Groups records by source IP and computes features
    per source within the observation window.
    """

    def __init__(self, window_sec: int = 60):
        self.window_sec = window_sec

    def extract(self, records: list[TelemetryRecord], source_ip: str) -> FeatureVector:
        """Extract features for a specific source IP."""
        # Filter records for this source IP within the window
        now = max(r.timestamp for r in records) if records else 0
        window_start = now - self.window_sec

        src_records = [
            r for r in records
            if r.src_ip == source_ip and r.timestamp >= window_start
        ]

        if not src_records:
            return FeatureVector(
                unique_dst_ports=0,
                unique_dst_hosts=0,
                conn_frequency=0.0,
                syn_ratio=0.0,
                port_entropy=0.0,
                temporal_burst=False,
                failed_conn_ratio=0.0,
                suricata_alert_count=0,
            )

        # Feature 1: Unique destination ports
        dst_ports = [r.dst_port for r in src_records if r.dst_port is not None]
        unique_dst_ports = len(set(dst_ports))

        # Feature 2: Unique destination hosts
        dst_hosts = [r.dst_ip for r in src_records if r.dst_ip is not None]
        unique_dst_hosts = len(set(dst_hosts))

        # Feature 3: Connection frequency (connections per second)
        time_span = max(r.timestamp for r in src_records) - min(r.timestamp for r in src_records)
        conn_frequency = len(src_records) / max(time_span, 1.0)

        # Feature 4: SYN ratio (SYN without SYN-ACK)
        syn_count = sum(
            r.syn_without_ack if r.syn_without_ack is not None else 'SYN' in r.flags and 'ACK' not in r.flags
            for r in src_records
        )
        syn_ratio = syn_count / max(len(src_records), 1)

        # Feature 5: Port entropy
        port_entropy = _shannon_entropy(dst_ports)

        # Feature 6: Temporal burst detection
        # Split window into 4 sub-windows and check for spikes
        sub_window = self.window_sec / 4
        sub_counts = [0, 0, 0, 0]
        for r in src_records:
            idx = min(int((r.timestamp - window_start) / sub_window), 3)
            sub_counts[idx] += 1
        avg_count = sum(sub_counts) / 4
        temporal_burst = any(c > avg_count * 3 for c in sub_counts) if avg_count > 0 else False

        # Feature 7: Failed connection ratio
        failed = sum(1 for r in src_records if not r.success)
        failed_conn_ratio = failed / max(len(src_records), 1)

        # Feature 8: Suricata alert count
        suricata_alert_count = sum(
            1 for r in src_records
            if r.source == 'suricata' and r.alert_signature
        )

        return FeatureVector(
            unique_dst_ports=unique_dst_ports,
            unique_dst_hosts=unique_dst_hosts,
            conn_frequency=round(conn_frequency, 2),
            syn_ratio=round(syn_ratio, 3),
            port_entropy=round(port_entropy, 3),
            temporal_burst=temporal_burst,
            failed_conn_ratio=round(failed_conn_ratio, 3),
            suricata_alert_count=suricata_alert_count,
        )
