"""Reconnaissance Detection Agent — Data Schemas."""
from __future__ import annotations
import uuid
from datetime import datetime
from enum import Enum
from typing import Literal
from pydantic import BaseModel, Field


class ThreatType(str, Enum):
    TCP_PORT_SCAN = "tcp_port_scan"
    SYN_STEALTH_SCAN = "syn_stealth_scan"
    UDP_SCAN = "udp_scan"
    HOST_SWEEP = "host_sweep"
    SLOW_RECONNAISSANCE = "slow_reconnaissance"
    SERVICE_ENUMERATION = "service_enumeration"


class ConfidenceLevel(str, Enum):
    HIGH = "high"        # > 0.8
    MEDIUM_HIGH = "medium_high"  # 0.6 - 0.8
    MEDIUM = "medium"    # 0.4 - 0.6
    LOW_MEDIUM = "low_medium"  # 0.2 - 0.4


class Evidence(BaseModel):
    """Supporting evidence for a detection."""
    zeek_connections: int = Field(description="Number of related Zeek connection records")
    suricata_alerts: list[str] = Field(default_factory=list, description="Suricata alert signatures")
    openflow_packet_ins: int = Field(description="Number of OpenFlow Packet-In events")
    raw_indicators: dict[str, float] = Field(default_factory=dict, description="Raw feature values")
    summary: str = Field(description="Human-readable evidence summary")


class FeatureVector(BaseModel):
    """Computed detection features for the observation window."""
    unique_dst_ports: int = Field(description="Unique destination ports targeted")
    unique_dst_hosts: int = Field(description="Unique destination hosts targeted")
    conn_frequency: float = Field(description="Connections per second")
    syn_ratio: float = Field(ge=0.0, le=1.0, description="SYN without SYN-ACK ratio")
    port_entropy: float = Field(ge=0.0, description="Shannon entropy of port distribution")
    temporal_burst: bool = Field(description="Whether a sudden volume spike was detected")
    failed_conn_ratio: float = Field(ge=0.0, le=1.0, description="Ratio of failed connections")
    suricata_alert_count: int = Field(description="Number of Suricata alerts for this source")


class ThreatEvent(BaseModel):
    """A detected reconnaissance threat event emitted by the RDA."""
    event_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    threat_type: ThreatType
    confidence: float = Field(ge=0.0, le=1.0)
    confidence_level: ConfidenceLevel
    source_ip: str
    target_ips: list[str]
    target_ports: list[int]
    evidence: Evidence
    mitre_technique: str = Field(default="T1046")
    mitre_tactic: str = Field(default="Discovery")
    observation_window_sec: int
    feature_vector: FeatureVector
