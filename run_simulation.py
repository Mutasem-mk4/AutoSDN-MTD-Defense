"""
AutoSDN-MTD Local Simulation (No Mininet Required)
Runs the entire agent pipeline using simulated telemetry.
"""
import asyncio
import logging
from datetime import datetime

from agents.aea.agent import AuditExplainabilityAgent
from agents.msa.agent import MSAConfig, MTDStrategyAgent
from agents.msa.schemas import NetworkContext, Session, TopologySnapshot
from agents.qva.agent import QoSVerificationAgent
from agents.qva.policies import PolicyConfig
from agents.qva.schemas import VerificationStatus
from agents.rda.agent import RDAConfig, ReconnaissanceDetectionAgent
from agents.rda.features import FeatureExtractor, TelemetryRecord
from topology.model import DEFAULT_MODEL

# Suppress debug logs for cleaner output
logging.getLogger("agents").setLevel(logging.WARNING)

async def run_simulation():
    print("="*70)
    print("AutoSDN-MTD: Local Simulation Pipeline (Windows Compatible)")
    print("="*70)

    # 1. Initialize Agents
    rda_config = RDAConfig(min_confidence=0.5, window_sec=60)
    rda_agent = ReconnaissanceDetectionAgent(rda_config)

    msa_config = MSAConfig(api_key="")
    msa_agent = MTDStrategyAgent(msa_config)

    qva_config = PolicyConfig(protected_resources=['10.0.1.100'], max_blast_radius=3)
    qva_agent = QoSVerificationAgent(qva_config)

    aea_agent = AuditExplainabilityAgent(audit_db_path="./audit_sim.db")

    # 2. Simulate Attacker Traffic (TCP SYN Scan)
    print("\n[1] Simulating Attack: Aggressive TCP SYN Scan")
    print("    - Attacker IP: 10.0.3.99")
    print("    - Target IP: 10.0.2.1")
    print("    - Generating 50 rapid SYN packets across different ports...")

    records = []
    now = datetime.now().timestamp()
    for port in range(1, 51):
        records.append(TelemetryRecord(
            timestamp=now + (port * 0.1),
            src_ip="10.0.3.99", dst_ip="10.0.2.1",
            dst_port=port, flags="SYN", success=False
        ))
    await asyncio.sleep(1) # Dramatic pause

    # 3. RDA Detection
    print("\n[2] RDA: Analyzing Telemetry Stream...")
    features = FeatureExtractor(window_sec=60).extract(records, "10.0.3.99")
    threat_event = rda_agent.detector.analyze(features, "10.0.3.99")

    if not threat_event:
        raise RuntimeError("RDA failed to detect the simulated threat")
    threat_event.target_ips = sorted({record.dst_ip for record in records})
    threat_event.target_ports = sorted({record.dst_port for record in records})

    print(f"    [OK] Threat Detected: {threat_event.threat_type.value.upper()}")
    print(f"    [OK] Confidence Level: {threat_event.confidence_level.value.upper()} ({threat_event.confidence:.2f})")
    print(f"    [OK] Evidence: {threat_event.evidence.summary}")
    await asyncio.sleep(1)

    # 4. MSA Strategy Generation
    print("\n[3] MSA: Generating MTD Strategy...")
    context = NetworkContext(
        topology=TopologySnapshot(**DEFAULT_MODEL.to_dict()),
        active_sessions=[
            Session(src_ip="10.0.1.1", dst_ip="10.0.2.1", src_port=54321,
                    dst_port=80, protocol="tcp", start_time=datetime.now(),
                    last_activity=datetime.now())
        ],
        protected_resources=["10.0.1.100"],
        threat_event_id=threat_event.event_id
    )

    proposal = await msa_agent.generate_proposal(threat_event, context)
    print(f"    [OK] Strategy Proposed: {proposal.strategy_type.value.upper()}")
    print(f"    [OK] Justification: {proposal.justification}")
    print(f"    [OK] Compiled Flow Rules: {len(proposal.proposed_changes)}")
    await asyncio.sleep(1)

    # 5. QVA Verification
    print("\n[4] QVA: Verifying Safety Policies...")
    verification = qva_agent.verify(proposal, context.active_sessions)

    if verification.status == VerificationStatus.APPROVED:
        print("    [OK] Status: APPROVED")
        print(f"    [OK] Verified Blast Radius: {verification.blast_radius} host(s)")
        print("    [OK] Passed Checks: Rule Validity, Protected Resources, Loops, Blast Radius, Legitimate Forwarding")
    else:
        print(f"    [FAIL] Status: {verification.status.value}")
        print(f"    [FAIL] Reason: {verification.overall_reason}")
        raise RuntimeError(f"QVA rejected the simulated mutation: {verification.overall_reason}")
    await asyncio.sleep(1)

    # 6. AEA Auditing
    print("\n[5] AEA: Recording to Audit Trail...")
    from agents.aea.schemas import AuditRecord
    audit = AuditRecord(
        cycle_id="sim-cycle-001",
        measurement_version=1,
        trigger=threat_event,
        mitre_mapping=aea_agent.get_mitre_mapping(threat_event.threat_type.value),
        proposal=proposal,
        verification=verification,
        human_readable_summary=(f"Simulation approved {proposal.strategy_type.value} for "
                                f"{threat_event.threat_type.value}; no switch enforcement was attempted.")
    )
    aea_agent.record(audit)

    stats = aea_agent.get_stats()
    print(f"    [OK] Saved to SQLite DB (Total Records: {stats['total_records']})")

    print("\n" + "="*70)
    print("Decision and Audit Simulation Passed (No Switch Enforcement)")
    print("="*70)
    msa_agent.close()
    aea_agent.close()
    rda_agent.stop()

if __name__ == "__main__":
    asyncio.run(run_simulation())
