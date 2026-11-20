"""Audit & Explainability Agent (AEA).

Records complete decision cycles and provides MITRE ATT&CK mapping.
Optionally uses Claude for enhanced human-readable summaries.
"""
from __future__ import annotations
import logging
import yaml
from pathlib import Path

from agents.aea.audit_store import AuditStore
from agents.aea.schemas import AuditRecord, AuditQuery, MitreMapping

LOG = logging.getLogger(__name__)


class AuditExplainabilityAgent:
    """The AEA agent — fourth stage of the AutoSDN-MTD pipeline."""

    def __init__(
        self,
        audit_db_path: str = './data/audit/audit.db',
        mitre_mappings_path: str = './config/mitre_mappings.yaml',
    ):
        self.audit_store = AuditStore(audit_db_path)
        self._mitre_mappings = self._load_mitre_mappings(mitre_mappings_path)
        LOG.info('AEA initialized')

    def _load_mitre_mappings(self, path: str) -> dict:
        """Load MITRE ATT&CK mappings from YAML."""
        try:
            with open(path) as f:
                data = yaml.safe_load(f)
            if not data:
                return {}
            # Support standard 'mappings' or project's 'reconnaissance_techniques'
            mappings = data.get('mappings')
            if mappings is not None:
                return mappings
            recon = data.get('reconnaissance_techniques', {})
            result = {}
            for k, v in recon.items():
                result[k] = {
                    'technique': v.get('technique', v.get('technique_id', 'T1046')),
                    'tactic': v.get('tactic', v.get('tactic_name', 'Discovery')),
                    'name': v.get('name', v.get('technique_name', 'Network Service Discovery')),
                    'description': v.get('description', ''),
                }
            return result
        except FileNotFoundError:
            LOG.warning(f'MITRE mappings not found at {path}, using defaults')
            return {
                'tcp_port_scan': {
                    'technique': 'T1046',
                    'tactic': 'Discovery',
                    'name': 'Network Service Discovery',
                },
            }

    def get_mitre_mapping(self, threat_type: str) -> MitreMapping:
        """Get MITRE ATT&CK mapping for a threat type."""
        mapping_data = self._mitre_mappings.get(threat_type, {
            'technique': 'T1046',
            'tactic': 'Discovery',
            'name': 'Network Service Discovery',
        })

        return MitreMapping(
            technique_id=mapping_data.get('technique', mapping_data.get('technique_id', 'T1046')),
            technique_name=mapping_data.get('name', mapping_data.get('technique_name', 'Network Service Discovery')),
            tactic=mapping_data.get('tactic', mapping_data.get('tactic_name', 'Discovery')),
            description=mapping_data.get('description', ''),
        )

    def record(self, audit_record: AuditRecord) -> None:
        """Store an audit record."""
        self.audit_store.store(audit_record)
        LOG.info(
            f'Audit recorded: {audit_record.cycle_id} — '
            f'{audit_record.human_readable_summary[:100]}'
        )

    def query(self, query: AuditQuery) -> list[AuditRecord]:
        """Query audit records."""
        return self.audit_store.query(query)

    def get_stats(self) -> dict:
        """Get audit trail statistics."""
        return self.audit_store.get_stats()

    def close(self) -> None:
        """Clean up resources."""
        self.audit_store.close()
