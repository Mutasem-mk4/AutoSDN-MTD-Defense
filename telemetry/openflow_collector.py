"""OpenFlow Telemetry Collector.

Polls Ryu REST API for switch statistics.
"""
from __future__ import annotations
import asyncio
import logging
from typing import Any
import httpx

LOG = logging.getLogger(__name__)


class OpenFlowCollector:
    """Collector for OpenFlow statistics from Ryu controller REST API."""

    def __init__(self, controller_url: str = 'http://localhost:8080'):
        self.base_url = controller_url.rstrip('/')

    async def poll_packet_ins(self, dpid: str = "all") -> int:
        """Poll the controller for Packet-In metrics (mocked/simplified)."""
        # In a full Ryu implementation, we'd query custom endpoints or standard flow stats
        try:
            async with httpx.AsyncClient() as client:
                # Querying the custom topology endpoint we created earlier
                resp = await client.get(f"{self.base_url}/api/v1/topology", timeout=2.0)
                if resp.status_code == 200:
                    data = resp.json()
                    return int(data.get('packet_ins_total', 0))
        except (httpx.RequestError, httpx.TimeoutException) as e:
            LOG.debug(f"Failed to poll OpenFlow stats: {e}")
        return 0

    async def poll_topology(self) -> dict[str, Any]:
        """Query current topology snapshot from the controller."""
        try:
            async with httpx.AsyncClient() as client:
                resp = await client.get(f"{self.base_url}/api/v1/topology", timeout=2.0)
                if resp.status_code == 200:
                    return resp.json()
        except (httpx.RequestError, httpx.TimeoutException) as e:
            LOG.debug(f"Failed to poll topology: {e}")
        return {}

    async def poll_flows(self) -> list[dict[str, Any]]:
        """Query flow logs from the controller."""
        try:
            async with httpx.AsyncClient() as client:
                resp = await client.get(f"{self.base_url}/api/v1/flows", timeout=2.0)
                if resp.status_code == 200:
                    return resp.json()
        except (httpx.RequestError, httpx.TimeoutException) as e:
            LOG.debug(f"Failed to poll flows: {e}")
        return []
