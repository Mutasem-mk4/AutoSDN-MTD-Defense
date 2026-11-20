"""Static Network Model — single source of truth for the AutoSDN-MTD topology.

Used by:
  * topology/autosdn_topo.py  — builds the Mininet network from this model
  * controller/ryu_app.py     — proactive forwarding + proxy ARP
  * agents/msa/compiler.py    — translates intents into concrete flow rules
  * agents/qva/verifier.py    — simulates forwarding to verify invariants

Addressing:
  All hosts share one L2/L3 domain (10.0.0.0/16). The third octet still
  encodes the "zone" (10.0.1.x = s1, 10.0.2.x = s2, 10.0.3.x = s3) but no
  gateway is required. The controller answers ARP and installs IPv4 routes,
  so there is no flooding and therefore no broadcast storm on the triangle.

Port numbering follows Mininet's rule: ports are assigned per switch in
the order links are added (hosts first, then inter-switch links).
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field

PREFIX_LEN = 16


@dataclass(frozen=True)
class Host:
    name: str
    ip: str
    mac: str
    switch: str
    port: int
    role: str = "server"  # server | management | decoy | attacker | client


@dataclass(frozen=True)
class Switch:
    name: str
    dpid: int


@dataclass(frozen=True)
class Link:
    a: str
    a_port: int
    b: str
    b_port: int


@dataclass
class NetworkModel:
    switches: dict[str, Switch] = field(default_factory=dict)
    hosts: dict[str, Host] = field(default_factory=dict)
    links: list[Link] = field(default_factory=list)

    # ---------- lookups ----------
    def host_by_ip(self, ip: str) -> Host | None:
        return next((h for h in self.hosts.values() if h.ip == ip), None)

    def switch_by_dpid(self, dpid: int) -> Switch | None:
        return next((s for s in self.switches.values() if s.dpid == dpid), None)

    def resolve_switch(self, ref: str | int) -> Switch | None:
        """Accept 's3', '3', 3, or a 16-char hex DPID."""
        if isinstance(ref, int):
            return self.switch_by_dpid(ref)
        ref = str(ref).strip()
        if ref in self.switches:
            return self.switches[ref]
        try:
            return self.switch_by_dpid(int(ref, 16) if len(ref) > 4 else int(ref))
        except ValueError:
            return None

    def neighbors(self, switch: str) -> dict[str, int]:
        """Return {neighbor_switch: local_port}."""
        out: dict[str, int] = {}
        for ln in self.links:
            if ln.a == switch:
                out[ln.b] = ln.a_port
            elif ln.b == switch:
                out[ln.a] = ln.b_port
        return out

    def port_peer(self, switch: str, port: int) -> tuple[str, str] | None:
        """What is attached to (switch, port)? -> ('host', name) | ('switch', name)."""
        for h in self.hosts.values():
            if h.switch == switch and h.port == port:
                return ("host", h.name)
        for nb, p in self.neighbors(switch).items():
            if p == port:
                return ("switch", nb)
        return None

    def valid_ports(self, switch: str) -> set[int]:
        ports = {h.port for h in self.hosts.values() if h.switch == switch}
        ports |= set(self.neighbors(switch).values())
        return ports

    # ---------- paths ----------
    def switch_path(self, src_sw: str, dst_sw: str, avoid: set[str] | None = None) -> list[str] | None:
        """BFS shortest switch path (deterministic tie-break by name)."""
        avoid = avoid or set()
        if src_sw == dst_sw:
            return [src_sw]
        prev: dict[str, str | None] = {src_sw: None}
        q = deque([src_sw])
        while q:
            cur = q.popleft()
            for nb in sorted(self.neighbors(cur)):
                if nb in prev or nb in avoid:
                    continue
                prev[nb] = cur
                if nb == dst_sw:
                    path = [nb]
                    while prev[path[-1]] is not None:
                        path.append(prev[path[-1]])  # type: ignore[arg-type]
                    return list(reversed(path))
                q.append(nb)
        return None

    def next_hop_port(self, switch: str, dst_host: Host) -> int | None:
        """Output port on `switch` along the shortest path to `dst_host`."""
        if switch == dst_host.switch:
            return dst_host.port
        path = self.switch_path(switch, dst_host.switch)
        if not path or len(path) < 2:
            return None
        return self.neighbors(switch)[path[1]]

    def alternate_next_hop_port(self, switch: str, dst_host: Host) -> int | None:
        """First hop of a path that avoids the direct shortest next hop."""
        if switch == dst_host.switch:
            return None
        shortest = self.switch_path(switch, dst_host.switch)
        if not shortest or len(shortest) < 2:
            return None
        direct = shortest[1]
        for nb in sorted(self.neighbors(switch)):
            if nb == direct:
                continue
            if self.switch_path(nb, dst_host.switch, avoid={switch}):
                return self.neighbors(switch)[nb]
        return None

    # ---------- address space ----------
    def used_ips(self) -> set[str]:
        return {h.ip for h in self.hosts.values()}

    def to_dict(self) -> dict:
        return {
            "switches": [{"name": s.name, "dpid": s.dpid} for s in self.switches.values()],
            "hosts": [h.__dict__ for h in self.hosts.values()],
            "links": [ln.__dict__ for ln in self.links],
        }


def _mac(i: int) -> str:
    return f"00:00:00:00:00:{i:02x}"


def build_default_model() -> NetworkModel:
    """The AutoSDN-MTD reference topology (3 switches, triangle mesh, 9 hosts)."""
    m = NetworkModel()
    for i, name in enumerate(("s1", "s2", "s3"), start=1):
        m.switches[name] = Switch(name, i)

    spec = [
        # name,   ip,           switch, port, role
        ("h1",     "10.0.1.1",   "s1", 1, "client"),
        ("h2",     "10.0.1.2",   "s1", 2, "client"),
        ("mgmt",   "10.0.1.100", "s1", 3, "management"),
        ("h3",     "10.0.2.1",   "s2", 1, "server"),
        ("h4",     "10.0.2.2",   "s2", 2, "server"),
        ("decoy1", "10.0.2.200", "s2", 3, "decoy"),
        ("h5",     "10.0.3.1",   "s3", 1, "server"),
        ("h6",     "10.0.3.2",   "s3", 2, "client"),
        ("atk1",   "10.0.3.99",  "s3", 3, "attacker"),
    ]
    for idx, (name, ip, sw, port, role) in enumerate(spec, start=1):
        m.hosts[name] = Host(name, ip, _mac(idx), sw, port, role)

    # Inter-switch links, added after hosts -> ports 4 and 5.
    m.links = [
        Link("s1", 4, "s2", 4),
        Link("s2", 5, "s3", 4),
        Link("s1", 5, "s3", 5),
    ]
    return m


DEFAULT_MODEL = build_default_model()
