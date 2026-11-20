"""The Mininet SDK boundary must receive the frozen topology's actual identities."""
import importlib
import sys
from types import ModuleType

import pytest

from topology.model import DEFAULT_MODEL, PREFIX_LEN


class RecordingMininet:
    """Record configuration at the external Mininet API; no network is emulated."""

    def __init__(self, **options):
        self.options = options
        self.hosts = {}
        self.switches = {}
        self.links = []

    def addController(self, name, **options):
        return name

    def addHost(self, name, **options):
        self.hosts[name] = options
        return name

    def addSwitch(self, name, **options):
        self.switches[name] = options
        return name

    def addLink(self, left, right, **options):
        self.links.append((left, right, options))

    def stop(self):
        self.stopped = True


@pytest.fixture
def topology_builder(monkeypatch):
    # Mininet's kernel/SDK boundary cannot run on Windows. Keep model and builder real.
    modules = {
        'mininet.net': {'Mininet': RecordingMininet},
        'mininet.node': {'RemoteController': object, 'OVSSwitch': object},
        'mininet.cli': {'CLI': lambda net: None},
        'mininet.log': {'setLogLevel': lambda level: None, 'info': lambda message: None},
        'mininet.link': {'TCLink': object},
    }
    for name, symbols in modules.items():
        module = ModuleType(name)
        module.__dict__.update(symbols)
        monkeypatch.setitem(sys.modules, name, module)
    return importlib.reload(importlib.import_module('topology.autosdn_topo'))


def test_reference_hosts_have_model_addresses_macs_and_no_fictitious_gateway(topology_builder):
    # Regression: /24 gateways and generated MACs contradicted the /16 compiler model.
    network = topology_builder.create_topology()
    assert set(network.hosts) == set(DEFAULT_MODEL.hosts)
    for name, host in DEFAULT_MODEL.hosts.items():
        assert network.hosts[name]['ip'] == f'{host.ip}/{PREFIX_LEN}'
        assert network.hosts[name]['mac'] == host.mac
        assert not network.hosts[name].get('defaultRoute')
    assert network.options['autoSetMacs'] is False


def test_switch_identity_and_port_peers_match_compiler_model(topology_builder):
    network = topology_builder.create_topology()
    assert set(network.switches) == set(DEFAULT_MODEL.switches)
    for name, switch in DEFAULT_MODEL.switches.items():
        assert network.switches[name]['dpid'] == f'{switch.dpid:016x}'
        assert network.switches[name]['protocols'] == 'OpenFlow13'
    peers = {}
    for left, right, options in network.links:
        if left in network.switches:
            peers[left, options['port1']] = ('switch', right)
        else:
            assert options['port1'] == 0
        peers[right, options['port2']] = ('switch' if left in network.switches else 'host', left)
    expected_peers = {
        (switch, port): DEFAULT_MODEL.port_peer(switch, port)
        for switch in DEFAULT_MODEL.switches for port in DEFAULT_MODEL.valid_ports(switch)
    }
    assert peers == expected_peers


@pytest.mark.parametrize('connected, loss, expected_error', [
    (False, 0, 'did not connect'),
    (True, 12.5, 'packet loss'),
])
def test_failed_baseline_checks_release_network_resources(topology_builder, monkeypatch, connected, loss, expected_error):
    # SDK fake returns controlled connection/loss evidence; real runner decides and cleans up.
    network = RecordingMininet()
    monkeypatch.setattr(network, 'start', lambda: None, raising=False)
    monkeypatch.setattr(network, 'waitConnected', lambda timeout: connected, raising=False)
    monkeypatch.setattr(network, 'pingAll', lambda timeout: loss, raising=False)
    monkeypatch.setattr(sys.modules['mininet.net'], 'Mininet', lambda **options: network)
    with pytest.raises(RuntimeError, match=expected_error):
        topology_builder.run_topology(with_cli=False)
    assert network.stopped is True


def test_link_creation_failure_releases_partial_network(topology_builder, monkeypatch):
    network = RecordingMininet()

    def unavailable_link(*nodes, **options):
        raise OSError('Cannot create network namespace link')

    monkeypatch.setattr(network, 'addLink', unavailable_link)
    monkeypatch.setattr(sys.modules['mininet.net'], 'Mininet', lambda **options: network)
    with pytest.raises(OSError, match='namespace link'):
        topology_builder.create_topology()
    assert network.stopped is True
