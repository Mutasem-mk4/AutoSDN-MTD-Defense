#!/usr/bin/env python3
"""Build the reference /16 Mininet network with the compiler's exact identities.

Requires Linux, Mininet/OVS and a controller providing the modeled baseline and
Proxy ARP. A failed connection or ping check raises and always stops the network.
Run from the repository root: sudo python topology/autosdn_topo.py
"""
from __future__ import annotations

import sys

# Support both direct script execution and package imports using the same file.
if __package__:
    from topology.model import DEFAULT_MODEL, PREFIX_LEN
    from topology.profiles import configured_model
else:
    from pathlib import Path

    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from topology.model import DEFAULT_MODEL, PREFIX_LEN
    from topology.profiles import configured_model


def create_topology(network_model=DEFAULT_MODEL):
    from mininet.link import TCLink
    from mininet.net import Mininet
    from mininet.node import OVSSwitch, RemoteController

    network = Mininet(controller=RemoteController, switch=OVSSwitch, link=TCLink,
                      autoSetMacs=False, build=False)
    try:
        network.addController('c0', controller=RemoteController, ip='127.0.0.1', port=6633)
        for switch in network_model.switches.values():
            network.addSwitch(switch.name, protocols='OpenFlow13', dpid=f'{switch.dpid:016x}')
        for host in network_model.hosts.values():
            network.addHost(host.name, ip=f'{host.ip}/{PREFIX_LEN}', mac=host.mac)
            network.addLink(host.name, host.switch, port1=0, port2=host.port)
        for link in network_model.links:
            network.addLink(link.a, link.b, port1=link.a_port, port2=link.b_port, bw=100, delay='1ms')
    except BaseException:  # Release kernel resources on construction failure/Ctrl+C, then propagate.
        network.stop()
        raise
    return network


def run_topology(with_cli: bool = True):
    from mininet.cli import CLI
    from mininet.log import setLogLevel

    setLogLevel('info')
    network = create_topology(configured_model())
    try:
        network.start()
        if not network.waitConnected(timeout=10):
            raise RuntimeError('Switches did not connect to the controller within 10 seconds')
        loss_percent = network.pingAll(timeout=2)
        if loss_percent != 0:
            raise RuntimeError(f'Baseline connectivity failed: {loss_percent}% packet loss')
        if with_cli:
            CLI(network)
    finally:
        network.stop()


if __name__ == '__main__':
    run_topology(with_cli='--no-cli' not in sys.argv)
