"""Explicit topology selection for the isolated AutoSDN labs."""

import os

from topology.model import Host, Link, NetworkModel, Switch, build_default_model


def build_expanded_model() -> NetworkModel:
    """Match the five-switch GNS3 layout with both redundant links available to OpenFlow."""
    model = build_default_model()
    for zone in (4, 5):
        switch = f's{zone}'
        model.switches[switch] = Switch(switch, zone)
        for port, role in enumerate(('client', 'server', 'client'), start=1):
            number = 6 + (zone - 4) * 3 + port
            name = f'h{number}'
            model.hosts[name] = Host(name, f'10.0.{zone}.{port}', f'00:00:00:00:00:{number + 3:02x}',
                                     switch, port, role)
    model.links.extend((Link('s2', 6, 's4', 4), Link('s4', 5, 's5', 4), Link('s3', 6, 's5', 5)))
    return model


def configured_model() -> NetworkModel:
    """Select the model before creating a controller epoch or a defense runner."""
    profile = os.environ.get('AUTOSDN_TOPOLOGY', 'default')
    if profile == 'default':
        return build_default_model()
    if profile == 'gns3-expanded':
        return build_expanded_model()
    raise ValueError('AUTOSDN_TOPOLOGY must be default or gns3-expanded')
