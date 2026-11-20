"""Visual lab contracts exercised with real compiler, QVA and loopback HTTP."""
import threading

import httpx
import pytest

from visual_lab.engine import ExperimentRequest, evaluate_experiment
from visual_lab.server import LabServer


@pytest.fixture(scope='module')
def lab_client():
    with LabServer(0) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with httpx.Client(base_url=f'http://127.0.0.1:{server.server_port}', trust_env=False) as client:
                yield client
        finally:
            server.shutdown()
            thread.join(timeout=5)


@pytest.mark.parametrize('strategy, destination, switches, radius', [
    ('decoy_redirect', 'decoy1', ['s3', 's2'], 2),
    ('ip_mutation', None, ['s3'], 1),
    ('path_reroute', 'h3', ['s3', 's1', 's2'], 0),
])
def test_active_defenses_show_real_forwarding_and_preserve_legitimate_pairs(
    lab_client, strategy, destination, switches, radius,
):
    response = lab_client.post('/api/experiment', json={'strategy_type': strategy, 'phase': 'active'})
    assert response.status_code == 200
    report = response.json()
    assert report['verification']['status'] == 'approved'
    assert report['verification']['blast_radius'] == radius
    packet = report['packets']['attacker']['after']['forward']
    assert packet['delivered_to'] == destination
    assert packet['path'] == ['atk1', *switches, *([destination] if destination else [])]
    assert packet['status'] == ('delivered' if destination else 'dropped')
    assert report['packets']['attacker']['before']['forward']['delivered_to'] == 'h3'
    assert report['legitimate_audit'] == {
        'checked': 56, 'unchanged': 56, 'violations': [], 'route_changes': [],
    }
    if strategy == 'decoy_redirect':
        reverse = report['packets']['attacker']['after']['reverse']
        assert reverse['src_ip'] == '10.0.2.200'
        assert reverse['final_src'] == '10.0.2.1'
        assert reverse['delivered_to'] == 'atk1'


@pytest.mark.parametrize('phase, elapsed, state', [
    ('baseline', 0, 'baseline'),
    ('active', 119, 'active'),
    ('active', 120, 'expired'),
    ('active', 121, 'expired'),
    ('rollback', 10, 'rolled_back'),
])
def test_expiry_boundary_and_rollback_restore_model_forwarding(phase, elapsed, state):
    report = evaluate_experiment(ExperimentRequest(phase=phase, elapsed_sec=elapsed, ttl_sec=120))
    active = state == 'active'
    assert report['lifecycle']['state'] == state
    assert report['lifecycle']['active_rule_count'] == (2 if active else 0)
    assert report['lifecycle']['remaining_sec'] == (1 if active else 0)
    assert report['packets']['attacker']['after']['forward']['delivered_to'] == ('decoy1' if active else 'h3')


@pytest.mark.parametrize('source, phase, elapsed, expected_status', [
    ('10.0.3.99', 'active', 0, 'delivered'),
    ('10.0.1.1', 'active', 0, 'arp_unresolved'),
    ('10.0.3.99', 'active', 120, 'arp_unresolved'),
    ('10.0.3.99', 'rollback', 0, 'arp_unresolved'),
    ('10.0.3.99', 'baseline', 0, 'arp_unresolved'),
])
def test_virtual_address_discovery_is_requester_scoped_and_expires(source, phase, elapsed, expected_status):
    settings = {'strategy_type': 'ip_mutation', 'phase': phase, 'elapsed_sec': elapsed}
    proposal_report = evaluate_experiment(ExperimentRequest(**settings))
    vip = proposal_report['proposal']['arp_entries'][0]['ip']
    report = evaluate_experiment(ExperimentRequest(**settings, probe_src_ip=source, probe_dst_ip=vip))
    exchange = report['packets']['selected']['after']
    assert exchange['forward']['status'] == expected_status
    assert report['packets']['selected']['before']['forward']['status'] == 'arp_unresolved'
    if expected_status == 'delivered':
        assert exchange['forward']['dst_ip'] == vip
        assert exchange['forward']['final_dst'] == '10.0.2.1'
        assert exchange['forward']['delivered_to'] == 'h3'
        assert exchange['reverse']['final_src'] == vip
        assert exchange['reverse']['delivered_to'] == 'atk1'
    else:
        assert exchange['forward']['path'] == [report['packets']['selected']['after']['forward']['source']]
        assert exchange['reverse'] is None


def test_qva_rejection_never_activates_candidate_rules(lab_client):
    response = lab_client.post('/api/experiment', json={'attacker_ip': '10.0.1.100', 'phase': 'active'})
    assert response.status_code == 200
    report = response.json()
    assert report['verification']['status'] == 'hard_reject'
    assert 'protected' in report['verification']['overall_reason'].lower()
    assert report['lifecycle']['state'] == 'rejected'
    assert report['lifecycle']['active_rule_count'] == 0
    assert report['packets']['selected']['after'] == report['packets']['selected']['before']


def test_probe_can_select_an_independent_legitimate_host_pair(lab_client):
    response = lab_client.post('/api/experiment', json={
        'phase': 'active', 'probe_src_ip': '10.0.1.2', 'probe_dst_ip': '10.0.3.1',
    })
    assert response.status_code == 200
    selected = response.json()['packets']['selected']
    assert selected['after'] == selected['before']
    assert selected['after']['forward']['path'] == ['h2', 's1', 's3', 'h5']
    assert selected['after']['reverse']['path'] == ['h5', 's3', 's1', 'h2']


def test_independent_requests_do_not_share_active_mutations_or_vip_allocations(lab_client):
    active = lab_client.post('/api/experiment', json={'strategy_type': 'ip_mutation', 'phase': 'active'}).json()
    baseline = lab_client.post('/api/experiment', json={'strategy_type': 'ip_mutation'}).json()
    assert active['lifecycle']['active_rule_count'] == 3
    assert baseline['lifecycle']['active_rule_count'] == 0
    assert active['proposal']['arp_entries'] == baseline['proposal']['arp_entries']
    assert baseline['packets']['attacker']['after']['forward']['delivered_to'] == 'h3'


@pytest.mark.parametrize('settings, reason', [
    ({'target_ip': '10.0.1.100'}, 'management'),
    ({'strategy_type': 'path_reroute', 'target_ip': '10.0.3.1'}, 'alternate'),
    ({'probe_src_ip': '10.9.9.9'}, 'Unknown source'),
    ({'proposed_changes': [{'actions': ['output:999']}]}, 'Invalid experiment'),
])
def test_unrealizable_or_low_level_requests_return_errors_without_fake_enforcement(lab_client, settings, reason):
    response = lab_client.post('/api/experiment', json={**settings, 'phase': 'active'})
    assert response.status_code == 422
    assert reason in response.json()['error']
    assert 'lifecycle' not in response.json()


@pytest.mark.parametrize('headers', [
    {'Host': 'attacker.example'},
    {'Origin': 'https://attacker.example'},
    {'Sec-Fetch-Site': 'cross-site'},
])
def test_foreign_web_origins_cannot_access_the_model_api(lab_client, headers):
    response = lab_client.post('/api/experiment', json={}, headers=headers)
    assert response.status_code == 403
    assert 'proposal' not in response.json()


def test_oversized_and_non_json_posts_are_bounded_before_evaluation(lab_client):
    oversized = lab_client.post('/api/experiment', content=' ' * 8193, headers={'Content-Type': 'application/json'})
    assert oversized.status_code == 422
    assert '8192' in oversized.json()['error']
    form = lab_client.post('/api/experiment', data={'phase': 'active'})
    assert form.status_code == 415
    malformed = lab_client.post('/api/experiment', content=b'\xff', headers={'Content-Type': 'application/json'})
    assert malformed.status_code == 400
    nested = lab_client.post('/api/experiment', content='[' * 1100 + '0',
                             headers={'Content-Type': 'application/json'})
    assert nested.status_code == 400


@pytest.mark.parametrize('route', ['/AGENTS.md', '/..%2fAGENTS.md', '/visual_lab/engine.py', '/.env'])
def test_static_routes_cannot_expose_repository_files(lab_client, route):
    response = lab_client.get(route)
    assert response.status_code == 404
    assert response.json() == {'error': 'Unknown lab route.'}


def test_unconfigured_live_view_cannot_turn_the_model_into_observed_data(lab_client):
    response = lab_client.get('/api/live')
    assert response.status_code == 503
    assert response.json() == {'mode': 'unavailable', 'reason': 'not_configured'}
    assert lab_client.get('/live').status_code == 200
