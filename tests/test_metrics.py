import json
from core.metrics import MetricsTracker


def test_metrics_summary_requires_auth(client):
    """Telemetry endpoint must stay protected by JWT."""
    resp = client.get('/api/v1/metrics/summary', headers={'Accept': 'application/json'})
    assert resp.status_code == 401


def test_metrics_accuracy_and_exclusion(client):
    """Verify real requests update totals, successes, failures, and response times accurately."""
    # 1. Success requests: /health (200) + register (201) + login (200)
    assert client.get('/health').status_code == 200

    reg = client.post(
        '/api/v1/auth/register',
        data=json.dumps({
            'username': 'telemetry_user',
            'email': 'telemetry@example.com',
            'password': 'Password123',
            'role': 'Reviewer',
        }),
        content_type='application/json',
    )
    assert reg.status_code == 201

    login_ok = client.post(
        '/api/v1/auth/login',
        data=json.dumps({'username': 'telemetry_user', 'password': 'Password123'}),
        content_type='application/json',
    )
    assert login_ok.status_code == 200
    token = json.loads(login_ok.data)['data']['access_token']

    # 2. Failure request: invalid credentials (401)
    login_bad = client.post(
        '/api/v1/auth/login',
        data=json.dumps({'username': 'telemetry_user', 'password': 'WrongPassword1'}),
        content_type='application/json',
    )
    assert login_bad.status_code == 401

    # 3. Excluded polling & static endpoints must NOT inflate total_requests
    for _ in range(3):
        summary_resp = client.get(
            '/api/v1/metrics/summary',
            headers={'Authorization': f'Bearer {token}', 'Accept': 'application/json'},
        )
        assert summary_resp.status_code == 200

    data = json.loads(summary_resp.data)
    assert data['total_requests'] == 4  # /health + register + login_ok + login_bad
    assert data['success_count'] == 3
    assert data['failure_count'] == 1
    assert data['success_rate'] == '75.00%'
    assert data['success_rate_num'] == 75.0
    assert data['avg_response_time_num'] >= 0.0
    assert data['avg_response_time_ms'].endswith('ms')
    assert data['persisted'] is True
    assert data['last_request']['path'] == '/api/v1/auth/login'
    assert data['last_request']['status_code'] == 401
    assert 'JWT' in data['security_layers']
    assert 'AES-256-GCM' in data['security_layers']


def test_metrics_persist_across_tracker_restart(client):
    """Simulates server restart / multi-worker read by creating a fresh MetricsTracker instance."""
    client.get('/health')
    client.get('/nonexistent-endpoint-404')

    fresh_tracker = MetricsTracker()
    summary = fresh_tracker.get_summary()
    assert summary['total_requests'] == 2
    assert summary['success_count'] == 1
    assert summary['failure_count'] == 1
    assert summary['success_rate'] == '50.00%'
    assert summary['persisted'] is True


def test_dashboard_renders_live_persisted_telemetry(client):
    """Dashboard SSR renders real persisted metrics rather than hardcoded zeros."""
    client.get('/health')
    client.post(
        '/api/v1/auth/register',
        data=json.dumps({
            'username': 'dash_user',
            'email': 'dash@example.com',
            'password': 'Password123',
            'role': 'Reviewer',
        }),
        content_type='application/json',
    )
    client.post(
        '/api/v1/auth/login',
        data=json.dumps({'username': 'dash_user', 'password': 'Password123'}),
        content_type='application/json',
    )

    dash = client.get('/dashboard')
    assert dash.status_code == 200
    html = dash.data.decode('utf-8')
    assert '100.00%</span> Success Rate' in html
    assert '3 ok · 0 err' in html
