"""The collector is stopped by Compose before this test, independently of PostgreSQL."""
from uuid import uuid4


def test_collector_outage_does_not_block_directory(api):
    assert api.get('/status', timeout=5000).json() is True
    response = api.post('/api/v1/persons', data={'name':'telemetry_outage_' + uuid4().hex, 'display_name':'Collector unavailable'}, timeout=5000)
    assert response.status == 201, response.text()
    assert api.get('/api/v1/persons/' + response.json()['uuid'], timeout=5000).status == 200
