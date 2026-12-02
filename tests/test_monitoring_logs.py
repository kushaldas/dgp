"""The orchestrator captures container stdout/stderr; assertions remain in a container."""
import datetime
import ipaddress
import json
from pathlib import Path
from urllib.parse import urlsplit


def test_dedicated_authentication_audit_stream(base_url):
    root = Path('/data/migrations.d')
    state = json.loads((root / 'monitoring-state').read_text())
    output = (root / 'auth-audit.jsonl').read_text()
    diagnostics = (root / 'server.log').read_text()
    traces = (root / 'otel-traces.jsonl').read_text()
    bootstrap = Path('/run/dgp/bootstrap-token').read_text().strip()
    assert bootstrap not in output + diagnostics + traces
    for secret in state['forbidden']:
        assert secret not in output + diagnostics + traces
    events = [json.loads(line) for line in output.splitlines()]
    assert events and all(event['event'] == 'authentication_denied' for event in events)
    own = [event for event in events if event['account_uuid'] == state['uuid']]
    assert {event['protocol'] for event in own} == {'HTTPS','LDAPS'}
    for event in own:
        assert event['spn'] == state['name'] + '@' + urlsplit(base_url).hostname
        assert event['source'] and not event['source'].startswith('203.0.113.99:')
        ipaddress.ip_address(event['source'].rsplit(':',1)[0].strip('[]'))
        assert datetime.datetime.fromisoformat(event['timestamp']).tzinfo is not None
    assert any(event['account_uuid'] is None and event['spn'] is None for event in events)
    assert 'authentication_denied' not in diagnostics
