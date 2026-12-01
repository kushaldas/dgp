"""Exercise real OTLP gRPC ingestion and prepare both authentication audit protocols."""
import base64
import json
from pathlib import Path
import time
from uuid import uuid4
from test_auth import enroll
from test_ldap import ldap, BASE

ROOT = Path('/data/migrations.d')


def trace_hex(value):
    if len(value) == 32:
        return value.lower()
    return base64.b64decode(value).hex()


def test_monitoring_traces_and_auth_denials(api, anonymous, person):
    trace = uuid4().hex
    private = 'private-query-' + uuid4().hex
    headers = {'traceparent': '00-' + trace + '-' + uuid4().hex[:16] + '-01',
               'X-Private-Test': private}
    response = api.get('/api/v1/persons/' + person['uuid'], params={'private': private}, headers=headers)
    assert response.status == 200
    deadline = time.monotonic() + 30
    traces = ROOT / 'otel-traces.jsonl'
    selected = []
    while not any(span['name'] == 'http.request' for span in selected):
        selected = []
        if traces.exists():
            lines = traces.read_text().splitlines()
            for line in lines:
                try: packet = json.loads(line)
                except json.JSONDecodeError: continue  # The exporter may be appending its next line.
                for resource in packet.get('resourceSpans', []):
                    attrs = {a['key']: a['value'] for a in resource['resource']['attributes']}
                    for scope in resource.get('scopeSpans', []):
                        for span in scope.get('spans', []):
                            if trace_hex(span['traceId']) == trace:
                                assert attrs['service.name']['stringValue'] == 'dgp-container-tests'
                                selected.append(span)
        assert any(span['name'] == 'http.request' for span in selected) or time.monotonic() < deadline, 'No correlated spans reached the real OTLP collector'
        if not any(span['name'] == 'http.request' for span in selected): time.sleep(0.2)
    assert private not in json.dumps(selected)
    request = next(span for span in selected if span['name'] == 'http.request')
    fields = {a['key']: a['value'] for a in request['attributes']}
    assert fields['http.route']['stringValue'] == '/api/v1/persons/{id}'
    assert int(fields['http.response.status_code']['intValue']) == 200
    assert fields['test.exporter_header']['stringValue'] == 'encoded header'
    assert any(span['name'].startswith('database.') for span in selected)

    account = enroll(api, anonymous, person)
    assert anonymous.post('/api/v1/auth/start', data={'name':person['name'], 'credential':account['credential']}).status == 200
    assert anonymous.post('/api/v1/auth/totp', data={'code':account['codes'].pop()}).status == 200
    wrong = 'rejected-password-' + uuid4().hex
    spoofed = {'Forwarded':'for=203.0.113.99', 'X-Forwarded-For':'203.0.113.99'}
    assert anonymous.post('/api/v1/auth/password', data={'password':wrong}, headers=spoofed).status == 401
    unknown = 'unknown_' + uuid4().hex
    assert anonymous.post('/api/v1/auth/start', data={'name':unknown}).status == 401
    ldap('ldapwhoami', dn='uid=' + person['name'] + ',' + BASE, password=wrong, expected=49)
    (ROOT / 'monitoring-state').write_text(json.dumps({'uuid':person['uuid'], 'name':person['name'], 'forbidden':[wrong,unknown,private]}))
