"""Run the actual CLI as a separate process inside the Python test container."""

import json
import os
from pathlib import Path
import subprocess
import sys
from uuid import uuid4

from playwright.sync_api import expect

from test_auth import enroll, grant


def run_cli(base_url, directory, *arguments, token=None, name=None, password=None, code=None, expected=0):
    env = dict(os.environ, DGP_URL=base_url, DGP_CA='/run/dgp/ca.crt', DGP_SESSION_DIR=str(directory), DGP_OUTPUT='json')
    for key, value in [('DGP_API_TOKEN', token), ('DGP_NAME', name), ('DGP_PASSWORD', password), ('DGP_CODE', code)]:
        if value is not None:
            env[key] = value
        else:
            env.pop(key, None)
    result = subprocess.run([sys.executable, '/tests/client/dgpctl.py', *arguments], env=env, text=True, capture_output=True, timeout=30)
    assert result.returncode == expected, result.stderr
    return json.loads(result.stdout) if result.stdout else None


def test_cli_login_stepup_crud_and_private_cache(api, anonymous, person, token, base_url, tmp_path):
    account = enroll(api, anonymous, person)
    grant(api, person, 'idm_people_admins')
    result = run_cli(base_url, tmp_path, 'login', name=person['name'], password=account['password'], code=account['codes'].pop())
    assert not result['writable'] and 'token' not in result
    files = list(tmp_path.glob('*.json'))
    assert len(files) == 1 and files[0].stat().st_mode & 0o777 == 0o600
    sessions = run_cli(base_url, tmp_path, 'session', 'list')
    assert sessions[0]['name'] == person['name'] and 'token' not in sessions[0]
    run_cli(base_url, tmp_path, 'person', 'create', 'blocked_' + uuid4().hex, 'Blocked', expected=1)
    assert run_cli(base_url, tmp_path, 'reauth', password=account['password'], code=account['codes'].pop())['writable']
    name = 'cli_' + uuid4().hex
    created = run_cli(base_url, tmp_path, 'person', 'create', name, 'CLI person')
    assert created['name'] == name
    assert run_cli(base_url, tmp_path, 'person', 'get', name)['uuid'] == created['uuid']
    run_cli(base_url, tmp_path, 'logout')
    assert run_cli(base_url, tmp_path, 'session', 'list') == []
    assert person['name'] not in files[0].read_text()


def test_cli_verified_tls_schema_and_instance_isolation(base_url, token, tmp_path):
    schema = run_cli(base_url, tmp_path, 'system', 'download-schema', token=token)
    assert schema['openapi'] == '3.1.0'
    assert '/api/v1/auth/start' in schema['paths']
    run_cli(base_url, tmp_path, '--instance', 'other', 'self', 'whoami', expected=1)
    config = tmp_path / 'client.toml'
    config.write_text('uri = "http://app:8443"\n')
    # The URL validator fails before attempting a downgraded network connection.
    result = subprocess.run([sys.executable, '/tests/client/dgpctl.py', '--url', 'http://app:8443', 'self', 'whoami'], env=dict(os.environ, DGP_SESSION_DIR=str(tmp_path)), capture_output=True, text=True, timeout=10)
    assert result.returncode == 1 and 'HTTPS origin' in result.stderr


def test_swagger_is_local_and_schema_is_accessible(page, base_url, anonymous):
    requested = []
    page.on('request', lambda request: requested.append(request.url))
    page.goto(base_url + '/docs')
    expect(page.get_by_text('DGP Directory API', exact=False).first).to_be_visible()
    expect(page.locator('.opblock').first).to_be_visible()
    assert all(url.startswith(base_url + '/') or url.startswith('data:') for url in requested)
    schema = anonymous.get('/openapi.json').json()
    assert schema['components']['securitySchemes']['credentialUpdate']['name'] == 'X-DGP-Credential-Update'
    assert schema['paths']['/api/v1/persons']['post']['requestBody']['required']
    assert schema['paths']['/api/v1/persons/{id}']['put']['parameters'][1]['name'] == 'revision'
