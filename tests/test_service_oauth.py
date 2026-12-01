"""Service OAuth grants preserve original API-token authority and current graph."""
from test_auth import login
from test_services import service, token as issue_api_token
from test_oidc import oidc, replace_members, verify_id, info, inspect, refresh, basic

EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange'
ACCESS = 'urn:ietf:params:oauth:token-type:access_token'


def exchange(client, app, source, **changes):
    form = {'grant_type': EXCHANGE, 'client_id': app['name'], 'subject_token': source,
            'subject_token_type': ACCESS, 'audience': app['name'], 'scope': 'openid profile'}
    form.update(changes)
    return client.post('/oauth2/token', form=form)


def test_service_oauth_exchange_ceiling_and_source_revocation(api, anonymous, oidc, base_url, db):
    app, account, group = oidc
    login(anonymous, account, reauth=True)
    machine = service(api, account)
    early = issue_api_token(anonymous, machine)
    replace_members(api, group, [account['person']['uuid'], machine['uuid']])
    assert exchange(anonymous, app, early['token']).status == 400
    source = issue_api_token(anonymous, machine)
    response = exchange(anonymous, app, source['token'])
    assert response.status == 200, response.text()
    tokens = response.json()
    assert tokens['issued_token_type'] == ACCESS
    import hashlib
    from test_oidc import b64
    expiry = db.execute('SELECT extract(epoch FROM expires_at) FROM oauth_artifact WHERE token_hash=%s', (b64(hashlib.sha256(tokens['access_token'].encode()).digest()),)).fetchone()[0]
    assert expiry == inspect(anonymous, app, tokens['access_token'])['exp']
    claims = verify_id(anonymous, app, tokens['id_token'], base_url)[1]
    assert claims['sub'] == machine['uuid']
    assert info(anonymous, app, tokens['access_token']).json()['preferred_username'].startswith(machine['name'] + '@')
    refreshed = refresh(anonymous, app, tokens['refresh_token'])
    assert refreshed.status == 200, refreshed.text()
    assert anonymous.delete(f"/api/v1/service-accounts/{machine['uuid']}/tokens/{source['uuid']}").status == 204
    assert not inspect(anonymous, app, refreshed.json()['access_token'])['active']
    assert refresh(anonymous, app, refreshed.json()['refresh_token']).status == 400


def test_service_oauth_rejects_confused_credentials_and_targets(api, anonymous, oidc, token):
    app, account, group = oidc
    login(anonymous, account, reauth=True)
    machine = service(api, account)
    replace_members(api, group, [account['person']['uuid'], machine['uuid']])
    source = issue_api_token(anonymous, machine)
    assert exchange(anonymous, app, token).status == 400
    assert exchange(anonymous, app, source['token'], client_secret=app['secret']).status == 400
    assert exchange(anonymous, app, source['token'], actor_token='unsupported').status == 400
    assert exchange(anonymous, app, source['token'], requested_token_type='urn:unsupported').status == 400
    response = exchange(anonymous, app, source['token'], audience='other')
    assert response.status == 400 and response.json()['error'] == 'invalid_target'
    assert exchange(anonymous, app, source['token'], resource='https://other.example/').json()['error'] == 'invalid_target'
    assert exchange(anonymous, app, source['token'], scope='openid ungranted').status == 400
    assert exchange(anonymous, app, source['token'], resource=app['config']['landing_url']).status == 200


def test_client_credentials_require_live_service_binding(api, anonymous, oidc):
    app, account, group = oidc
    login(anonymous, account, reauth=True)
    machine = service(api, account)
    replace_members(api, group, [account['person']['uuid'], machine['uuid']])
    source = issue_api_token(anonymous, machine)
    endpoint = f"/api/v1/system/oauth2/{app['name']}/service-binding"
    form = {'grant_type': 'client_credentials', 'scope': 'profile'}
    assert anonymous.post('/oauth2/token', form=form, headers=basic(app)).status == 400
    assert anonymous.post(endpoint, data={'service_token': source['token']}).status == 403
    response = api.post(endpoint, data={'service_token': source['token']})
    assert response.status == 204, response.text()
    assert api.get(endpoint).json()['service_account'] == machine['uuid']
    response = anonymous.post('/oauth2/token', form=form, headers=basic(app))
    assert response.status == 200, response.text()
    tokens = response.json()
    assert 'id_token' not in tokens and 'refresh_token' not in tokens
    assert inspect(anonymous, app, tokens['access_token'])['sub'] == machine['uuid']
    assert info(anonymous, app, tokens['access_token']).status == 401
    assert anonymous.post('/oauth2/token', form=dict(form, scope='openid'), headers=basic(app)).status == 400
    assert api.delete(endpoint).status == 204
    assert not inspect(anonymous, app, tokens['access_token'])['active']
    assert api.post(endpoint, data={'service_token': source['token']}).status == 204
    assert not inspect(anonymous, app, tokens['access_token'])['active']
    assert anonymous.post('/oauth2/token', form=form, headers=basic(app)).status == 200


def test_generated_service_password_is_read_only_http_and_rotates(api, anonymous, oidc, person_data, token):
    import base64
    app, account, group = oidc
    login(anonymous, account, reauth=True)
    machine = service(api, account)
    replace_members(api, group, [account['person']['uuid'], machine['uuid']])
    path = f"/api/v1/service-accounts/{machine['uuid']}/generated-password"
    assert api.post(path, data={}).status == 403  # Provisioning token cannot mint a named credential.
    response = anonymous.post(path, data={})
    assert response.status == 201, response.text()
    password = response.json()['password']
    headers = {'Authorization': 'Basic ' + base64.b64encode((machine['name'] + ':' + password).encode()).decode()}
    result = anonymous.get('/api/v1/auth/session', headers=headers)
    assert result.status == 200 and result.json()['person'] == machine['uuid'] and not result.json()['writable']
    assert anonymous.post('/api/v1/persons', data=person_data, headers=headers).status == 403
    wrong_name = {'Authorization': 'Basic ' + base64.b64encode(('someone_else:' + password).encode()).decode()}
    assert anonymous.get('/api/v1/auth/session', headers=wrong_name).status == 401
    assert anonymous.post('/api/v1/auth/start', data={'name': machine['name']}).status == 401
    assert exchange(anonymous, app, password).status == 400
    assert api.post(f"/api/v1/system/oauth2/{app['name']}/service-binding", data={'service_token': password}).status == 400
    # An API token remains valid across independent generated-password rotation.
    source = issue_api_token(anonymous, machine)
    assert anonymous.post(path, data={}).status == 201
    assert anonymous.get('/api/v1/auth/session', headers=headers).status == 401
    assert exchange(anonymous, app, source['token']).status == 200
    assert anonymous.delete(path).status == 204


def test_service_oauth_cli_binding_and_password(api, anonymous, oidc, base_url, tmp_path, token):
    from test_cli import run_cli
    app, account, group = oidc
    login(anonymous, account, reauth=True)
    session_token = next(c['value'] for c in anonymous.storage_state()['cookies'] if c['name'] == '__Host-dgp-session')
    machine = service(api, account)
    source = issue_api_token(anonymous, machine)
    source_path = tmp_path / 'service-token'
    source_path.write_text(source['token']); source_path.chmod(0o600)
    run_cli(base_url, tmp_path, 'system', 'oauth2', 'set-service-binding', app['name'], str(source_path), token=token)
    result = run_cli(base_url, tmp_path, 'system', 'oauth2', 'get-service-binding', app['name'], token=token)
    assert result['service_account'] == machine['uuid']
    # The named elevated session is accepted by the actual CLI, without copying browser cookies.
    result = run_cli(base_url, tmp_path, 'service-account', 'credential', 'generate', machine['name'], token=session_token)
    assert result['password'].startswith('spw_')
    status = run_cli(base_url, tmp_path, 'service-account', 'credential', 'status', machine['name'], token=session_token)
    assert len(status) == 1 and status[0]['generated_password']


def test_service_oauth_public_exchange_keeps_browser_origin_binding(api, anonymous, oidc, base_url):
    from test_oidc import create_client
    _, account, group = oidc
    login(anonymous, account, reauth=True)
    machine = service(api, account)
    replace_members(api, group, [account['person']['uuid'], machine['uuid']])
    source = issue_api_token(anonymous, machine)
    app = create_client(api, group, public=True)
    form = {'grant_type': EXCHANGE, 'client_id': app['name'], 'subject_token': source['token'],
            'subject_token_type': ACCESS, 'audience': app['name'], 'scope': 'openid profile'}
    response = anonymous.post('/oauth2/token', form=form, headers={'Origin': 'https://rp.example.test'})
    assert response.status == 200, response.text()
    assert response.headers['access-control-allow-origin'] == 'https://rp.example.test'
    assert verify_id(anonymous, app, response.json()['id_token'], base_url)[1]['sub'] == machine['uuid']
    assert refresh(anonymous, app, response.json()['refresh_token']).status == 200
