"""OIDC acceptance uses real TLS, PostgreSQL and independent JWT verification."""
import base64
import hashlib
import json
from urllib.parse import parse_qs, urlencode, urlsplit
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from playwright.sync_api import expect

from test_auth import enroll, login
from test_groups import create_group, replace_members as set_members

def replace_members(api, group, members):
    current = api.get("/api/v1/groups/" + group["uuid"]).json()
    response = set_members(api, current, members)
    assert response.status == 200, response.text()
    return response



def b64(value):
    return base64.urlsafe_b64encode(value).decode().rstrip('=')


def unb64(value):
    return base64.urlsafe_b64decode(value + '=' * (-len(value) % 4))


def create_client(api, group, public=False, *, name=None):
    name = name or 'oidc_' + uuid4().hex
    response = api.post('/api/v1/system/oauth2', data={'name': name, 'config': {
        'display_name': 'Test application', 'landing_url': 'https://rp.example.test/',
        'public': public, 'redirect_uris': ['https://rp.example.test/callback'],
        'scope_map': {group['uuid']: ['openid', 'profile', 'email', 'groups_name']},
    }})
    assert response.status == 201, response.text()
    result = response.json()
    result['secret'] = api.get(f'/api/v1/system/oauth2/{name}/secret').json()['secret']
    return result


def basic(app):
    return {'Authorization': 'Basic ' + base64.b64encode(f"{app['name']}:{app['secret']}".encode()).decode()}


def parameters(app, **extra):
    verifier = 'verify-' + uuid4().hex + uuid4().hex
    values = {'client_id': app['name'], 'redirect_uri': app['config']['redirect_uris'][0],
              'response_type': 'code', 'scope': 'openid profile email', 'state': uuid4().hex,
              'nonce': uuid4().hex, 'code_challenge': b64(hashlib.sha256(verifier.encode()).digest()),
              'code_challenge_method': 'S256'}
    values.update(extra)
    return verifier, values


def authorize(client, app, **extra):
    verifier, params = parameters(app, **extra)
    response = client.get('/oauth2/authorise', params=params)
    assert response.status == 200, response.text()
    result = response.json()
    if result.get('consent_required'):
        response = client.post('/oauth2/consent', data={'flow': result['flow'], 'approve': True})
        assert response.status == 200, response.text()
        result = response.json()
    query = parse_qs(urlsplit(result['redirect_uri']).query)
    assert query['state'] == [params['state']]
    return query['code'][0], verifier, params


def exchange(client, app, code, verifier):
    return client.post('/oauth2/token', form={'grant_type': 'authorization_code', 'client_id': app['name'],
                        'code': code, 'code_verifier': verifier, 'redirect_uri': app['config']['redirect_uris'][0]},
                        headers={} if app['config']['public'] else basic(app))


def refresh(client, app, token, **extra):
    return client.post('/oauth2/token', form={'grant_type': 'refresh_token', 'client_id': app['name'],
                        'refresh_token': token, **extra}, headers={} if app['config']['public'] else basic(app))


def info(client, app, token):
    return client.get(f"/oauth2/openid/{app['name']}/userinfo", headers={'Authorization': 'Bearer ' + token})


def inspect(client, app, token):
    response = client.post('/oauth2/token/introspect', form={'token': token}, headers=basic(app))
    assert response.status == 200, response.text()
    return response.json()


def verify_id(client, app, token, base_url):
    """Verify ECDSA with cryptography, not the server's JOSE implementation."""
    head, body, signature = token.split('.')
    header, claims = json.loads(unb64(head)), json.loads(unb64(body))
    assert header['alg'] == 'ES256'
    keys = client.get(f"/oauth2/openid/{app['name']}/public_key.jwk").json()['keys']
    key = next(key for key in keys if key['kid'] == header['kid'])
    assert 'd' not in key
    public = ec.EllipticCurvePublicNumbers(int.from_bytes(unb64(key['x']), 'big'), int.from_bytes(unb64(key['y']), 'big'), ec.SECP256R1()).public_key()
    raw = unb64(signature)
    public.verify(encode_dss_signature(int.from_bytes(raw[:32], 'big'), int.from_bytes(raw[32:], 'big')), (head + '.' + body).encode(), ec.ECDSA(hashes.SHA256()))
    assert claims['iss'] == base_url + '/oauth2/openid/' + app['name']
    assert claims['aud'] == app['name'] or claims['aud'] == [app['name']]
    return header, claims


@pytest.fixture
def oidc(api, anonymous, person):
    group = create_group(api)
    replace_members(api, group, [person['uuid']])
    app = create_client(api, group)
    account = enroll(api, anonymous, person)
    login(anonymous, account)
    return app, account, group


def test_oidc_discovery_registration_and_permissions(api, anonymous, oidc, base_url, db):
    app, account, group = oidc
    response = anonymous.get(f"/oauth2/openid/{app['name']}/.well-known/openid-configuration")
    assert response.status == 200
    metadata = response.json()
    assert metadata['issuer'] == base_url + '/oauth2/openid/' + app['name']
    assert metadata['authorization_endpoint'] == base_url + '/ui/oauth2'
    assert metadata['response_types_supported'] == ['code']
    assert 'implicit' not in metadata['grant_types_supported']
    assert metadata['token_endpoint_auth_methods_supported'] == ['client_secret_basic']
    assert metadata['id_token_signing_alg_values_supported'] == ['ES256']
    assert anonymous.get('/api/v1/system/oauth2').status == 403
    assert anonymous.put(f"/api/v1/system/oauth2/{app['name']}", data={'revision': 1, 'config': app['config']}).status == 403
    assert any(item['name'] == app['name'] for item in anonymous.get('/api/v1/applications').json())
    private = db.execute('SELECT secret FROM oauth_client WHERE id=%s', (app['uuid'],)).fetchone()[0]
    assert app['secret'] not in private
    assert 'secret' not in api.get(f"/api/v1/system/oauth2/{app['name']}").json()
    wrong = dict(app['config'], redirect_uris=['https://rp.example.test/callback#fragment'])
    assert api.put(f"/api/v1/system/oauth2/{app['name']}", data={'revision': 1, 'config': wrong}).status == 400


def test_oidc_pkce_code_refresh_and_live_claims(api, anonymous, oidc, base_url):
    app, account, group = oidc
    code, verifier, params = authorize(anonymous, app)
    assert exchange(anonymous, app, code, 'x' * 64).status == 400
    response = exchange(anonymous, app, code, verifier)
    assert response.status == 200, response.text()
    tokens = response.json()
    _, claims = verify_id(anonymous, app, tokens['id_token'], base_url)
    assert claims['sub'] == account['person']['uuid'] and claims['nonce'] == params['nonce']
    assert info(anonymous, app, tokens['access_token']).json()['email'] == 'primary@example.com'
    assert inspect(anonymous, app, tokens['access_token'])['active']
    assert exchange(anonymous, app, code, verifier).status == 400
    # Updating the profile changes UserInfo and newly issued ID tokens.
    person = api.get('/api/v1/persons/' + account['person']['uuid']).json()
    body = {k: person[k] for k in ('name', 'display_name', 'legal_name', 'mail', 'valid_from', 'expires_at')}
    body['display_name'] = 'Changed display name'
    assert api.put('/api/v1/persons/' + person['uuid'] + '?revision=' + str(person['revision']), data=body).status == 200
    response = refresh(anonymous, app, tokens['refresh_token'])
    assert response.status == 200, response.text()
    next_tokens = response.json()
    assert verify_id(anonymous, app, next_tokens['id_token'], base_url)[1]['name'] == 'Changed display name'
    assert info(anonymous, app, next_tokens['refresh_token']).status == 401
    # A narrowed refresh cannot regain email at UserInfo or introspection.
    response = refresh(anonymous, app, next_tokens['refresh_token'], scope='openid')
    assert response.status == 200, response.text()
    narrow = response.json()
    assert set(info(anonymous, app, narrow['access_token']).json()) == {'sub'}
    assert inspect(anonymous, app, narrow['access_token'])['scope'] == 'openid'
    # A rejected refresh request does not burn the presented token.
    assert refresh(anonymous, app, narrow['refresh_token'], scope='openid email').status == 400
    response = refresh(anonymous, app, narrow['refresh_token'], scope='openid')
    assert response.status == 200, response.text()
    latest = response.json()
    # Replaying a rotated refresh token retires the whole grant, including the
    # newest refresh token and every access token issued from it.
    assert refresh(anonymous, app, tokens['refresh_token']).status == 400
    assert refresh(anonymous, app, latest['refresh_token'], scope='openid').status == 400
    assert not inspect(anonymous, app, latest['access_token'])['active']
    assert info(anonymous, app, latest['access_token']).status == 401


def test_refresh_replay_from_another_client_does_not_revoke(api, anonymous, oidc):
    app, account, group = oidc
    other = create_client(api, group)
    code, verifier, _ = authorize(anonymous, app)
    tokens = exchange(anonymous, app, code, verifier).json()
    rotated = refresh(anonymous, app, tokens['refresh_token'])
    assert rotated.status == 200, rotated.text()
    # Only the RP the grant was issued to can trigger family revocation.
    assert refresh(anonymous, other, tokens['refresh_token']).status == 400
    assert inspect(anonymous, app, rotated.json()['access_token'])['active']
    assert refresh(anonymous, app, rotated.json()['refresh_token']).status == 200


def test_oidc_consent_binding_scope_change_and_logout(api, anonymous, oidc, playwright, base_url):
    app, account, group = oidc
    verifier, params = parameters(app)
    pending = anonymous.get('/oauth2/authorise', params=params).json()
    assert pending['consent_required'] and pending['scopes'] == ['email', 'openid', 'profile']
    stranger = playwright.request.new_context(base_url=base_url)
    assert stranger.post('/oauth2/consent', data={'flow': pending['flow'], 'approve': True}).status == 401
    stranger.dispose()
    result = anonymous.post('/oauth2/consent', data={'flow': pending['flow'], 'approve': True})
    assert result.status == 200, result.text()
    assert anonymous.post('/oauth2/consent', data={'flow': pending['flow'], 'approve': True}).status == 400
    assert 'redirect_uri' in anonymous.get('/oauth2/authorise', params=params).json()
    changed = dict(params, scope='openid')
    assert anonymous.get('/oauth2/authorise', params=changed).json()['consent_required']
    code = parse_qs(urlsplit(result.json()['redirect_uri']).query)['code'][0]
    tokens = exchange(anonymous, app, code, verifier).json()
    assert anonymous.post('/api/v1/auth/logout').status == 204
    assert not inspect(anonymous, app, tokens['access_token'])['active']
    assert refresh(anonymous, app, tokens['refresh_token']).status == 400


def test_oidc_scope_ceiling_and_live_group_revocation(api, anonymous, oidc):
    app, account, group = oidc
    optional = create_group(api)
    replace_members(api, optional, [account['person']['uuid']])
    cfg = app['config']; cfg['supplemental_scope_map'] = {optional['uuid']: ['admin']}
    response = api.put(f"/api/v1/system/oauth2/{app['name']}", data={'revision': 1, 'config': cfg})
    assert response.status == 200, response.text()
    _, params = parameters(app, scope='openid admin')
    assert anonymous.get('/oauth2/authorise', params=params).json()['error'] == 'invalid_scope'
    code, verifier, _ = authorize(anonymous, app)
    tokens = exchange(anonymous, app, code, verifier).json()
    assert 'admin' in tokens['scope'].split()
    replace_members(api, optional, [])
    result = refresh(anonymous, app, tokens['refresh_token'])
    assert result.status == 200, result.text()
    assert 'admin' not in result.json()['scope'].split()
    # Removing the authoritative map membership retires both access and refresh.
    replace_members(api, group, [])
    assert not inspect(anonymous, app, tokens['access_token'])['active']
    assert refresh(anonymous, app, result.json()['refresh_token']).status == 400
    assert not any(item['name'] == app['name'] for item in anonymous.get('/api/v1/applications').json())


def test_oidc_key_rotation_revocation_and_application_isolation(api, anonymous, oidc, base_url):
    app, account, group = oidc
    other = create_client(api, group)
    code, verifier, _ = authorize(anonymous, app)
    assert exchange(anonymous, other, code, verifier).status == 400
    tokens = exchange(anonymous, app, code, verifier).json()
    old_kid = verify_id(anonymous, app, tokens['id_token'], base_url)[0]['kid']
    assert info(anonymous, other, tokens['access_token']).status == 401
    assert not inspect(anonymous, other, tokens['access_token'])['active']
    assert api.post(f"/api/v1/system/oauth2/{app['name']}/keys", data={}).status == 200
    result = refresh(anonymous, app, tokens['refresh_token'])
    assert result.status == 200, result.text()
    next_tokens = result.json()
    assert verify_id(anonymous, app, next_tokens['id_token'], base_url)[0]['kid'] != old_kid
    assert info(anonymous, app, tokens['access_token']).status == 200
    assert api.delete(f"/api/v1/system/oauth2/{app['name']}/keys/{old_kid}").status == 204
    assert not inspect(anonymous, app, tokens['access_token'])['active']
    assert info(anonymous, app, next_tokens['access_token']).status == 200
    # Revoking an already-used refresh token still retires its complete family.
    response = anonymous.post('/oauth2/token/revoke', form={'token': tokens['refresh_token']}, headers=basic(app))
    assert response.status == 200
    assert not inspect(anonymous, app, next_tokens['access_token'])['active']


def test_oidc_public_client_and_protocol_rejections(api, anonymous, oidc):
    _, account, group = oidc
    app = create_client(api, group, public=True)
    assert app['secret'] is None
    for key in ('pkce_required', 'consent_required'):
        cfg = dict(app['config'], **{key: False})
        assert api.put(f"/api/v1/system/oauth2/{app['name']}", data={'revision': 1, 'config': cfg}).status == 400
    _, params = parameters(app)
    bad = dict(params, redirect_uri='https://evil.example/callback')
    assert anonymous.get('/oauth2/authorise', params=bad).status == 400
    assert anonymous.get('/oauth2/authorise?' + urlencode(params) + '&client_id=other').status == 400
    assert anonymous.get('/oauth2/authorise', params={k: v for k, v in params.items() if not k.startswith('code_challenge')}).status == 400
    code, verifier, _ = authorize(anonymous, app)
    result = exchange(anonymous, app, code, verifier)
    assert result.status == 200, result.text()
    assert anonymous.post('/oauth2/token/introspect', form={'client_id': app['name'], 'token': result.json()['access_token']}).status == 401
    assert anonymous.post('/oauth2/consent', headers={'Origin': 'https://evil.example'}, data={'flow': 'unused', 'approve': True}).status == 403


def test_oidc_browser_login_consent_and_fresh_prompt(api, browser, base_url, oidc):
    app, account, _ = oidc
    context = browser.new_context()
    page = context.new_page()
    page.route('https://rp.example.test/**', lambda route: route.fulfill(status=200, body='Application callback'))
    verifier, params = parameters(app)
    page.goto(base_url + '/ui/oauth2?' + urlencode(params))
    expect(page.locator('#username')).to_be_visible()
    page.locator('#username').fill(account['person']['name'])
    page.locator('#login-submit').click()
    page.locator('#login-code').fill(account['codes'].pop())
    page.locator('#login-submit').click()
    page.locator('#login-password').fill(account['password'])
    page.locator('#login-submit').click()
    expect(page.locator('#oauth-consent')).to_be_visible()
    expect(page.locator('#oauth-application')).to_have_text('Test application')
    page.locator('#oauth-approve').click()
    page.wait_for_url('https://rp.example.test/callback?*')
    assert parse_qs(urlsplit(page.url).query)['state'] == [params['state']]
    # Existing cookies may not bypass prompt=login; the pending timestamp requires a fresh session.
    _, params = parameters(app, prompt='login')
    page.goto(base_url + '/ui/oauth2?' + urlencode(params))
    expect(page.locator('#username')).to_be_visible()
    expect(page.locator('#notice')).to_contain_text('Sign in to continue')
    context.close()


def test_oidc_cli_configuration(api, base_url, token, tmp_path):
    from test_cli import run_cli
    group = create_group(api)
    name = 'cli_oidc_' + uuid4().hex
    command = lambda *args: run_cli(base_url, tmp_path, 'system', 'oauth2', *args, token=token)
    assert command('create', name, 'CLI app', 'https://rp.example.test')['name'] == name
    command('add-redirect-url', name, 'https://rp.example.test/callback')
    result = command('update-scope-map', name, group['name'], 'openid', 'profile')
    assert result['config']['scope_map'][group['uuid']] == ['openid', 'profile']
    command('update-claim-map', name, 'account_role', group['name'], 'login', 'admin')
    assert command('update-claim-map-join', name, 'account_role', 'csv')['config']['claim_map']['account_role']['join'] == 'csv'
    old = command('show-basic-secret', name)['secret']
    assert command('reset-basic-secret', name)['secret'] != old
    command('rotate-cryptographic-keys', name)
    assert len(command('get', name)['keys']) == 4
    command('delete', name)
    assert not any(item['name'] == name for item in command('list'))


def test_oidc_claim_maps_images_and_browser_origins(api, anonymous, oidc, base_url):
    app, account, group = oidc
    cfg = app['config']
    cfg['claim_map'] = {'account_role': {'join': 'csv', 'groups': {group['uuid']: ['login', 'admin']}}}
    result = api.put(f"/api/v1/system/oauth2/{app['name']}", data={'revision': 1, 'config': cfg})
    assert result.status == 200, result.text()
    code, verifier, _ = authorize(anonymous, app)
    tokens = exchange(anonymous, app, code, verifier).json()
    assert verify_id(anonymous, app, tokens['id_token'], base_url)[1]['account_role'] == 'admin,login'
    image = b'<svg xmlns="http://www.w3.org/2000/svg" width="40" height="40"><rect width="40" height="40" fill="blue"/></svg>'
    assert api.put(f"/api/v1/system/oauth2/{app['name']}/image", data=image, headers={'Content-Type': 'image/svg+xml'}).status == 204
    response = anonymous.get(f"/oauth2/openid/{app['name']}/image")
    assert response.status == 200 and response.body() == image
    assert "sandbox" in response.headers['content-security-policy']
    assert anonymous.delete(f"/api/v1/system/oauth2/{app['name']}/image").status == 403
    public = create_client(api, group, public=True)
    preflight = anonymous.fetch('/oauth2/token', method='OPTIONS', headers={'Origin': 'https://rp.example.test', 'Access-Control-Request-Method': 'POST'})
    assert preflight.status == 204
    assert preflight.headers['access-control-allow-origin'] == 'https://rp.example.test'
    assert 'access-control-allow-credentials' not in preflight.headers
    assert anonymous.fetch('/oauth2/token', method='OPTIONS', headers={'Origin': 'https://evil.example'}).status == 400
    code, verifier, _ = authorize(anonymous, public)
    form = {'grant_type': 'authorization_code', 'client_id': public['name'], 'code': code, 'code_verifier': verifier, 'redirect_uri': public['config']['redirect_uris'][0]}
    assert anonymous.post('/oauth2/token', form=form, headers={'Origin': 'https://evil.example'}).status == 400
    response = anonymous.post('/oauth2/token', form=form, headers={'Origin': 'https://rp.example.test'})
    assert response.status == 200, response.text()
    assert response.headers['access-control-allow-origin'] == 'https://rp.example.test'
    userinfo_path = f"/oauth2/openid/{public['name']}/userinfo"
    preflight = anonymous.fetch(userinfo_path, method='OPTIONS', headers={'Origin': 'https://rp.example.test', 'Access-Control-Request-Headers': 'Authorization'})
    assert preflight.status == 204
    result = anonymous.get(userinfo_path, headers={'Origin': 'https://rp.example.test', 'Authorization': 'Bearer ' + response.json()['access_token']})
    assert result.status == 200 and result.headers['access-control-allow-origin'] == 'https://rp.example.test'


def test_oidc_passive_and_freshness_requests(api, anonymous, oidc, playwright, base_url):
    app, account, _ = oidc
    _, params = parameters(app, prompt='none')
    result = anonymous.get('/oauth2/authorise', params=params)
    assert parse_qs(urlsplit(result.json()['redirect_uri']).query)['error'] == ['consent_required']
    assert anonymous.get('/oauth2/authorise', params=dict(params, max_age=str(2**64 - 1))).status == 400
    context = playwright.request.new_context(base_url=base_url)
    result = context.get('/oauth2/authorise', params=params)
    assert parse_qs(urlsplit(result.json()['redirect_uri']).query)['error'] == ['login_required']
    context.dispose()
    result = anonymous.get('/oauth2/authorise', params=dict(params, prompt='login')).json()
    assert result['login_required']
    assert anonymous.post('/oauth2/resume', data={'flow': result['flow']}).status == 400
    login(anonymous, account)
    resumed = anonymous.post('/oauth2/resume', data={'flow': result['flow']})
    assert resumed.status == 200 and resumed.json()['consent_required'], resumed.text()


def test_oidc_tokens_stop_at_source_session_deadline(api, anonymous, oidc, db, base_url):
    app, account, _ = oidc
    code, verifier, _ = authorize(anonymous, app)
    session = anonymous.get('/api/v1/auth/session').json()['session']
    deadline = db.execute("UPDATE user_session SET expires_at=now()+interval '90 seconds' WHERE id=%s RETURNING extract(epoch FROM expires_at)::bigint", (session,)).fetchone()[0]
    result = exchange(anonymous, app, code, verifier)
    assert result.status == 200, result.text()
    tokens = result.json()
    assert 0 < tokens['expires_in'] <= 90
    assert verify_id(anonymous, app, tokens['id_token'], base_url)[1]['exp'] <= deadline


def test_oidc_concurrent_code_redemption_has_one_winner(api, anonymous, oidc, base_url):
    from concurrent.futures import ThreadPoolExecutor
    import ssl
    import urllib.error
    import urllib.request
    app, _, _ = oidc
    code, verifier, _ = authorize(anonymous, app)
    form = urlencode({'grant_type': 'authorization_code', 'client_id': app['name'], 'code': code, 'code_verifier': verifier, 'redirect_uri': app['config']['redirect_uris'][0]}).encode()
    def redeem():
        request = urllib.request.Request(base_url + '/oauth2/token', data=form, headers={**basic(app), 'Content-Type': 'application/x-www-form-urlencoded'})
        try:
            with urllib.request.urlopen(request, context=ssl.create_default_context(cafile='/run/dgp/ca.crt'), timeout=15) as result:
                return result.status
        except urllib.error.HTTPError as error:
            return error.code
    with ThreadPoolExecutor(max_workers=12) as workers:
        assert sorted(workers.map(lambda _: redeem(), range(12))) == [200] + [400] * 11
