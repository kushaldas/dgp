"""Inbound proofs use independent signatures, real TLS, browser cookies and PostgreSQL."""
import json
from pathlib import Path
import ssl
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import parse_qs, urlencode, urlsplit, urlunsplit
from uuid import uuid4

import pytest
from playwright.sync_api import expect

from test_auth import enroll, login, grant
from test_cli import run_cli
from test_groups import create_group, replace_members
from test_oidc import create_client, parameters
from test_oidc_tester import Provider, SECRET

ISSUER = 'https://tests:9444'
SUBJECT = 'independent-subject'


@pytest.fixture
def external(request):
    provider = Provider(getattr(request, 'param', 'valid'), issuer=ISSUER, bind='0.0.0.0').serve()
    yield provider
    provider.release_token.set()
    provider.close()
    assert not provider.errors
    assert '/leaked' not in provider.calls


def configuration():
    return {'display_name':'External identity', 'issuer':ISSUER, 'client_id':'tester',
            'ca_pem':Path('/run/dgp/ca.crt').read_text()}


@pytest.fixture
def trust(api, external):
    response = api.post('/api/v1/system/federation', data={'name':'external_' + uuid4().hex,
        'config':configuration(), 'secret':SECRET})
    assert response.status == 201, response.text()
    provider = response.json()
    yield provider
    current = api.get('/api/v1/system/federation/' + provider['name'])
    if current.status == 200:
        assert api.delete('/api/v1/system/federation/' + provider['name'], params={'revision':current.json()['revision']}).status == 204


def bind(api, person, trust, subject=SUBJECT):
    result = api.post('/api/v1/persons/' + person['uuid'] + '/credentials/federated',
                      data={'provider':trust['uuid'],'subject':subject,'label':'External account'})
    assert result.status == 201, result.text()
    return result.json()


@pytest.fixture
def linked(api, person, trust):
    return bind(api, person, trust)


def start(client, person, linked, reauth=False, **extra):
    response = client.post('/api/v1/auth/start', data={'name':person['name'], 'credential':linked['uuid'], 'reauth':reauth, **extra})
    assert response.status == 200, response.text()
    assert response.json()['step'] == 'federated'
    return response.json()['challenge']['authorization_url']


def callback(client, url):
    response = client.get(url, max_redirects=0)
    assert response.status == 302, response.text()
    return response.headers['location']


def signin(client, person, linked, reauth=False):
    response = client.get(callback(client, start(client, person, linked, reauth)), max_redirects=0)
    assert response.status == 303, response.text()
    assert response.body() == b''
    return client.get('/api/v1/auth/session').json()


def change(api, trust, **values):
    endpoint = '/api/v1/system/federation/' + trust['name']
    current = api.get(endpoint).json()
    response = api.put(endpoint, data={'revision':current['revision'], 'config':{**current['config'], **values}})
    assert response.status == 200, response.text()
    return response.json()


def test_federation_subject_binding_cookie_and_replay(api, anonymous, person, trust, linked, external, db, playwright, base_url):
    encrypted = db.execute('SELECT secret FROM federation_provider WHERE id=%s', (trust['uuid'],)).fetchone()[0]
    material = db.execute('SELECT material FROM credential WHERE id=%s', (linked['uuid'],)).fetchone()[0]
    assert SECRET not in encrypted and SUBJECT not in json.dumps(material)
    assert 'secret' not in trust and trust['has_secret']
    assert trust['redirect_uri'] == base_url + '/federation/callback'
    second = api.post('/api/v1/persons', data={'name':'other_' + uuid4().hex,'display_name':'Another person'}).json()
    assert api.post('/api/v1/persons/' + second['uuid'] + '/credentials/federated', data={'provider':trust['uuid'],'subject':SUBJECT,'label':'Collision'}).status == 409
    url = start(anonymous, person, linked)
    assert parse_qs(urlsplit(url).query)['code_challenge_method'] == ['S256']
    location = callback(anonymous, url)
    stranger = playwright.request.new_context()
    try:
        assert stranger.get(location, max_redirects=0).status == 401
    finally:
        stranger.dispose()
    parsed = urlsplit(location)
    params = parse_qs(parsed.query)
    altered = {key:value[0] for key,value in params.items()}; altered['iss'] = 'https://wrong.invalid'
    assert anonymous.get(urlunsplit(parsed._replace(query=urlencode(altered))), max_redirects=0).status == 401
    assert external.calls.count('/token') == 0
    response = anonymous.get(location, max_redirects=0)
    assert response.status == 303 and response.headers['location'] == '/ui'
    session = anonymous.get('/api/v1/auth/session').json()
    assert session['person'] == person['uuid'] and session['credential'] == linked['uuid'] and not session['writable']
    assert anonymous.get(location, max_redirects=0).status == 401
    assert external.calls.count('/token') == 1
    assert not db.execute('SELECT state_hash FROM federation_flow WHERE credential_id=%s', (linked['uuid'],)).fetchone()


@pytest.mark.parametrize('external', ['signature','nonce','audience','issuer','expired','future','at_hash','c_hash','userinfo','wrong_subject'], indirect=True)
def test_federation_rejects_bad_remote_proof(api, anonymous, person, linked, external, db):
    location = callback(anonymous, start(anonymous, person, linked))
    response = anonymous.get(location, max_redirects=0)
    assert response.status == 401
    assert 'could not be completed' in response.text()
    assert 'private-test' not in response.text()
    assert db.execute('SELECT count(*) FROM user_session WHERE credential_id=%s', (linked['uuid'],)).fetchone()[0] == 0
    assert anonymous.get(location, max_redirects=0).status == 401
    assert external.calls.count('/token') == 1
    if external.mode == 'userinfo': assert '/userinfo' in external.calls


def test_federation_live_provider_policy_and_no_remote_role_grants(api, anonymous, person, trust, linked, external):
    external.mode = 'remote_roles'
    first = signin(anonymous, person, linked)
    assert 'system_admins' not in first['roles'] and 'idm_admins' not in first['roles']
    change(api, trust, enabled=False)
    assert anonymous.get('/api/v1/auth/session').status == 401
    change(api, trust, enabled=True)
    assert anonymous.get('/api/v1/auth/session').status == 401
    signin(anonymous, person, linked)
    group = create_group(api)
    assert replace_members(api, group, [person['uuid']]).status == 200
    assert api.put('/api/v1/groups/' + group['uuid'] + '/policy?revision=2', data={'credential_type_minimum':'mfa'}).status == 200
    assert anonymous.get('/api/v1/auth/session').status == 401
    assert anonymous.post('/api/v1/auth/start', data={'name':person['name'],'credential':linked['uuid']}).status == 401
    assert api.post('/api/v1/persons/' + person['uuid'] + '/credentials/federated', data={'provider':trust['uuid'],'subject':'new-subject','label':'Does not satisfy policy'}).status == 400


def test_federation_stepup_requires_fresh_authentication(api, anonymous, person, trust, linked, external):
    initial = signin(anonymous, person, linked)
    for defect in ['stale_auth','missing_auth']:
        external.mode = defect
        url = start(anonymous, person, linked, reauth=True)
        params = parse_qs(urlsplit(url).query)
        assert params['prompt'] == ['login'] and params['max_age'] == ['0']
        assert anonymous.get(callback(anonymous, url), max_redirects=0).status == 401
        assert not anonymous.get('/api/v1/auth/session').json()['writable']
    external.mode = 'valid'
    current = signin(anonymous, person, linked, reauth=True)
    assert current['session'] == initial['session'] and current['writable']


def fetch_without_redirect(location, cookies):
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile='/run/dgp/ca.crt')), NoRedirect())
    request = urllib.request.Request(location, headers={'Cookie':cookies})
    try:
        with opener.open(request, timeout=15) as result:
            return result.status
    except urllib.error.HTTPError as error:
        return error.code


@pytest.mark.parametrize('withdrawal', ['provider','policy','credential','session'])
def test_federation_consumes_once_and_rechecks_after_remote_call(api, anonymous, person, trust, linked, external, db, withdrawal):
    session = signin(anonymous, person, linked) if withdrawal == 'session' else None
    external.calls.clear()
    external.mode = 'concurrent'
    location = callback(anonymous, start(anonymous, person, linked, reauth=session is not None))
    cookies = '; '.join(item['name'] + '=' + item['value'] for item in anonymous.storage_state()['cookies'])
    with ThreadPoolExecutor(max_workers=1) as workers:
        first = workers.submit(fetch_without_redirect, location, cookies)
        try:
            assert external.token_entered.wait(5)
            assert anonymous.get(location, max_redirects=0).status == 401
            # This update would deadlock if token exchange held the directory lock.
            if withdrawal == 'provider': change(api, trust, display_name='Changed while verifying')
            elif withdrawal == 'policy':
                group = create_group(api)
                assert replace_members(api, group, [person['uuid']]).status == 200
                assert api.put('/api/v1/groups/' + group['uuid'] + '/policy?revision=2', data={'credential_type_minimum':'mfa'}).status == 200
            elif withdrawal == 'credential':
                db.execute('UPDATE credential SET revoked_at=now() WHERE id=%s', (linked['uuid'],))
            else:
                assert api.delete('/api/v1/persons/' + person['uuid'] + '/sessions/' + session['session']).status == 204
            assert external.calls.count('/token') == 1
        finally:
            external.release_token.set()
        assert first.result(timeout=15) == 401
    assert db.execute('SELECT count(*) FROM user_session WHERE credential_id=%s AND revoked_at IS NULL', (linked['uuid'],)).fetchone()[0] == 0


def test_federation_roles_source_ownership_and_stale_configuration(api, anonymous, person, trust, external, playwright, base_url):
    from test_sync import new_source, user, send, settings
    account = enroll(api, anonymous, person)
    login(anonymous, account)
    grant(api, person, 'idm_oauth2_account_admins')
    target = api.post('/api/v1/persons',data={'name':'target_' + uuid4().hex,'display_name':'Target'}).json()
    payload = {'provider':trust['uuid'],'subject':'other-subject','label':'Delegated external account'}
    endpoint = '/api/v1/persons/' + target['uuid'] + '/credentials/federated'
    assert anonymous.post(endpoint,data=payload).status == 403
    login(anonymous, account, reauth=True)
    assert anonymous.post(endpoint,data=payload).status == 201
    grant(api, target, 'system_admins')
    assert anonymous.post(endpoint,data={**payload,'subject':'third-subject'}).status == 403
    assert anonymous.get('/api/v1/system/federation').status == 403
    assert anonymous.get('/api/v1/federation/providers').status == 200
    current = api.get('/api/v1/system/federation/' + trust['name']).json()
    assert api.put('/api/v1/system/federation/' + trust['name'],data={'revision':current['revision'],'config':{**current['config'],'issuer':'https://different.invalid'}}).status == 400
    change(api, trust, display_name='New name')
    assert api.put('/api/v1/system/federation/' + trust['name'],data={'revision':current['revision'],'config':current['config']}).status == 409
    source, client, _ = new_source(api, playwright, base_url)
    try:
        entry = user(); assert send(client,[entry]).status == 200
        imported = {'uuid':entry['data']['externalId']}
        endpoint = '/api/v1/persons/' + imported['uuid'] + '/credentials/federated'
        payload = {'provider':trust['uuid'],'subject':'source-subject','label':'Source-bound'}
        assert api.post(endpoint,data=payload).status == 403
        settings(api, source, ['primary_password'])
        assert api.post(endpoint,data=payload).status == 201
    finally:
        client.dispose()


def test_federation_browser_downstream_oauth_continuation(api, browser, anonymous, base_url, person, linked, external):
    group = create_group(api)
    assert replace_members(api, group, [person['uuid']]).status == 200
    application = create_client(api, group)
    _, params = parameters(application, prompt='login')
    context = browser.new_context()
    try:
        page = context.new_page()
        page.route('https://rp.example.test/**', lambda route: route.fulfill(status=200, body='Application callback'))
        page.goto(base_url + '/ui/oauth2?' + urlencode(params))
        page.locator('#username').fill(person['name']); page.locator('#login-submit').click()
        expect(page.locator('#oauth-consent')).to_be_visible(timeout=15000)
        assert '#resume=' not in page.url
        page.locator('#oauth-approve').click()
        page.wait_for_url('https://rp.example.test/callback?*')
        assert parse_qs(urlsplit(page.url).query)['state'] == [params['state']]
    finally:
        context.close()


def test_federation_cli_private_config_and_enrollment(api, anonymous, base_url, token, tmp_path, person, external):
    path = tmp_path / 'provider.json'; path.write_text(json.dumps(configuration()))
    secret = tmp_path / 'secret'; secret.write_text(SECRET); secret.chmod(0o600)
    subject = tmp_path / 'subject'; subject.write_text(SUBJECT); subject.chmod(0o600)
    name = 'cli_external_' + uuid4().hex
    command = lambda *args, **kwargs: run_cli(base_url,tmp_path,'system','federation',*args,token=token,**kwargs)
    trust = command('create',name,str(path),'--secret-file',str(secret))
    try:
        assert trust['has_secret'] and 'secret' not in trust
        linked = run_cli(base_url,tmp_path,'person','credential','enroll-federated',person['name'],name,'CLI external','--subject-file',str(subject),token=token)
        assert linked['kind'] == 'federated'
        assert signin(anonymous,person,linked)['person'] == person['uuid']
        command('update',name,str(path),'--revision','1','--rediscover')
        assert anonymous.get('/api/v1/auth/session').status == 401
        command('delete',name,'--revision','1',expected=1)
    finally:
        revision = command('get',name)['revision']
        command('delete',name,'--revision',str(revision))


def test_federation_experimental_enrollment_ui(api, anonymous, browser, base_url, person, trust, external):
    account = enroll(api, anonymous, person)
    grant(api, person, 'idm_ui_enable_experimental_features')
    role = grant(api, person, 'idm_oauth2_account_admins')
    login(anonymous, account); login(anonymous, account, reauth=True)
    target = api.post('/api/v1/persons', data={'name':'ui_external_' + uuid4().hex,'display_name':'External target'}).json()
    context = browser.new_context(storage_state=anonymous.storage_state())
    try:
        page = context.new_page()
        with page.expect_response(lambda response:'/api/v1/persons?' in response.url):
            page.goto(base_url + '/ui/admin')
        expect(page.locator('#admin-list .row').first).to_be_visible()
        selected = page.locator('#admin-list .row').filter(has_text=target['name'])
        for _ in range(20):
            if selected.count(): break
            count = page.locator('#admin-list .row').count()
            expect(page.locator('#admin-more')).to_be_visible()
            page.locator('#admin-more').click()
            page.wait_for_function('(count) => document.querySelectorAll("#admin-list .row").length > count', arg=count)
        selected.get_by_role('button',name='Open',exact=True).click()
        expect(page.locator('#federation-enrollment')).to_be_visible()
        page.locator('#federation-provider').select_option(trust['uuid'])
        page.locator('#federation-subject').fill(SUBJECT)
        page.locator('#federation-label').fill('Browser enrollment')
        page.locator('#federation-enroll').click()
        expect(page.locator('#notice')).to_contain_text('External sign-in enrolled for ' + target['name'])
        assert page.locator('#federation-subject').input_value() == ''
        assert any(value['kind'] == 'federated' for value in api.get('/api/v1/persons/' + target['uuid'] + '/credentials').json())
        current = api.get('/api/v1/groups/' + role['uuid']).json()
        members = api.get('/api/v1/groups/' + role['uuid'] + '/members').json()['items']
        assert replace_members(api,current,[value['uuid'] for value in members if value['uuid'] != person['uuid']]).status == 200
        page.locator('#federation-subject').fill('another-subject')
        page.locator('#federation-label').fill('Denied after role removal')
        page.locator('#federation-enroll').click()
        expect(page.locator('#error')).to_be_visible()
        assert len(api.get('/api/v1/persons/' + target['uuid'] + '/credentials').json()) == 1
    finally:
        context.close()


def test_federation_expiry_and_persistent_rate_limits(api, anonymous, person, linked, external, db):
    url = start(anonymous, person, linked)
    location = callback(anonymous, url)
    db.execute("UPDATE federation_flow SET expires_at=now()-interval '1 second' WHERE credential_id=%s", (linked['uuid'],))
    assert anonymous.get(location, max_redirects=0).status == 401
    assert '/token' not in external.calls
    for _ in range(9): start(anonymous, person, linked)
    response = anonymous.post('/api/v1/auth/start', data={'name':person['name'],'credential':linked['uuid']})
    assert response.status == 429 and response.headers['retry-after'] == '60'
    assert db.execute('SELECT count(*) FROM federation_flow WHERE credential_id=%s', (linked['uuid'],)).fetchone()[0] == 8
    assert db.execute('SELECT attempts FROM federation_attempt WHERE bucket=%s', ('credential:' + linked['uuid'],)).fetchone()[0] == 11
    db.execute("UPDATE federation_attempt SET window_start=now()-interval '2 minutes'")
    start(anonymous, person, linked)
