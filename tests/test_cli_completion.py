"""Structured integration commands exercise live authority through the packaged CLI."""
import json
import os
import ssl
import subprocess
import sys
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from uuid import uuid4

from test_auth import enroll, login, grant
from test_cli import run_cli
from test_groups import create_group, replace_members
from test_services import service


def test_cli_remote_sessions_and_softlock(api, anonymous, person, token, base_url, tmp_path, db):
    account = enroll(api, anonymous, person)
    session = login(anonymous, account)
    rows = run_cli(base_url, tmp_path, 'person', 'session', 'status', person['name'], token=session['token'])
    assert rows[0]['uuid'] == session['session'] and 'token' not in rows[0]
    run_cli(base_url, tmp_path, 'person', 'session', 'destroy', person['name'], session['session'], token=session['token'], expected=1)
    db.execute("UPDATE credential SET failures=3,locked_until=now()+interval '60 seconds' WHERE id=%s", (account['credential'],))
    run_cli(base_url, tmp_path, 'person', 'credential', 'softlock-reset', person['name'], token=token)
    assert db.execute('SELECT failures,locked_until FROM credential WHERE id=%s', (account['credential'],)).fetchone() == (0, None)
    run_cli(base_url, tmp_path, 'person', 'session', 'destroy', person['name'], session['session'], token=token)
    assert anonymous.get('/api/v1/auth/session').status == 401
    reset = run_cli(base_url, tmp_path, 'person', 'credential', 'create-reset-token', person['name'], '--ttl', '60', token=token)
    assert reset['expires_in'] == 60 and reset['token']


def test_cli_nested_service_tokens(api, anonymous, person, base_url, tmp_path, playwright):
    account = enroll(api, anonymous, person)
    session = login(anonymous, account)
    machine = service(api, account)
    grant(api, machine, 'idm_people_on_boarding')
    command = lambda *args, **kw: run_cli(base_url, tmp_path, 'service-account', 'api-token', *args, token=session['token'], **kw)
    command('generate', machine['name'], 'Readonly owner', expected=1)
    login(anonymous, account, reauth=True)
    issued = command('generate', machine['name'], 'CLI machine', '--compact', '--readwrite')
    assert issued['readwrite'] and len(issued['token']) <= 120
    assert any(value['uuid'] == issued['uuid'] for value in command('status', machine['name']))
    reader = playwright.request.new_context(base_url=base_url, extra_http_headers={'Authorization':'Bearer ' + issued['token']})
    try:
        assert reader.post('/api/v1/persons', data={'name':'cli_machine_' + uuid4().hex,'display_name':'Created by service'}).status == 201
        command('destroy', machine['name'], issued['uuid'])
        assert reader.get('/api/v1/persons').status == 401
    finally:
        reader.dispose()


def test_cli_feature_changes_preserve_settings(api, base_url, token, tmp_path):
    original_mail = api.get('/api/v1/system/mail').json()
    original_domain = api.get('/api/v1/system/domain').json()
    command = lambda *args: run_cli(base_url, tmp_path, 'system', 'feature', *args, token=token)
    try:
        assert {item['name'] for item in command('list')} == {'hmac_name_feature','account_signup_feature','account_recovery_feature'}
        assert api.put('/api/v1/system/mail', data={**original_mail,'enabled':True,'allow_account_recovery':False,'allow_signup':False}).status == 200
        command('enable','account_signup_feature')
        command('enable','account_recovery_feature')
        mail = api.get('/api/v1/system/mail').json()
        assert mail['enabled'] and mail['allow_signup'] and mail['allow_account_recovery']
        command('disable','account_signup_feature')
        mail = api.get('/api/v1/system/mail').json()
        assert mail['enabled'] and not mail['allow_signup'] and mail['allow_account_recovery']
        command('enable','hmac_name_feature')
        domain = api.get('/api/v1/system/domain').json()
        assert domain['hmac_name_feature'] and domain['display_name'] == original_domain['display_name']
        assert api.get('/api/v1/system/mail').json()['allow_account_recovery']
    finally:
        revision = api.get('/api/v1/system/mail').json()['revision']
        assert api.put('/api/v1/system/mail', data={**original_mail, 'revision':revision}).status == 200
        revision = api.get('/api/v1/system/domain').json()['revision']
        original = {key:original_domain[key] for key in ('display_name','allow_easter_eggs','hmac_name_feature')}
        assert api.put('/api/v1/system/domain', data={**original, 'revision':revision}).status == 200


def test_denied_name_deltas_are_atomic(api, anonymous, base_url, token, tmp_path):
    names = ['denied_' + uuid4().hex for _ in range(12)]
    original = api.get('/api/v1/system/denied-names').json()['names']
    def append(name):
        request = urllib.request.Request(base_url + '/api/v1/system/denied-names',
            data=json.dumps({'append':[name]}).encode(), method='PATCH',
            headers={'Authorization':'Bearer ' + token, 'Content-Type':'application/json'})
        with urllib.request.urlopen(request, context=ssl.create_default_context(cafile='/run/dgp/ca.crt'), timeout=20) as response:
            return response.status
    try:
        assert anonymous.patch('/api/v1/system/denied-names',data={'append':['no']}).status == 401
        with ThreadPoolExecutor(max_workers=12) as workers:
            assert list(workers.map(append, names)) == [204] * 12
        listed = run_cli(base_url, tmp_path, 'system', 'denied-names', 'show', token=token)
        assert set(listed['names']) == set(original + names)
        run_cli(base_url, tmp_path, 'system', 'denied-names', 'append', names[0].upper(), token=token)
        assert api.patch('/api/v1/system/denied-names', data={'append':[names[0]],'remove':[names[0].upper()]}).status == 400
        assert api.patch('/api/v1/system/denied-names', data={'append':['new_valid', 'bad/name'],'remove':[names[0]]}).status == 400
        assert names[0] in api.get('/api/v1/system/denied-names').json()['names']
        run_cli(base_url, tmp_path, 'system', 'denied-names', 'remove', names[0].upper(), token=token)
        assert set(api.get('/api/v1/system/denied-names').json()['names']) == set(original + names[1:])
    finally:
        assert api.put('/api/v1/system/denied-names', data={'names':original}).status == 204


def test_cli_graph_classes_schema_and_group_mail(api, person, base_url, token, tmp_path):
    group = run_cli(base_url, tmp_path, 'group', 'create', 'cli_group_' + uuid4().hex, token=token)
    assert group['description'] == ''
    assert replace_members(api, group, [person['uuid']]).status == 200
    run_cli(base_url, tmp_path, 'group', 'set-mail', group['name'], 'one@example.test', 'two@example.test', token=token)
    assert api.get('/api/v1/groups/' + group['uuid']).json()['mail'] == ['one@example.test','two@example.test']
    assert run_cli(base_url, tmp_path, 'schema', 'attribute', 'list', token=token)
    env = dict(os.environ, DGP_URL=base_url, DGP_CA='/run/dgp/ca.crt', DGP_API_TOKEN=token, DGP_SESSION_DIR=str(tmp_path))
    def graph(*classes):
        result = subprocess.run([sys.executable,'/tests/client/dgpctl.py','graph','mermaid',*classes], env=env, capture_output=True, text=True, timeout=30)
        assert result.returncode == 0, result.stderr
        return result.stdout
    groups = graph('group')
    assert group['name'] in groups and person['name'] not in groups
    both = graph('group','person')
    assert group['name'] in both and person['name'] in both
    edge = 'n' + group['uuid'].replace('-','') + ' --> n' + person['uuid'].replace('-','')
    assert edge in both and edge not in groups


def test_denied_name_delta_limit_rolls_back_removals(api, db):
    prefix = 'bound_' + uuid4().hex + '_'
    current = db.execute('SELECT count(*) FROM denied_name').fetchone()[0]
    db.execute("INSERT INTO denied_name(name) SELECT %s || n FROM generate_series(1,%s) n", (prefix, 4096 - current))
    try:
        response = api.patch('/api/v1/system/denied-names', data={'remove':[prefix + '1'], 'append':[prefix + 'a',prefix + 'b']})
        assert response.status == 400
        assert db.execute('SELECT count(*) FROM denied_name').fetchone()[0] == 4096
        assert db.execute('SELECT name FROM denied_name WHERE name=%s', (prefix + '1',)).fetchone()
        assert not db.execute('SELECT name FROM denied_name WHERE name=%s', (prefix + 'a',)).fetchone()
        assert api.patch('/api/v1/system/denied-names', data={'remove':[prefix + '1'], 'append':[prefix + 'a']}).status == 204
    finally:
        db.execute('DELETE FROM denied_name WHERE name LIKE %s', (prefix + '%',))


def test_cli_ldap_aliases_and_oauth_loopback_restore(api, base_url, token, tmp_path):
    from test_oidc import create_client
    current = api.get('/api/v1/system/ldap').json()
    command = lambda *args, **kw: run_cli(base_url, tmp_path, 'system', *args, token=token, **kw)
    try:
        command('domain', 'set-ldap-allow-unix-password-bind', 'false')
        command('domain', 'set-ldap-queryable-attrs', '32')
        changed = api.get('/api/v1/system/ldap').json()
        assert not changed['allow_password_bind'] and changed['queryable_attrs'] == 32
        assert changed['basedn'] == current['basedn']
    finally:
        revision = api.get('/api/v1/system/ldap').json()['revision']
        assert api.put('/api/v1/system/ldap', data={**current,'revision':revision}).status == 200
    client = create_client(api, create_group(api), public=True)
    name = client['name']
    command('oauth2','enable-localhost-redirects',name)
    command('oauth2','add-redirect-url',name,'http://127.0.0.1:8080/callback')
    command('oauth2','disable-localhost-redirects',name,expected=1)
    command('oauth2','delete-redirect-url',name,'http://127.0.0.1:8080/callback')
    restored = command('oauth2','disable-localhost-redirects',name)
    assert not restored['config']['localhost_redirects']
    assert restored['config']['pkce_required'] and restored['config']['consent_required']
