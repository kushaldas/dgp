"""Real OpenLDAP clients exercise the TLS gateway and scoped credential boundaries."""
import ctypes
import ctypes.util
import os
import ssl
import socket
import subprocess
from uuid import uuid4
from urllib.parse import urlsplit

import pytest
from test_auth import enroll, login, grant
from test_groups import create_group, replace_members
from test_services import owner, service, token as issue_token
from test_unix import posix, PASSWORD, public_key

DOMAIN = urlsplit(os.environ['DGP_TEST_URL']).hostname
BASE = ','.join('dc=' + label for label in DOMAIN.split('.'))
URI = 'ldaps://app:3636'
ENV = {**os.environ, 'LDAPTLS_CACERT': '/run/dgp/ca.crt', 'LDAPTLS_REQCERT': 'demand'}


def ldap(command, *args, dn=None, password=None, expected=0, input=None, env=None):
    """Use a real client; stdin/file secrets keep passwords out of process arguments."""
    import tempfile
    with tempfile.NamedTemporaryFile(mode='w') as secret:
        secret.write(password or '')
        secret.flush()
        auth = ['-D', dn, '-y', secret.name] if dn is not None else []
        if command == 'ldapsearch': auth += ['-o', 'ldif-wrap=no']
        result = subprocess.run([command, '-x', '-H', URI, *auth, *args], env=env or ENV,
                                input=input, text=True, capture_output=True, timeout=20)
    assert expected is None or result.returncode == expected, result.stderr
    return result.stdout


@pytest.fixture
def machine_password(api, person):
    posix(api, person)
    assert api.put(f"/api/v1/entries/{person['uuid']}/unix-password", data={'password': PASSWORD}).status == 204
    return PASSWORD


def test_ldap_tls_projection_filters_compare_and_read_only(api, person, machine_password):
    key = public_key()
    assert api.put(f"/api/v1/entries/{person['uuid']}/ssh/ldap", data={'public_key': key}).status == 200
    group = create_group(api)
    assert replace_members(api, group, [person['uuid']]).status == 200
    root = ldap('ldapsearch', '-LLL', '-b', '', '-s', 'base', '(objectclass=*)', '+')
    assert 'namingcontexts: ' + BASE in root and 'supportedldapversion: 3' in root
    args = ['-LLL', '-b', BASE, f"(&(class=account)(name={person['name']})(!(name=nobody)))"]
    result = ldap('ldapsearch', *args, '*')
    assert person['uuid'] in result and person['name'] in result and key in result
    assert 'entryuuid:' not in result and 'mail:' not in result and 'legalname:' not in result
    assert f"memberof: spn={group['name']}@{DOMAIN},{BASE}" in result
    mapped = ldap('ldapsearch', *args, '+')
    assert person['name'] in ldap('ldapsearch', '-LLL', '-b', BASE, f"(&(name={person['name'][:10]}*)(gidnumber>=1))", 'name')
    assert ldap('ldapsearch', '-LLL', '-b', f"name={person['name']},{BASE}", '-s', 'one', '(class=*)') == ''
    assert person['name'] in ldap('ldapsearch', '-LLL', '-b', f"uuid={person['uuid']},{BASE}", '-s', 'base', '(class=*)', 'name')
    assert 'entryuuid:' in mapped and 'cn: Test Person' in mapped and 'pwdchangedtime:' in mapped
    assert ldap('ldapsearch', '-LLL', '-b', BASE, f"(&(name={person['name']})(mail=primary@example.com))", '+') == ''
    # Cheap filters narrow candidates in SQL; results match in-memory evaluation.
    posix_only = ldap('ldapsearch', '-LLL', '-b', BASE, f"(&(objectClass=posixAccount)(uid={person['name'].upper()}))", 'name')
    assert f"name: {person['name']}" in posix_only
    either = ldap('ldapsearch', '-LLL', '-b', BASE, f"(|(entryUUID={person['uuid']})(uid=nobody-{uuid4().hex}))", 'name')
    assert f"name: {person['name']}" in either
    assert ldap('ldapsearch', '-LLL', '-b', BASE, f"(uid=missing-{uuid4().hex})") == ''
    assert ldap('ldapsearch', '-LLL', '-b', BASE, f"(&(objectClass=group)(uid={person['name']}))") == ''
    domain = ldap('ldapsearch', '-LLL', '-b', BASE, '(objectClass=domain)', 'name')
    assert domain.count('dn: ') == 1 and f"dn: {BASE}" in domain
    # Anonymous binds have capped result limits even when the client asks for more.
    capped = ldap('ldapsearch', '-LLL', '-b', BASE, '(class=*)', '-z', '1000', 'name', expected=None)
    assert capped.count('dn: ') <= 100
    target = f"spn={person['name']}@{DOMAIN},{BASE}"
    ldap('ldapcompare', target, 'displayname:Test Person', expected=6)
    ldap('ldapcompare', target, 'mail:primary@example.com', expected=16)
    ldap('ldapmodify', input=f'dn: {target}\nchangetype: modify\nreplace: displayname\ndisplayname: changed\n\n', expected=53)
    # TLS hostname and CA verification stay enabled; plaintext cannot negotiate StartTLS.
    bad = {**ENV, 'LDAPTLS_CACERT': '/run/dgp/db.crt'}
    ldap('ldapwhoami', expected=255, env=bad)
    with socket.create_connection(('app', 3636), timeout=5) as plain:
        plain.sendall(b'GET / HTTP/1.0\r\n\r\n')
        try: assert not plain.recv(100).startswith(b'HTTP')
        except ConnectionResetError: pass
    ldap('ldapsearch', '-LLL', '-b', BASE, '(class=*)', '-z', '1', expected=4)
    ldap('ldapsearch', '-LLL', '-b', BASE, '(class=*)', '-e', '!1.2.3.4', expected=12)


def test_ldap_flexible_bind_dns_password_disable_and_anonymous_expiry(api, person, machine_password):
    for name in [person['name'], person['uuid'], f"name={person['name']}", f"spn={person['name']}@{DOMAIN}", f"{person['name']}@{DOMAIN}", f"ignored={person['name']},{BASE}"]:
        assert ldap('ldapwhoami', dn=name, password=PASSWORD).strip() == f"u: {person['name']}@{DOMAIN}"
    ldap('ldapwhoami', dn=person['name'], password='', expected=49)
    ldap('ldapwhoami', dn=f"name={person['name']},dc=foreign", password=PASSWORD, expected=49)
    assert api.put('/api/v1/system/anonymous', data={'expires_at': '2020-01-01T00:00:00Z'}).status == 204
    try:
        ldap('ldapsearch', '-LLL', '-b', BASE, '(class=account)', expected=49)
        result = ldap('ldapsearch', '-LLL', '-b', BASE, f"(name={person['name']})", '+', dn=person['name'], password=PASSWORD)
        assert person['uuid'] in result and 'mail:' not in result
    finally:
        assert api.put('/api/v1/system/anonymous', data={}).status == 204
    settings = api.get('/api/v1/system/ldap').json()
    assert api.put('/api/v1/system/ldap', data=dict(settings, allow_password_bind=False)).status == 200
    try: ldap('ldapwhoami', dn=person['name'], password=PASSWORD, expected=49)
    finally:
        settings = api.get('/api/v1/system/ldap').json()
        assert api.put('/api/v1/system/ldap', data=dict(settings, allow_password_bind=True)).status == 200


class Connection:
    """Keep one actual libldap connection open across HTTP revocation mutations."""
    def __init__(self):
        os.environ.update({k:v for k,v in ENV.items() if k.startswith('LDAP')})
        self.lib = ctypes.CDLL(ctypes.util.find_library('ldap'))
        self.handle = ctypes.c_void_p()
        self.lib.ldap_initialize.argtypes = [ctypes.POINTER(ctypes.c_void_p), ctypes.c_char_p]
        self.lib.ldap_set_option.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p]
        self.lib.ldap_simple_bind_s.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
        self.lib.ldap_compare_s.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p]
        self.lib.ldap_unbind_ext_s.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
        assert self.lib.ldap_initialize(ctypes.byref(self.handle), URI.encode()) == 0
        assert self.lib.ldap_set_option(self.handle, 0x11, ctypes.byref(ctypes.c_int(3))) == 0
    def bind(self, dn, password):
        return self.lib.ldap_simple_bind_s(self.handle, dn.encode(), password.encode())
    def compare(self, dn, attr, value):
        return self.lib.ldap_compare_s(self.handle, dn.encode(), attr.encode(), value.encode())
    def close(self):
        self.lib.ldap_unbind_ext_s(self.handle, None, None)


def test_ldap_live_service_authority_and_failed_rebind(api, anonymous, owner, person):
    login(anonymous, owner, reauth=True)
    machine = service(api, owner)
    grant(api, machine, 'idm_account_mail_read')
    token = issue_token(anonymous, machine)
    dn = f"name={person['name']},{BASE}"
    connection = Connection()
    try:
        assert connection.bind('dn=token', token['token']) == 0
        assert connection.compare(dn, 'mail', person['mail'][0]) == 6
        assert connection.compare(dn, 'legalname', person['legal_name']) == 16
        assert connection.bind('dn=token', 'invalid') == 49
        assert connection.compare(dn, 'mail', person['mail'][0]) == 16
        assert connection.bind('', token['token']) == 0
        assert anonymous.delete(f"/api/v1/service-accounts/{machine['uuid']}/tokens/{token['uuid']}").status == 204
        assert connection.compare(dn, 'mail', person['mail'][0]) == 49
    finally: connection.close()


def test_ldap_unix_password_revocation_and_softlock(api, person, machine_password, db):
    connection = Connection()
    try:
        assert connection.bind(person['name'], PASSWORD) == 0
        assert api.delete(f"/api/v1/entries/{person['uuid']}/unix-password").status == 204
        assert connection.compare(f"name={person['name']},{BASE}", 'name', person['name']) == 49
        assert api.put(f"/api/v1/entries/{person['uuid']}/unix-password", data={'password': PASSWORD}).status == 204
        assert connection.bind(person['name'], 'wrong') == 49
        assert connection.bind(person['name'], PASSWORD) == 49
        failures, unlocked = db.execute("SELECT failures,locked_until IS NULL FROM unix_password WHERE entry_id=%s", (person['uuid'],)).fetchone()
        assert failures == 1 and unlocked
        assert api.post(f"/api/v1/persons/{person['uuid']}/softlock-reset").status == 204
        assert connection.bind(person['name'], PASSWORD) == 0
    finally: connection.close()


def application(api, group):
    response = api.post('/api/v1/system/application', data={'name': 'mail_' + uuid4().hex, 'display_name': 'Office mail', 'allow_group': group['uuid']})
    assert response.status == 201, response.text()
    return response.json()


def test_ldap_scoped_application_passwords_and_live_allow_group(api, anonymous, person, db):
    account = enroll(api, anonymous, person)
    group = create_group(api)
    assert replace_members(api, group, [person['uuid']]).status == 200
    app = application(api, group)
    other = application(api, group)
    login(anonymous, account)
    body = {'application': app['name'], 'label': 'Laptop mail'}
    assert api.post('/api/v1/self/application-passwords', data=body).status == 403
    assert anonymous.post('/api/v1/self/application-passwords', data=body).status == 403
    login(anonymous, account, reauth=True)
    response = anonymous.post('/api/v1/self/application-passwords', data=body)
    assert response.status == 201, response.text()
    credential = response.json()
    assert anonymous.post('/api/v1/self/application-passwords', data=body).status == 409
    status = anonymous.get('/api/v1/self/application-passwords').json()
    assert credential['password'] not in str(status) and status['items'][0]['uuid'] == credential['uuid']
    assert db.execute('SELECT password_hash FROM application_password WHERE id=%s', (credential['uuid'],)).fetchone()[0] != credential['password']
    appbase = f"app={app['name']},{BASE}"
    name = f"name={person['name']},{appbase}"
    connection = Connection()
    try:
        assert connection.bind(name, credential['password']) == 0
        assert connection.compare(f"name={person['name']},{appbase}", 'name', person['name']) == 6
        assert connection.compare(f"name={person['name']},{BASE}", 'mail', person['mail'][0]) == 16
        ldap('ldapwhoami', dn=person['name'], password=credential['password'], expected=49)
        ldap('ldapwhoami', dn=f"name={person['name']},app={other['name']},{BASE}", password=credential['password'], expected=49)
        assert anonymous.post('/api/v1/unix/authenticate', data={'name': person['name'], 'password': credential['password']}).status == 401
        assert anonymous.get('/api/v1/auth/session', headers={'Authorization': 'Bearer ' + credential['password']}).status == 401
        current = api.get(f"/api/v1/groups/{group['uuid']}").json()
        assert replace_members(api, current, []).status == 200
        assert connection.compare(f"name={person['name']},{BASE}", 'name', person['name']) == 49
        assert anonymous.post('/api/v1/self/application-passwords', data=dict(body, label='Other')).status == 403
        assert anonymous.delete('/api/v1/self/application-passwords/' + credential['uuid']).status == 204
    finally: connection.close()


def test_ldap_opt_in_primary_fallback_and_settings(api, anonymous, person, db):
    account = enroll(api, anonymous, person)
    posix(api, person)
    ldap('ldapwhoami', dn=person['name'], password=account['password'], expected=49)
    group = create_group(api)
    group = api.put(f"/api/v1/groups/{group['uuid']}/policy?revision={group['revision']}", data={'allow_primary_cred_fallback': True}).json()
    assert replace_members(api, group, [person['uuid']]).status == 200
    ldap('ldapwhoami', dn=person['name'], password=account['password'])
    attrs = ldap('ldapsearch', '-LLL', '-b', f"name={person['name']},{BASE}", '-s', 'base', '(class=*)', 'pwdChangedTime')
    assert 'pwdchangedtime:' in attrs
    settings = api.get('/api/v1/system/ldap').json()
    assert anonymous.put('/api/v1/system/ldap', data=settings).status == 401
    assert api.put('/api/v1/system/ldap', data=dict(settings, basedn='cn=bad')).status == 400
    assert api.put('/api/v1/system/ldap', data=dict(settings, basedn='o=example', queryable_attrs=1)).status == 200
    try:
        # Base changes are intentionally not live; query limits are.
        ldap('ldapsearch', '-LLL', '-b', BASE, '(class=*)', 'name', 'uuid', expected=11)
        ldap('ldapsearch', '-LLL', '-b', 'o=example', '(class=*)', expected=32)
    finally:
        settings = api.get('/api/v1/system/ldap').json()
        assert api.put('/api/v1/system/ldap', data=dict(settings, basedn=None, queryable_attrs=64)).status == 200


def test_ldap_application_cli_revokes_on_registration_change(api, anonymous, person, token, base_url, tmp_path):
    from test_cli import run_cli
    group = create_group(api)
    other = create_group(api)
    assert replace_members(api, group, [person['uuid']]).status == 200
    account = enroll(api, anonymous, person)
    login(anonymous, account)
    login(anonymous, account, reauth=True)
    session_token = next(c['value'] for c in anonymous.storage_state()['cookies'] if c['name'] == '__Host-dgp-session')
    admin = lambda *args: run_cli(base_url, tmp_path, 'system', *args, token=token)
    name = 'cli_mail_' + uuid4().hex
    app = admin('application', 'create', name, 'Mail', group['name'])
    assert app['name'] == name and admin('ldap', 'show')['queryable_attrs'] == 64
    admin('ldap', 'set-queryable-attrs', '64')
    credential = run_cli(base_url, tmp_path, 'self', 'application-password', 'generate', name, 'Desktop', token=session_token)
    target = f"name={person['name']},app={name},{BASE}"
    ldap('ldapwhoami', dn=target, password=credential['password'])
    # Changing the allow group permanently revokes passwords, even if changed back.
    admin('application', 'update', name, 'Mail', other['name'])
    admin('application', 'update', name, 'Mail', group['name'])
    ldap('ldapwhoami', dn=target, password=credential['password'], expected=49)
    assert run_cli(base_url, tmp_path, 'self', 'application-password', 'list', token=session_token)['items'] == []
    admin('application', 'delete', name)
    assert not any(a['name'] == name for a in admin('application', 'list')['items'])


def test_ldap_application_password_portal(api, anonymous, person, browser, base_url):
    from playwright.sync_api import expect
    group = create_group(api)
    assert replace_members(api, group, [person['uuid']]).status == 200
    app = application(api, group)
    account = enroll(api, anonymous, person)
    login(anonymous, account)
    login(anonymous, account, reauth=True)
    context = browser.new_context(storage_state=anonymous.storage_state())
    page = context.new_page()
    page.goto(base_url + '/ui')
    page.get_by_role('button', name='Credentials', exact=True).click()
    page.get_by_label('Application', exact=True).select_option(app['name'])
    page.get_by_label('Device label', exact=True).fill('Browser mail')
    page.get_by_role('button', name='Generate password', exact=True).click()
    expect(page.locator('#app-password-result')).to_be_visible()
    password = page.locator('#app-password-value').inner_text()
    ldap('ldapwhoami', dn=f"name={person['name']},app={app['name']},{BASE}", password=password)
    assert page.evaluate('localStorage.length') == 0
    page.get_by_role('button', name='Done', exact=True).click()
    expect(page.locator('#app-password-value')).to_have_text('')
    page.get_by_role('button', name='Revoke password', exact=True).click()
    expect(page.locator('#app-password-list')).to_be_empty()
    ldap('ldapwhoami', dn=f"name={person['name']},app={app['name']},{BASE}", password=password, expected=49)
    context.close()
