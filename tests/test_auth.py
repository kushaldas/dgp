"""Real credential ceremonies, live authority and revocation against PostgreSQL."""

import base64
import hashlib
import hmac
import struct
import time
from uuid import uuid4

import pytest
from playwright.sync_api import expect

from test_groups import create_group, replace_members


def otp(secret, offset=0):
    """Independent RFC 6238 calculation, not the server's implementation."""
    key = base64.b32decode(secret + '=' * (-len(secret) % 8))
    counter = int(time.time()) // 30 + offset
    digest = hmac.new(key, struct.pack('>Q', counter), hashlib.sha1).digest()
    position = digest[-1] & 15
    return f'{(struct.unpack(">I", digest[position:position + 4])[0] & 0x7fffffff) % 1000000:06d}'


def update(client, token, endpoint='', method='post', data=None):
    """Edit capabilities never appear in request URLs or access logs."""
    return getattr(client, method)(
        '/api/v1/credential-updates/current' + endpoint,
        headers={'X-DGP-Credential-Update': token},
        **({'data': data} if data is not None else {}),
    )


def invitation(api, person, ttl=3600):
    response = api.post(f"/api/v1/persons/{person['uuid']}/credential-reset", data={'ttl': ttl})
    assert response.status == 201, response.text()
    return response.json()['token']


def enroll(api, client, person):
    """Enroll via the public reset flow, proving possession of the actual TOTP secret."""
    reset = invitation(api, person)
    response = client.post('/api/v1/credential-updates', data={'reset_token': reset})
    assert response.status == 201, response.text()
    token = response.json()['token']
    password = 'Topaz-otter-saffron-orbit-' + uuid4().hex
    response = update(client, token, '/mfa/start', data={'label': 'Test authenticator', 'password': password})
    assert response.status == 200, response.text()
    secret = response.json()['secret']
    response = update(client, token, '/mfa/finish', data={'code': otp(secret)})
    assert response.status == 200, response.text()
    details = response.json()
    response = update(client, token, '/commit')
    assert response.status == 200, response.text()
    return {'person': person, 'credential': details['uuid'], 'password': password,
            'secret': secret, 'codes': details['recovery_codes'], 'reset': reset, 'edit': token}


def login(client, account, reauth=False, code=None):
    """Login/step-up always follows TOTP first and password second."""
    response = client.post('/api/v1/auth/start', data={'name': account['person']['name'], 'credential': account['credential'], 'reauth': reauth})
    assert response.status == 200, response.text()
    assert response.json()['step'] == 'totp'
    response = client.post('/api/v1/auth/totp', data={'code': code or account['codes'].pop()})
    assert response.status == 200, response.text()
    response = client.post('/api/v1/auth/password', data={'password': account['password']})
    assert response.status == 200, response.text()
    return response.json()


def builtin(api, name):
    after = None
    while True:
        params = {'limit': 100}
        if after:
            params['after'] = after
        result = api.get('/api/v1/groups', params=params).json()
        for group in result['items']:
            if group['name'] == name:
                return group
        after = result['next']
        assert after, f'Missing builtin {name}'


def grant(api, person, name):
    """Preserve existing role composition when assigning one independent test person."""
    group = builtin(api, name)
    members = api.get(f"/api/v1/groups/{group['uuid']}/members", params={'limit': 100}).json()['items']
    response = replace_members(api, group, [m['uuid'] for m in members] + [person['uuid']])
    assert response.status == 200, response.text()
    return response.json()


@pytest.fixture
def enrolled(api, anonymous, person):
    return enroll(api, anonymous, person)


def test_reset_staging_single_use_and_secret_storage(api, anonymous, person, db):
    account = enroll(api, anonymous, person)
    assert anonymous.post('/api/v1/credential-updates', data={'reset_token': account['reset']}).status == 401
    assert update(anonymous, account['edit'], '/commit').status == 401
    status = api.get(f"/api/v1/persons/{person['uuid']}/credentials").json()
    assert len(status) == 1 and status[0]['kind'] == 'mfa'
    material = db.execute('SELECT material FROM credential WHERE id=%s', (account['credential'],)).fetchone()[0]
    assert account['password'] not in material and account['secret'] not in material
    for code in account['codes']:
        assert code not in material
    stored = db.execute('SELECT token_hash FROM credential_reset WHERE person_id=%s', (person['uuid'],)).fetchone()[0]
    assert stored != account['reset']


def test_cancel_and_incomplete_commit(api, anonymous, person):
    reset = invitation(api, person)
    edit = anonymous.post('/api/v1/credential-updates', data={'reset_token': reset}).json()['token']
    assert update(anonymous, edit, '/commit').status == 400
    assert update(anonymous, edit, '/mfa/start', data={'label': 'Phone', 'password': 'password1234'}).status == 400
    assert update(anonymous, edit, '/mfa/start', data={'label': 'Phone', 'password': 'Coral-planet-tulip-copper-937258'}).status == 200
    assert update(anonymous, edit, '/commit').status == 400
    assert update(anonymous, edit, method='delete').status == 204
    assert api.get(f"/api/v1/persons/{person['uuid']}/credentials").json() == []
    assert anonymous.post('/api/v1/credential-updates', data={'reset_token': reset}).status == 201


def test_totp_first_read_only_step_up_and_logout(api, anonymous, enrolled, person_data, db):
    grant(api, enrolled['person'], 'idm_people_admins')
    start = anonymous.post('/api/v1/auth/start', data={'name': enrolled['person']['name']})
    assert start.status == 200
    assert anonymous.post('/api/v1/auth/password', data={'password': enrolled['password']}).status == 401
    # The wrong step never evaluates or locks the password credential.
    assert db.execute('SELECT failures FROM credential WHERE id=%s', (enrolled['credential'],)).fetchone()[0] == 0
    session = login(anonymous, enrolled)
    assert not session['writable']
    assert anonymous.post('/api/v1/persons', data=dict(person_data, name='new_' + uuid4().hex)).status == 403
    assert login(anonymous, enrolled, reauth=True)['writable']
    response = anonymous.post('/api/v1/persons', data=dict(person_data, name='new_' + uuid4().hex))
    assert response.status == 201
    assert db.execute('SELECT actor FROM audit_event WHERE person_id=%s', (response.json()['uuid'],)).fetchone()[0] == enrolled['person']['uuid']
    assert anonymous.post('/api/v1/auth/logout').status == 204
    assert anonymous.get('/api/v1/auth/session', headers={'Authorization': 'Bearer ' + session['token']}).status == 401


def test_pii_projection_and_immediate_role_revocation(api, anonymous, enrolled, person_data):
    other = api.post('/api/v1/persons', data=dict(person_data, name='other_' + uuid4().hex)).json()
    login(anonymous, enrolled)
    result = anonymous.get('/api/v1/persons/' + other['uuid']).json()
    assert 'legal_name' not in result and 'mail' not in result and 'name_history' not in result
    own = anonymous.get('/api/v1/persons/' + enrolled['person']['uuid']).json()
    assert own['legal_name'] and own['mail']
    results = anonymous.get('/api/v1/persons', params={'q': other['name']}).json()['items']
    assert len(results) == 1 and 'mail' not in results[0] and 'legal_name' not in results[0]
    group = grant(api, enrolled['person'], 'idm_people_pii_read')
    assert anonymous.get('/api/v1/persons/' + other['uuid']).json()['legal_name'] == other['legal_name']
    members = api.get(f"/api/v1/groups/{group['uuid']}/members", params={'limit': 100}).json()['items']
    assert replace_members(api, group, [m['uuid'] for m in members if m['uuid'] != enrolled['person']['uuid']]).status == 200
    assert 'legal_name' not in anonymous.get('/api/v1/persons/' + other['uuid']).json()


def test_delegation_taint_and_manager_changes(api, anonymous, enrolled, person):
    login(anonymous, enrolled)
    login(anonymous, enrolled, reauth=True)
    own = create_group(api, entry_managed_by=enrolled['person']['uuid'])
    other = create_group(api)
    assert replace_members(anonymous, own, [person['uuid']]).status == 200
    assert replace_members(anonymous, other, [person['uuid']]).status == 403
    assert anonymous.put(f"/api/v1/groups/{own['uuid']}/manager?revision=2", data={'entry_managed_by': person['uuid']}).status == 403
    high = builtin(api, 'idm_high_privilege')
    members = api.get(f"/api/v1/groups/{high['uuid']}/members", params={'limit': 100}).json()['items']
    assert replace_members(api, high, [m['uuid'] for m in members] + [own['uuid']]).status == 200
    own['revision'] = 2
    assert replace_members(anonymous, own, []).status == 403
    # Nested ordinary groups inherit taint, so delegation cannot tunnel into a role.
    leaf = create_group(api, entry_managed_by=enrolled['person']['uuid'])
    assert replace_members(api, own, [leaf['uuid']]).status == 200
    assert replace_members(anonymous, leaf, []).status == 403


def test_service_desk_cannot_reset_privileged_people(api, anonymous, enrolled, person_data):
    grant(api, enrolled['person'], 'idm_service_desk')
    ordinary = api.post('/api/v1/persons', data=dict(person_data, name='ordinary_' + uuid4().hex)).json()
    privileged = api.post('/api/v1/persons', data=dict(person_data, name='privileged_' + uuid4().hex)).json()
    grant(api, privileged, 'idm_people_admins')
    login(anonymous, enrolled)
    login(anonymous, enrolled, reauth=True)
    assert anonymous.post(f"/api/v1/persons/{ordinary['uuid']}/credential-reset", data={}).status == 201
    assert anonymous.post(f"/api/v1/persons/{privileged['uuid']}/credential-reset", data={}).status == 403
    assert anonymous.post(f"/api/v1/persons/{privileged['uuid']}/softlock-reset").status == 403


def test_owner_group_of_privileged_service_is_protected(api, anonymous, enrolled, person):
    """Owning a privileged service confers its authority, so the owner group is protected."""
    login(anonymous, enrolled)
    login(anonymous, enrolled, reauth=True)
    owners = create_group(api, entry_managed_by=enrolled['person']['uuid'])
    machine = api.post('/api/v1/service-accounts', data={
        'name': 'machine_' + uuid4().hex, 'display_name': 'Owned machine', 'entry_managed_by': owners['uuid'],
    })
    assert machine.status == 201, machine.text()
    # Delegation works while the owned service is ordinary.
    assert replace_members(anonymous, owners, [person['uuid']]).status == 200
    owners['revision'] = 2
    grant(api, {'uuid': machine.json()['uuid']}, 'idm_radius_servers')
    # A delegated manager can no longer join the group and mint privileged tokens.
    assert replace_members(anonymous, owners, [person['uuid'], enrolled['person']['uuid']]).status == 403
    assert api.get(f"/api/v1/groups/{owners['uuid']}").json()['revision'] == 2
    # Its members are privileged for recovery as well.
    grant(api, enrolled['person'], 'idm_service_desk')
    assert anonymous.post(f"/api/v1/persons/{person['uuid']}/credential-reset", data={}).status == 403


def test_admin_silos_cannot_take_over_each_other(api, anonymous, enrolled, person_data):
    """People administration and access control do not cross into the other silo."""
    platform = api.post('/api/v1/persons', data=dict(person_data, name='platform_' + uuid4().hex)).json()
    people = api.post('/api/v1/persons', data=dict(person_data, name='people_' + uuid4().hex)).json()
    ordinary = api.post('/api/v1/persons', data=dict(person_data, name='ordinary_' + uuid4().hex)).json()
    grant(api, platform, 'system_admins')
    grant(api, people, 'idm_admins')
    for role in ('idm_people_admins', 'idm_access_control_admins', 'idm_account_policy_admins'):
        grant(api, enrolled['person'], role)
    login(anonymous, enrolled)
    login(anonymous, enrolled, reauth=True)
    for target in (platform, people):
        path = f"/api/v1/persons/{target['uuid']}"
        revision = str(target['revision'])
        assert anonymous.post(path + '/credential-reset', data={}).status == 403
        assert anonymous.post(path + '/credentials/import-password', data={'hash': '{SSHA}invalid'}).status == 403
        assert anonymous.patch(path + '?revision=' + revision, data={'expires_at': '2000-01-01T00:00:00Z'}).status == 403
        assert anonymous.delete(path + '?revision=' + revision).status == 403
        assert api.get(path).json()['revision'] == target['revision']
    for name in ('system_admins', 'idm_admins'):
        group = builtin(api, name)
        members = api.get(f"/api/v1/groups/{group['uuid']}/members", params={'limit': 100}).json()['items']
        assert replace_members(anonymous, group, [m['uuid'] for m in members] + [enrolled['person']['uuid']]).status == 403
        assert anonymous.put(f"/api/v1/groups/{group['uuid']}/policy?revision={group['revision']}", data={'auth_expiry': 600}).status == 403
        assert builtin(api, name)['revision'] == group['revision']
    assert anonymous.post(f"/api/v1/persons/{ordinary['uuid']}/credential-reset", data={}).status == 201


def test_silo_members_administer_their_own_silo(api, anonymous, enrolled, person_data):
    """After bootstrap, a silo can still recover its members and manage its groups."""
    peer = api.post('/api/v1/persons', data=dict(person_data, name='peer_' + uuid4().hex)).json()
    ordinary = api.post('/api/v1/persons', data=dict(person_data, name='ordinary_' + uuid4().hex)).json()
    nested = create_group(api)
    grant(api, {'uuid': nested['uuid']}, 'system_admins')
    grant(api, peer, 'system_admins')
    grant(api, enrolled['person'], 'system_admins')
    login(anonymous, enrolled)
    login(anonymous, enrolled, reauth=True)
    assert anonymous.post(f"/api/v1/persons/{peer['uuid']}/credential-reset", data={}).status == 201
    assert replace_members(anonymous, nested, [peer['uuid']]).status == 200
    nested['revision'] = 2
    assert anonymous.put(f"/api/v1/groups/{nested['uuid']}/policy?revision=2", data={'auth_expiry': 3600}).status == 200
    # The platform silo still cannot reach into people administration.
    people = builtin(api, 'idm_admins')
    members = api.get(f"/api/v1/groups/{people['uuid']}/members", params={'limit': 100}).json()['items']
    assert replace_members(anonymous, people, [m['uuid'] for m in members] + [ordinary['uuid']]).status == 403


def test_account_policy_admins_cannot_change_privileged_group_policy(api, anonymous, enrolled):
    grant(api, enrolled['person'], 'idm_account_policy_admins')
    login(anonymous, enrolled)
    login(anonymous, enrolled, reauth=True)
    protected = builtin(api, 'idm_service_desk')
    path = f"/api/v1/groups/{protected['uuid']}/policy?revision={protected['revision']}"
    assert anonymous.put(path, data={'credential_type_minimum': 'attested_passkey'}).status == 403
    assert anonymous.delete(path).status == 403
    assert builtin(api, 'idm_service_desk')['revision'] == protected['revision']
    ordinary = create_group(api)
    assert anonymous.put(f"/api/v1/groups/{ordinary['uuid']}/policy?revision=1", data={'auth_expiry': 3600}).status == 200


def test_recovery_replay_softlock_and_same_credential(api, anonymous, enrolled, db):
    used = enrolled['codes'].pop()
    login(anonymous, enrolled, code=used)
    response = anonymous.post('/api/v1/auth/start', data={'name': enrolled['person']['name'], 'reauth': True, 'credential': str(uuid4())})
    assert response.status == 403
    assert anonymous.post('/api/v1/auth/start', data={'name': enrolled['person']['name']}).status == 200
    # The code's outcome is only revealed together with the password.
    assert anonymous.post('/api/v1/auth/totp', data={'code': used}).status == 200
    assert anonymous.post('/api/v1/auth/password', data={'password': enrolled['password']}).status == 401
    # A wrong second factor with the right password holds the credential for every peer.
    failures, delay = db.execute("SELECT failures,locked_until-now()<=interval '2 seconds' FROM credential WHERE id=%s", (enrolled['credential'],)).fetchone()
    assert failures == 1 and delay
    assert anonymous.post('/api/v1/auth/start', data={'name': enrolled['person']['name']}).status == 401
    assert api.post(f"/api/v1/persons/{enrolled['person']['uuid']}/softlock-reset").status == 204
    # A neighboring accepted TOTP window cannot be reused, even in a new challenge.
    fresh = otp(enrolled['secret'], 1)
    login(anonymous, enrolled, code=fresh)
    assert anonymous.post('/api/v1/auth/start', data={'name': enrolled['person']['name']}).status == 200
    assert anonymous.post('/api/v1/auth/totp', data={'code': fresh}).status == 200
    assert anonymous.post('/api/v1/auth/password', data={'password': enrolled['password']}).status == 401


def test_authentication_rate_limit_is_peer_account_scoped(api, anonymous, enrolled, db):
    db.execute('DELETE FROM authentication_attempt')
    request = {'name': enrolled['person']['name'], 'credential': enrolled['credential']}
    for _ in range(20):
        assert anonymous.post('/api/v1/auth/start', data=request).status == 200
    limited = anonymous.post('/api/v1/auth/start', data=request)
    assert limited.status == 429 and limited.headers['retry-after'] == '60'
    buckets = db.execute("SELECT split_part(bucket, ':', 1),attempts FROM authentication_attempt ORDER BY 1").fetchall()
    assert buckets == [('account', 21), ('global', 21), ('peer', 21), ('peer-account', 21)]


def test_global_authentication_volume_does_not_deny(anonymous, enrolled, db):
    db.execute('DELETE FROM authentication_attempt')
    db.execute("INSERT INTO authentication_attempt(bucket,window_start,attempts) VALUES('global',clock_timestamp(),999999)")
    request = {'name': enrolled['person']['name'], 'credential': enrolled['credential']}
    assert anonymous.post('/api/v1/auth/start', data=request).status == 200
    assert db.execute("SELECT attempts FROM authentication_attempt WHERE bucket='global'").fetchone()[0] == 1000000


def test_only_password_holders_trigger_account_hold(api, anonymous, enrolled, db):
    name = enrolled['person']['name']
    reset = lambda: api.post(f"/api/v1/persons/{enrolled['person']['uuid']}/softlock-reset").status == 204
    # A stranger without the password only holds their own peer.
    assert anonymous.post('/api/v1/auth/start', data={'name': name}).status == 200
    assert anonymous.post('/api/v1/auth/totp', data={'code': 'abc'}).status == 200
    assert anonymous.post('/api/v1/auth/password', data={'password': 'not-the-password-' + uuid4().hex}).status == 401
    assert db.execute('SELECT failures,locked_until FROM credential WHERE id=%s', (enrolled['credential'],)).fetchone() == (1, None)
    assert anonymous.post('/api/v1/auth/start', data={'name': name}).status == 401
    assert reset()
    # The right password with a wrong code escalates the account-wide hold.
    assert anonymous.post('/api/v1/auth/start', data={'name': name}).status == 200
    assert anonymous.post('/api/v1/auth/totp', data={'code': 'abc'}).status == 200
    assert anonymous.post('/api/v1/auth/password', data={'password': enrolled['password']}).status == 401
    failures, held = db.execute("SELECT failures,locked_until>now() FROM credential WHERE id=%s", (enrolled['credential'],)).fetchone()
    assert failures == 1 and held
    assert reset()
    assert db.execute('SELECT failures,locked_until FROM credential WHERE id=%s', (enrolled['credential'],)).fetchone() == (0, None)
    login(anonymous, enrolled)


def test_browser_login_keeps_session_token_out_of_body(anonymous, enrolled):
    browser = {'Sec-Fetch-Mode': 'cors'}
    response = anonymous.post('/api/v1/auth/start', data={'name': enrolled['person']['name'], 'credential': enrolled['credential']}, headers=browser)
    assert response.status == 200 and response.json()['step'] == 'totp'
    assert anonymous.post('/api/v1/auth/totp', data={'code': enrolled['codes'].pop()}, headers=browser).status == 200
    response = anonymous.post('/api/v1/auth/password', data={'password': enrolled['password']}, headers=browser)
    assert response.status == 200 and 'token' not in response.json() and response.json()['session']
    assert '__Host-dgp-session' in response.headers['set-cookie']
    assert anonymous.get('/api/v1/auth/session').status == 200


def test_session_policy_expiry_and_credential_removal(api, anonymous, enrolled, db):
    session = login(anonymous, enrolled)
    login(anonymous, enrolled, reauth=True)
    group = create_group(api)
    assert replace_members(api, group, [enrolled['person']['uuid']]).status == 200
    assert api.put(f"/api/v1/groups/{group['uuid']}/policy?revision=2", data={'privilege_expiry': 1, 'limit_search_max_results': 1}).status == 200
    # Move the stored timestamp, avoiding slow wall-clock sleeps in the test suite.
    db.execute("UPDATE user_session SET elevated_at=now()-interval '2 seconds' WHERE id=%s", (session['session'],))
    assert not anonymous.get('/api/v1/auth/session').json()['writable']
    assert len(anonymous.get('/api/v1/persons', params={'limit': 100}).json()['items']) == 1
    assert api.put(f"/api/v1/groups/{group['uuid']}/policy?revision=3", data={'credential_type_minimum': 'passkey'}).status == 200
    assert anonymous.get('/api/v1/auth/session').status == 401
    assert anonymous.post('/api/v1/auth/start', data={'name': enrolled['person']['name']}).status == 401


def test_account_expiry_and_session_revocation(api, anonymous, enrolled, db):
    first = login(anonymous, enrolled)
    assert api.delete(f"/api/v1/persons/{enrolled['person']['uuid']}/sessions/{first['session']}").status == 204
    assert anonymous.get('/api/v1/auth/session').status == 401
    login(anonymous, enrolled)
    db.execute("UPDATE person SET expires_at=now()-interval '1 second' WHERE id=%s", (enrolled['person']['uuid'],))
    assert anonymous.get('/api/v1/auth/session').status == 401
    assert anonymous.post('/api/v1/auth/start', data={'name': enrolled['person']['name']}).status == 401


def test_enrollment_authority_is_rechecked(api, anonymous, enrolled, person_data):
    role = grant(api, enrolled['person'], 'idm_people_on_boarding')
    login(anonymous, enrolled)
    login(anonymous, enrolled, reauth=True)
    target = api.post('/api/v1/persons', data=dict(person_data, name='target_' + uuid4().hex)).json()
    reset = invitation(anonymous, target)
    members = api.get(f"/api/v1/groups/{role['uuid']}/members", params={'limit': 100}).json()['items']
    assert replace_members(api, role, [m['uuid'] for m in members if m['uuid'] != enrolled['person']['uuid']]).status == 200
    result = anonymous.post('/api/v1/credential-updates', data={'reset_token': reset})
    assert result.status == 201
    assert update(anonymous, result.json()['token'], '/mfa/start', data={'label': 'Device', 'password': 'A-completely-unrelated-strong-phrase-83729'}).status == 403


def test_secure_cookies_and_cross_origin_rejection(api, anonymous, enrolled, base_url):
    start = anonymous.post('/api/v1/auth/start', data={'name': enrolled['person']['name']})
    cookie = start.headers['set-cookie']
    assert 'Secure' in cookie and 'HttpOnly' in cookie and 'SameSite=Strict' in cookie and 'Path=/' in cookie
    assert 'Domain=' not in cookie
    assert anonymous.post('/api/v1/auth/totp', data={'code': enrolled['codes'][-1]}, headers={'Origin': 'https://attacker.invalid'}).status == 403
    login(anonymous, enrolled)
    session_cookie = next(c for c in anonymous.storage_state()['cookies'] if c['name'] == '__Host-dgp-session')
    assert session_cookie['sameSite'] == 'Lax' and session_cookie['secure'] and session_cookie['httpOnly']
    assert anonymous.post('/api/v1/auth/logout', headers={'Origin': 'https://attacker.invalid'}).status == 403
    assert anonymous.get('/api/v1/auth/session').status == 200


@pytest.mark.only_browser("chromium")
def test_passkey_portal_enrollment_login_stepup_and_revocation(api, anonymous, person, page, base_url, db):
    """A real Chromium virtual authenticator signs WebAuthn challenges end to end."""
    devtools = page.context.new_cdp_session(page)
    devtools.send('WebAuthn.enable')
    devtools.send('WebAuthn.addVirtualAuthenticator', {'options': {
        'protocol': 'ctap2', 'transport': 'internal', 'hasResidentKey': True,
        'hasUserVerification': True, 'isUserVerified': True,
        'automaticPresenceSimulation': True,
    }})
    reset = invitation(api, person)
    page.goto(base_url + '/ui/reset#token=' + reset)
    expect(page.get_by_role('heading', name='Manage your credentials')).to_be_visible()
    assert reset not in page.url
    page.get_by_label('Passkey label', exact=True).fill('Browser passkey')
    page.get_by_role('button', name='Enroll passkey', exact=True).click()
    expect(page.get_by_text('Add Browser passkey', exact=True)).to_be_visible()
    assert api.get(f"/api/v1/persons/{person['uuid']}/credentials").json() == []
    page.get_by_role('button', name='Commit changes', exact=True).click()
    expect(page.get_by_role('heading', name='A place for your identities.')).to_be_visible()
    credential = api.get(f"/api/v1/persons/{person['uuid']}/credentials").json()[0]
    assert credential['kind'] == 'passkey'
    page.get_by_label('Account name', exact=True).first.fill(person['name'])
    page.get_by_role('button', name='Continue', exact=True).first.click()
    expect(page.get_by_role('heading', name='Profile', exact=True)).to_be_visible()
    expect(page.get_by_text('Read-only session', exact=True)).to_be_visible()
    page.get_by_role('button', name='Enable changes', exact=True).click()
    page.get_by_role('button', name='Continue', exact=True).first.click()
    expect(page.get_by_text('Changes enabled', exact=True)).to_be_visible()
    # Revocation is authoritative for already established browser sessions.
    db.execute('UPDATE credential SET revoked_at=now() WHERE id=%s', (credential['uuid'],))
    assert page.request.get(base_url + '/api/v1/auth/session').status == 401
    page.reload()
    expect(page.get_by_role('heading', name='A place for your identities.')).to_be_visible()
