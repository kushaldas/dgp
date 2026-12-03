"""Machine identities have explicit ownership and a live, bounded token authority."""

from uuid import uuid4

import pytest

from test_auth import enroll, login, grant, builtin
from test_groups import create_group, replace_members


@pytest.fixture
def owner(api, anonymous, person):
    account = enroll(api, anonymous, person)
    login(anonymous, account)
    login(anonymous, account, reauth=True)
    return account


def service(api, owner, **extra):
    response = api.post('/api/v1/service-accounts', data={
        'name': 'machine_' + uuid4().hex, 'display_name': 'Machine integration',
        'entry_managed_by': owner['person']['uuid'], **extra,
    })
    assert response.status == 201, response.text()
    return response.json()


def token(client, machine, **extra):
    response = client.post(f"/api/v1/service-accounts/{machine['uuid']}/tokens", data={'label': 'Test consumer', **extra})
    assert response.status == 201, response.text()
    return response.json()


def test_owned_service_namespace_and_token_scope(api, anonymous, owner, person_data, playwright, base_url):
    machine = service(api, owner)
    assert api.post('/api/v1/persons', data=dict(person_data, name=machine['name'])).status == 409
    assert api.post('/api/v1/service-accounts', data={'name': 'orphan', 'display_name': 'No owner'}).status == 400
    # Bootstrap is an administrative provisioning tool, never a token-minting account.
    assert api.post(f"/api/v1/service-accounts/{machine['uuid']}/tokens", data={'label': 'Forbidden'}).status == 403
    grant(api, {'uuid': machine['uuid']}, 'idm_people_on_boarding')
    issued = token(anonymous, machine, compact=True)
    assert len(issued['token']) <= 120 and not issued['readwrite']
    client = playwright.request.new_context(base_url=base_url, extra_http_headers={'Authorization': 'Bearer ' + issued['token']})
    try:
        assert client.get('/api/v1/persons').status == 200
        assert client.post('/api/v1/persons', data=dict(person_data, name='new_' + uuid4().hex)).status == 403
        # A read-only API token cannot promote itself or mutate its owner.
        assert client.post(f"/api/v1/service-accounts/{machine['uuid']}/tokens", data={'label': 'Escalate', 'readwrite': True}).status == 403
        assert anonymous.delete(f"/api/v1/service-accounts/{machine['uuid']}/tokens/{issued['uuid']}").status == 204
        assert client.get('/api/v1/persons').status == 401
    finally:
        client.dispose()


def test_write_tokens_current_membership_and_issued_ceiling(api, anonymous, owner, person_data, playwright, base_url):
    machine = service(api, owner)
    early = token(anonymous, machine, readwrite=True)
    role = grant(api, {'uuid': machine['uuid']}, 'idm_people_on_boarding')
    current = token(anonymous, machine, readwrite=True)
    clients = [playwright.request.new_context(base_url=base_url, extra_http_headers={'Authorization': 'Bearer ' + t['token']}) for t in (early, current)]
    try:
        # New privileges do not retroactively broaden a previously issued token.
        assert clients[0].post('/api/v1/persons', data=dict(person_data, name='early_' + uuid4().hex)).status == 403
        assert clients[1].post('/api/v1/persons', data=dict(person_data, name='current_' + uuid4().hex)).status == 201
        members = api.get(f"/api/v1/groups/{role['uuid']}/members", params={'limit': 100}).json()['items']
        assert replace_members(api, role, [m['uuid'] for m in members if m['uuid'] != machine['uuid']]).status == 200
        assert clients[1].post('/api/v1/persons', data=dict(person_data, name='revoked_' + uuid4().hex)).status == 403
    finally:
        for client in clients:
            client.dispose()


def test_owner_group_removal_and_privileged_manager(api, anonymous, owner, person_data):
    owners = create_group(api)
    assert replace_members(api, owners, [owner['person']['uuid']]).status == 200
    machine = service(api, owner, entry_managed_by=owners['uuid'])
    token(anonymous, machine)
    grant(api, {'uuid': machine['uuid']}, 'idm_radius_servers')
    path = f"/api/v1/service-accounts/{machine['uuid']}"
    assert anonymous.put(path + '/manager?revision=1', data={'entry_managed_by': owner['person']['uuid']}).status == 403
    owners['revision'] = 2
    assert replace_members(api, owners, []).status == 200
    assert anonymous.get(path + '/tokens').status == 403
    assert anonymous.post(path + '/tokens', data={'label': 'Removed owner'}).status == 403


def test_service_expiry_deletion_and_no_interactive_credentials(api, anonymous, owner, db, playwright, base_url):
    machine = service(api, owner)
    issued = token(anonymous, machine)
    client = playwright.request.new_context(base_url=base_url, extra_http_headers={'Authorization': 'Bearer ' + issued['token']})
    try:
        assert client.get('/api/v1/auth/session').status == 200
        assert api.post(f"/api/v1/persons/{machine['uuid']}/credential-reset", data={}).status == 401
        assert anonymous.post('/api/v1/auth/start', data={'name': machine['name']}).status == 401
        db.execute("UPDATE service_token SET expires_at=now()-interval '1 second' WHERE id=%s", (issued['uuid'],))
        assert client.get('/api/v1/auth/session').status == 401
        another = token(anonymous, machine)
        client.dispose()
        client = playwright.request.new_context(base_url=base_url, extra_http_headers={'Authorization': 'Bearer ' + another['token']})
        assert api.delete(f"/api/v1/service-accounts/{machine['uuid']}?revision=1").status == 204
        assert client.get('/api/v1/persons').status == 401
        statuses = anonymous.get(f"/api/v1/service-accounts/{machine['uuid']}/tokens")
        assert statuses.status == 404
    finally:
        client.dispose()


def test_machine_onboarding_invitation_preserves_live_issuer_authority(api, anonymous, owner, person_data, playwright, base_url):
    from test_auth import update
    machine = service(api, owner)
    role = grant(api, {'uuid': machine['uuid']}, 'idm_people_on_boarding')
    issued = token(anonymous, machine, readwrite=True)
    client = playwright.request.new_context(base_url=base_url, extra_http_headers={'Authorization': 'Bearer ' + issued['token']})
    recipient = playwright.request.new_context(base_url=base_url)
    try:
        person = client.post('/api/v1/persons', data=dict(person_data, name='onboard_' + uuid4().hex)).json()
        assert client.post(f"/api/v1/persons/{person['uuid']}/credential-updates").status == 403
        reset = client.post(f"/api/v1/persons/{person['uuid']}/credential-reset", data={})
        assert reset.status == 201
        started = recipient.post('/api/v1/credential-updates', data={'reset_token': reset.json()['token']})
        assert started.status == 201
        edit = started.json()['token']
        assert update(recipient, edit, method='get').status == 200
        current = api.get('/api/v1/groups/' + role['uuid']).json()
        members = api.get('/api/v1/groups/' + role['uuid'] + '/members').json()['items']
        assert replace_members(api, current, [member['uuid'] for member in members if member['uuid'] != machine['uuid']]).status == 200
        assert update(recipient, edit, method='get').status == 403
    finally:
        recipient.dispose()
        client.dispose()


def test_direct_ownership_and_imports_follow_token_ceiling(api, anonymous, owner, person, playwright, base_url):
    machine = service(api, owner)
    early = token(anonymous, machine, readwrite=True)
    owned = create_group(api, entry_managed_by=machine['uuid'])
    grant(api, {'uuid': machine['uuid']}, 'idm_people_admins')
    current = token(anonymous, machine, readwrite=True)
    clients = [playwright.request.new_context(base_url=base_url, extra_http_headers={'Authorization': 'Bearer ' + t['token']}) for t in (early, current)]
    try:
        # Ownership assigned after issuance does not retroactively broaden a token.
        assert replace_members(clients[0], owned, [person['uuid']]).status == 403
        assert replace_members(clients[1], owned, [person['uuid']]).status == 200
        # Machine tokens never set credential material directly, even with the role.
        response = clients[1].post(f"/api/v1/persons/{person['uuid']}/credentials/import-password", data={'hash': '{SSHA}invalid'})
        assert response.status == 403
    finally:
        for client in clients:
            client.dispose()

