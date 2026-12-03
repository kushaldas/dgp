"""Domain policy, immutable name ownership and explicitly public projections."""

import hashlib
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from playwright.sync_api import expect

from test_auth import enroll, login, grant, invitation, update
from test_groups import create_group, replace_members


def settings(api, **changes):
    current = api.get('/api/v1/system/domain').json()
    body = {key: current[key] for key in ('display_name', 'allow_easter_eggs', 'hmac_name_feature', 'revision')}
    body.update(changes)
    response = api.put('/api/v1/system/domain', data=body)
    assert response.status == 200, response.text()
    return response.json()


def test_anonymous_allowlist_and_disable(api, anonymous, person, person_data, db):
    group = create_group(api, mail=['private-team@example.com'])
    assert replace_members(api, group, [person['uuid']]).status == 200
    result = anonymous.get('/api/v1/public/persons/' + person['name'])
    assert result.status == 200
    value = result.json()
    assert set(value) == {'uuid', 'name', 'display_name', 'memberof'}
    assert group['uuid'] in {g['uuid'] for g in value['memberof']}
    assert person['legal_name'] not in result.text() and 'primary@example.com' not in result.text()
    group_public = anonymous.get('/api/v1/public/groups/' + group['name'])
    assert group_public.status == 200
    assert 'mail' not in group_public.json() and 'private-team' not in group_public.text()
    old = api.get('/api/v1/system/anonymous').json()
    try:
        assert api.put('/api/v1/system/anonymous', data={'expires_at': datetime.now(timezone.utc).isoformat()}).status == 204
        assert anonymous.get('/api/v1/public/persons').status == 401
        # Domain administrators retain the right to inspect the public view.
        assert api.get('/api/v1/public/persons').status == 200
        assert api.delete(f"/api/v1/service-accounts/{old['uuid']}?revision=2").status == 403
    finally:
        assert api.put('/api/v1/system/anonymous', data={'valid_from': old['valid_from'], 'expires_at': old['expires_at']}).status == 204


def test_denied_names_and_hmac_memorial(api, person, person_data, db):
    blocked = 'blocked_' + uuid4().hex
    assert api.put('/api/v1/system/denied-names', data={'names': [blocked.upper()]}).status == 204
    assert api.post('/api/v1/persons', data=dict(person_data, name=blocked)).status == 400
    assert api.post('/api/v1/service-accounts', data={'name': blocked, 'display_name': 'Blocked', 'entry_managed_by': person['uuid']}).status == 400
    assert api.put('/api/v1/system/denied-names', data={'names': []}).status == 204
    settings(api, hmac_name_feature=True)
    old = person['name']
    new = 'renamed_' + uuid4().hex
    response = api.put(f"/api/v1/persons/{person['uuid']}?revision=1", data=dict(person_data, name=new))
    assert response.status == 200
    assert api.post('/api/v1/persons', data=dict(person_data, name=old)).status == 409
    rows = db.execute('SELECT name_hash FROM name_memorial WHERE owner=%s', (person['uuid'],)).fetchall()
    assert len(rows) == 2
    assert all(old not in row[0] and new not in row[0] for row in rows)
    # The original owner can reclaim its own name, even after turning off new recording.
    settings(api, hmac_name_feature=False)
    assert api.put(f"/api/v1/persons/{person['uuid']}?revision=2", data=person_data).status == 200
    assert api.post('/api/v1/persons', data=dict(person_data, name=new)).status == 409


def test_service_history_and_denied_name_does_not_lock_existing_updates(api, person):
    name = 'history_' + uuid4().hex
    created = api.post('/api/v1/service-accounts', data={'name': name, 'display_name': 'History', 'entry_managed_by': person['uuid']}).json()
    renamed = 'renamed_' + uuid4().hex
    response = api.put(f"/api/v1/service-accounts/{created['uuid']}?revision=1", data={'name': renamed, 'display_name': 'Renamed'})
    assert response.status == 200 and response.json()['name_history'] == [name]
    try:
        assert api.put('/api/v1/system/denied-names', data={'names': [renamed]}).status == 204
        assert api.put(f"/api/v1/service-accounts/{created['uuid']}?revision=2", data={'name': renamed, 'display_name': 'Still editable'}).status == 200
    finally:
        api.put('/api/v1/system/denied-names', data={'names': []})


def test_breach_import_is_mandatory_even_for_strong_passwords(api, anonymous, person):
    exposed = 'Unrelated-copper-saffron-orbit-' + uuid4().hex
    digest = hashlib.sha256(exposed.encode()).hexdigest()
    assert api.post('/api/v1/system/breached-passwords', data={'sha256': [digest]}).status == 204
    reset = invitation(api, person)
    edit = anonymous.post('/api/v1/credential-updates', data={'reset_token': reset}).json()['token']
    response = update(anonymous, edit, '/mfa/start', data={'label': 'Phone', 'password': exposed})
    assert response.status == 400 and 'exposed-password' in response.json()['error']
    assert api.post('/api/v1/system/breached-passwords', data={'sha256': ['not-a-hash']}).status == 400


def test_branding_is_plain_text_and_settings_need_platform_authority(api, anonymous, person, page, base_url):
    account = enroll(api, anonymous, person)
    grant(api, person, 'idm_people_admins')
    login(anonymous, account)
    login(anonymous, account, reauth=True)
    assert anonymous.get('/api/v1/system/domain').status == 403
    assert anonymous.put('/api/v1/system/denied-names', data={'names': []}).status == 403
    original = api.get('/api/v1/system/domain').json()['display_name']
    try:
        settings(api, display_name='Example Identity <script>')
        page.goto(base_url + '/ui')
        expect(page.locator('.brand')).to_have_text('Example Identity <script>')
        assert page.locator('.brand script').count() == 0
        assert page.locator('body').evaluate('node => getComputedStyle(node).backgroundColor') == 'rgb(255, 255, 255)'
    finally:
        settings(api, display_name=original)


def test_people_admin_can_read_pii_without_an_extra_role(api, anonymous, person, person_data):
    account = enroll(api, anonymous, person)
    grant(api, person, 'idm_people_admins')
    other = api.post('/api/v1/persons', data=dict(person_data, name='pii_' + uuid4().hex)).json()
    login(anonymous, account)
    assert anonymous.get('/api/v1/persons/' + other['uuid']).json()['legal_name'] == other['legal_name']


def test_domain_images_validate_content_and_render_locally(api, anonymous, page, base_url):
    import struct
    import zlib

    def png(width, height):
        def chunk(kind, value):
            return struct.pack('>I', len(value)) + kind + value + struct.pack('>I', zlib.crc32(kind + value))
        header = struct.pack('>IIBBBBB', width, height, 8, 2, 0, 0, 0)
        raw = b''.join(b'\x00' + b'\x18\x4f\x79' * width for _ in range(height))
        return b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', header) + chunk(b'IDAT', zlib.compress(raw)) + chunk(b'IEND', b'')

    path = '/api/v1/system/domain/image'
    assert anonymous.put(path, data=png(2, 2)).status == 401
    assert api.put(path, data=b'not an image', headers={'Content-Type': 'image/png'}).status == 400
    assert api.put(path, data=png(1025, 1)).status == 400
    assert api.put(path, data=b'x' * 262144).status in (400, 413)
    assert api.put(path, data=png(8, 8), headers={'Content-Type': 'application/octet-stream'}).status == 204
    try:
        response = anonymous.get('/branding/image')
        assert response.status == 200 and response.headers['content-type'] == 'image/png'
        assert response.headers['x-content-type-options'] == 'nosniff'
        assert response.headers['strict-transport-security'] == 'max-age=31536000'
        assert response.headers['referrer-policy'] == 'no-referrer'
        for route in ['/ui', '/api/v1/persons', '/status']:
            headers = anonymous.get(route).headers
            assert headers['strict-transport-security'] == 'max-age=31536000', route
            assert headers['referrer-policy'] == 'no-referrer', route
        page.goto(base_url + '/ui')
        expect(page.locator('#brand-image')).to_be_visible()
        assert page.locator('#brand-image').evaluate('image => image.complete && image.naturalWidth === 8')
        svg = '<svg xmlns="http://www.w3.org/2000/svg" width="40" height="40"><rect width="40" height="40" fill="#184f79"/></svg>'
        assert api.put(path, data=svg, headers={'Content-Type': 'image/svg+xml'}).status == 204
        assert anonymous.get('/branding/image').headers['content-type'] == 'image/svg+xml'
        for active in [
            '<svg xmlns="http://www.w3.org/2000/svg" width="10" height="10"><script>alert(1)</script></svg>',
            '<svg xmlns="http://www.w3.org/2000/svg" width="10" height="10" onload="alert(1)"/>',
            '<svg xmlns="http://www.w3.org/2000/svg" width="10" height="10"><use href="https://attacker.invalid/image.svg"/></svg>',
            '<?xml-stylesheet href="https://attacker.invalid/style.css"?><svg xmlns="http://www.w3.org/2000/svg" width="10" height="10"/>',
        ]:
            assert api.put(path, data=active, headers={'Content-Type': 'image/svg+xml'}).status == 400
    finally:
        assert api.delete(path).status == 204
    assert anonymous.get('/branding/image').status == 404
