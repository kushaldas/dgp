"""Durable queue, mailbox capabilities and real SMTP-over-TLS delivery in containers."""

import json
from pathlib import Path
import re
import ssl
import sys
import time
from uuid import uuid4

import pytest
from playwright.sync_api import expect

sys.path.insert(0, '/tests/client')
from dgp_mail_sender import Sender
from test_auth import enroll, login, grant, update
from test_services import owner, service, token as issue_token


@pytest.fixture
def mail_enabled(api, db):
    previous = api.get('/api/v1/system/mail').json()
    db.execute('TRUNCATE message_queue, public_request_rate, signup_pending')
    response = api.put('/api/v1/system/mail', data={**previous, 'enabled': True, 'allow_account_recovery': True, 'allow_signup': True})
    assert response.status == 200, response.text()
    yield
    current = api.get('/api/v1/system/mail').json()
    assert api.put('/api/v1/system/mail', data={**previous, 'revision': current['revision']}).status == 200


@pytest.fixture
def sender_client(api, anonymous, owner, playwright, base_url, tmp_path, mail_enabled):
    machine = service(api, owner)
    grant(api, {'uuid': machine['uuid']}, 'idm_message_senders')
    token = issue_token(anonymous, machine, readwrite=True)['token']
    token_path = tmp_path / 'sender-token'
    token_path.write_text(token)
    token_path.chmod(0o600)
    context = playwright.request.new_context(base_url=base_url, extra_http_headers={'Authorization': 'Bearer ' + token})
    yield context, token_path, machine
    context.dispose()


def claim(client):
    response = client.post('/api/v1/message-queue/claim')
    assert response.status == 200, response.text()
    return response.json()


def reset_token(message):
    return re.search(r'/ui/reset#token=([A-Za-z0-9_-]+)', message['body']).group(1)


def signup_token(message):
    return re.search(r'/ui/signup#token=([A-Za-z0-9_-]+)', message['body']).group(1)


def test_queue_scopes_leases_encrypted_payload_and_resend(api, anonymous, person, sender_client, db):
    client, _, machine = sender_client
    assert anonymous.post('/api/v1/message-queue/claim').status == 403
    assert api.post('/api/v1/message-queue/claim').status == 403
    queued = api.post('/api/v1/system/message-queue/test', data={'person': person['uuid']})
    assert queued.status == 202
    id = queued.json()['message_id']
    stored = db.execute('SELECT payload FROM message_queue WHERE id=%s', (id,)).fetchone()[0]
    assert 'primary@example.com' not in stored and 'delivery' not in stored
    assert client.get('/api/v1/system/message-queue').status == 403
    item = claim(client)
    assert item['message_id'] == id
    assert client.post('/api/v1/message-queue/claim').status == 204
    endpoint = '/api/v1/message-queue/' + id
    assert client.post(endpoint + '/ack', data={'lease': 'wrong'}).status == 409
    assert client.post(endpoint + '/ack', data={'lease': item['lease']}).status == 204
    assert client.post(endpoint + '/ack', data={'lease': item['lease']}).status == 409
    assert api.get('/api/v1/system/message-queue/' + id).json()['sent_at']
    assert api.post('/api/v1/system/message-queue/' + id + '/resend').status == 204
    replacement = claim(client)
    assert replacement['lease'] != item['lease']
    assert api.post('/api/v1/system/message-queue/' + id + '/sent').status == 204
    assert client.post(endpoint + '/ack', data={'lease': replacement['lease']}).status == 409


def test_reset_email_existing_address_and_capability_invalidation(api, person, sender_client, playwright, base_url, person_data):
    client, _, _ = sender_client
    endpoint = f"/api/v1/persons/{person['uuid']}/credential-reset-email"
    assert api.post(endpoint, data={'mail': 'attacker@example.net'}).status == 400
    sent = api.post(endpoint, data={'mail': person_data['mail'][1]})
    assert sent.status == 202 and 'token' not in sent.json()
    item = claim(client)
    assert item['message']['to'] == person_data['mail'][1]
    invitation = reset_token(item['message'])
    info = api.get('/api/v1/system/message-queue/' + item['message_id'])
    assert invitation not in info.text() and 'body' not in info.json()
    recipient = playwright.request.new_context(base_url=base_url)
    try:
        started = recipient.post('/api/v1/credential-updates', data={'reset_token': invitation})
        assert started.status == 201
        edit = started.json()['token']
        assert update(recipient, edit, method='get').status == 200
        assert api.put(f"/api/v1/persons/{person['uuid']}?revision=1", data=dict(person_data, mail=[person_data['mail'][0]])).status == 200
        assert update(recipient, edit, method='get').status == 401
    finally:
        recipient.dispose()


def test_recovery_uniform_response_and_live_disable(api, person_data, sender_client, playwright, base_url, db):
    client, _, _ = sender_client
    address = 'recover_' + uuid4().hex + '@example.net'
    person = api.post('/api/v1/persons', data=dict(person_data, name='recover_' + uuid4().hex, mail=[address])).json()
    public = playwright.request.new_context(base_url=base_url)
    try:
        times = []
        results = []
        for mail in [address, 'absent_' + uuid4().hex + '@example.net']:
            start = time.monotonic()
            response = public.post('/api/v1/auth/recovery', data={'mail': mail})
            times.append(time.monotonic() - start)
            assert response.status == 202
            results.append(response.json())
        assert results == [{'accepted': True}] * 2 and all(value >= 0.45 for value in times)
        assert db.execute('SELECT count(*) FROM message_queue').fetchone()[0] == 1
        item = claim(client)
        started = public.post('/api/v1/credential-updates', data={'reset_token': reset_token(item['message'])})
        assert started.status == 201
        edit = started.json()['token']
        assert update(public, edit, method='get').status == 200
        settings = api.get('/api/v1/system/mail').json()
        assert api.put('/api/v1/system/mail', data={**settings, 'allow_account_recovery': False}).status == 200
        assert update(public, edit, method='get').status == 403
        assert public.post('/api/v1/auth/recovery', data={'mail': address}).json() == {'accepted': True}
    finally:
        public.dispose()


def test_signup_requires_mail_proof_and_rejects_replay_and_conflicts(api, person_data, sender_client, playwright, base_url, db):
    client, _, _ = sender_client
    public = playwright.request.new_context(base_url=base_url)
    name = 'signup_' + uuid4().hex
    mail = name + '@example.net'
    try:
        body = {'name': name, 'display_name': 'New account', 'mail': mail}
        response = public.post('/api/v1/auth/signup', data=body)
        assert response.status == 202
        assert db.execute('SELECT count(*) FROM person WHERE name=%s', (name,)).fetchone()[0] == 0
        item = claim(client)
        proof = signup_token(item['message'])
        verified = public.post('/api/v1/auth/signup/verify', data={'token': proof})
        assert verified.status == 201, verified.text()
        assert 'token' not in verified.json() and 'reset_token' in verified.json()
        assert public.post('/api/v1/auth/signup/verify', data={'token': proof}).status == 401
        assert public.get('/api/v1/auth/session').status == 401
        edit = public.post('/api/v1/credential-updates', data={'reset_token': verified.json()['reset_token']}).json()['token']
        assert update(public, edit, method='get').status == 200
        count = db.execute('SELECT count(*) FROM message_queue').fetchone()[0]
        for conflict in [body, {**body, 'name': 'other_' + uuid4().hex}, {**body, 'mail': 'other@example.net'}]:
            assert public.post('/api/v1/auth/signup', data=conflict).json() == {'accepted': True}
        assert db.execute('SELECT count(*) FROM message_queue').fetchone()[0] == count
        assert public.post('/api/v1/auth/signup', data={**body, 'name': 'admin'}).json() == {'accepted': True}
    finally:
        public.dispose()


def test_real_smtps_sender_acknowledges_delivery(api, person, sender_client, base_url, tmp_path, db):
    from aiosmtpd.controller import Controller
    _, token_path, _ = sender_client
    received = []
    class Capture:
        async def handle_DATA(self, server, session, envelope):
            received.append(envelope)
            return '250 Message accepted'
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain('/run/dgp/server.crt', '/run/dgp/server.key')
    controller = Controller(Capture(), hostname='127.0.0.1', port=8465, ssl_context=context)
    controller.start()
    try:
        id = api.post('/api/v1/system/message-queue/test', data={'person': person['uuid']}).json()['message_id']
        sender = Sender({'uri': base_url, 'ca_path': '/run/dgp/ca.crt', 'token_path': str(token_path), 'mail_relay': 'smtps://localhost:8465', 'smtp_ca_path': '/run/dgp/ca.crt', 'mail_from_address': 'identity@example.net'})
        assert sender.once()
        assert len(received) == 1 and received[0].rcpt_tos == [person['mail'][0]]
        assert b'Your identity service can deliver outgoing messages.' in received[0].content
        assert db.execute('SELECT sent_at FROM message_queue WHERE id=%s', (id,)).fetchone()[0]
        assert not sender.once()
        # A certificate validation failure schedules retry; there is no plaintext fallback.
        failed_id = api.post('/api/v1/system/message-queue/test', data={'person': person['uuid']}).json()['message_id']
        # WebKit's test CA is installed in system trust. Use an isolated empty
        # trust store for this negative TLS case; verification remains required.
        sender.context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        assert sender.once()
        row = db.execute('SELECT sent_at,lease_hash,send_after>now() FROM message_queue WHERE id=%s', (failed_id,)).fetchone()
        assert row == (None, None, True)
    finally:
        controller.stop()


def test_portal_signup_and_recovery_forms(api, sender_client, page, base_url):
    client, _, _ = sender_client
    name = 'browser_' + uuid4().hex
    page.goto(base_url + '/ui')
    page.get_by_role('link', name='Create an account', exact=True).click()
    page.get_by_label('New account name', exact=True).fill(name)
    page.get_by_label('Your display name', exact=True).fill('Browser signup')
    page.get_by_label('Your email address', exact=True).fill(name + '@example.net')
    page.get_by_role('button', name='Request verification email', exact=True).click()
    expect(page.get_by_role('status')).to_contain_text('If this account can be created')
    item = claim(client)
    proof = signup_token(item['message'])
    page.goto(base_url + '/ui/signup#token=' + proof)
    expect(page.get_by_role('heading', name='Manage your credentials', exact=True)).to_be_visible()
    assert proof not in page.url
    # No credential was committed, so leaving does not authenticate the browser.
    page.goto(base_url + '/ui/recovery')
    page.get_by_label('Account email address', exact=True).fill('absent-browser@example.net')
    page.get_by_role('button', name='Request recovery email', exact=True).click()
    expect(page.get_by_role('status')).to_contain_text('If this address is eligible')
    assert page.locator('body').evaluate('node => getComputedStyle(node).backgroundColor') == 'rgb(255, 255, 255)'


def test_sender_role_revocation_blocks_a_previously_claimed_ack(api, person, sender_client):
    from test_auth import builtin
    from test_groups import replace_members
    client, _, machine = sender_client
    id = api.post('/api/v1/system/message-queue/test', data={'person': person['uuid']}).json()['message_id']
    item = claim(client)
    role = builtin(api, 'idm_message_senders')
    members = api.get('/api/v1/groups/' + role['uuid'] + '/members').json()['items']
    assert replace_members(api, role, [member['uuid'] for member in members if member['uuid'] != machine['uuid']]).status == 200
    assert client.post('/api/v1/message-queue/' + id + '/ack', data={'lease': item['lease']}).status == 403


def test_mail_cli_configuration_and_queue_metadata(api, person, mail_enabled, token, base_url, tmp_path):
    from test_cli import run_cli
    status = run_cli(base_url, tmp_path, 'system', 'mail', 'show', token=token)
    assert status['enabled']
    queued = run_cli(base_url, tmp_path, 'system', 'message-queue', 'send-test-message', person['name'], token=token)
    id = queued['message_id']
    messages = run_cli(base_url, tmp_path, 'system', 'message-queue', 'list', token=token)
    assert messages[0]['message_id'] == id and 'body' not in messages[0]
    run_cli(base_url, tmp_path, 'system', 'message-queue', 'mark-as-sent', id, token=token)
    assert run_cli(base_url, tmp_path, 'system', 'message-queue', 'get', id, token=token)['sent_at']
    run_cli(base_url, tmp_path, 'system', 'message-queue', 'resend', id, token=token)
    assert run_cli(base_url, tmp_path, 'system', 'message-queue', 'get', id, token=token)['sent_at'] is None
