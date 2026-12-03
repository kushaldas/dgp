"""Complete self-service browser workflows against the real HTTPS application."""

from uuid import uuid4
from urllib.parse import urlencode

import pytest
from playwright.sync_api import expect

from test_auth import enroll, grant, invitation, login, otp
from test_device_enrollment import device_client
from test_groups import create_group
from test_oidc import create_client, oidc, parameters, replace_members
from ui_checks import accessible


@pytest.fixture
def portal(api, anonymous, person, browser, base_url):
    """Provision a person, then give the browser a real read-only session."""
    account = enroll(api, anonymous, person)
    login(anonymous, account)
    with browser.new_context(storage_state=anonymous.storage_state()) as context:
        page = context.new_page()
        page.goto(base_url + '/ui')
        expect(page.get_by_role('heading', name='Profile', exact=True)).to_be_visible()
        yield page, account


def browser_login(page, name, password, code, *, step_up=False):
    if step_up:
        page.get_by_role('button', name='Enable changes', exact=True).click()
    else:
        page.locator('#login-form').get_by_label('Account name', exact=True).fill(name)
    page.get_by_role('button', name='Continue', exact=True).click()
    page.get_by_label('Authenticator or recovery code', exact=True).fill(code)
    accessible(page)
    page.get_by_role('button', name='Continue', exact=True).click()
    page.get_by_label('Password', exact=True).fill(password)
    accessible(page)
    page.get_by_role('button', name='Enable changes' if step_up else 'Sign in', exact=True).click()
    expect(page.get_by_role('heading', name='Profile', exact=True)).to_be_visible()
    expect(page.locator('#login-password')).to_have_value('')
    expect(page.locator('#login-code')).to_have_value('')


def elevate(page, account):
    browser_login(page, account['person']['name'], account['password'],
                  account['codes'].pop(), step_up=True)
    expect(page.locator('#privilege')).to_have_text('Changes enabled')


def test_profile_save_permissions_persistence_and_conflict(api, person, portal):
    page, account = portal
    form = page.locator('#profile-form')
    expect(form.get_by_role('button', name='Save profile')).to_be_disabled()
    elevate(page, account)
    # Display name is self-editable; name and mail need their explicit roles.
    expect(form.get_by_label('Account name', exact=True)).to_be_disabled()
    expect(form.get_by_label('Legal name', exact=True)).to_be_disabled()
    expect(form.get_by_label('Email addresses')).to_be_disabled()
    form.get_by_label('Display name', exact=True).fill('Updated through the portal')
    form.get_by_role('button', name='Save profile').click()
    expect(page.get_by_role('status')).to_have_text('Profile saved.')
    stored = api.get('/api/v1/persons/' + person['uuid']).json()
    assert stored['display_name'] == 'Updated through the portal'
    assert stored['mail'] == person['mail'] and stored['name'] == person['name']
    for role in ['idm_people_self_name_write', 'idm_people_self_mail_write']:
        grant(api, person, role)
    page.reload()
    expect(page.get_by_role('heading', name='Profile', exact=True)).to_be_visible()
    name = 'renamed_' + uuid4().hex
    form.get_by_label('Account name', exact=True).fill(name)
    form.get_by_label('Legal name', exact=True).fill('Updated Legal Name')
    form.get_by_label('Email addresses').fill('new@example.org\nsecond@example.net')
    form.get_by_role('button', name='Save profile').click()
    expect(page.get_by_role('status')).to_have_text('Profile saved.')
    page.reload()
    expect(page.get_by_role('heading', name='Profile', exact=True)).to_be_visible()
    expect(form.get_by_label('Account name', exact=True)).to_have_value(name)
    expect(form.get_by_label('Legal name', exact=True)).to_have_value('Updated Legal Name')
    expect(form.get_by_label('Email addresses')).to_have_value('new@example.org\nsecond@example.net')
    current = api.get('/api/v1/persons/' + person['uuid']).json()
    body = {key: current[key] for key in ['name', 'display_name', 'legal_name', 'mail', 'valid_from', 'expires_at']}
    body['display_name'] = 'Concurrent update'
    assert api.put(f"/api/v1/persons/{person['uuid']}?revision={current['revision']}", data=body).status == 200
    form.get_by_label('Display name', exact=True).fill('Stale browser update')
    with page.expect_response(lambda response: response.request.method == 'PUT' and '/persons/' in response.url) as saved:
        form.get_by_role('button', name='Save profile').click()
    assert saved.value.status == 409
    expect(page.get_by_role('alert')).to_be_visible()
    assert api.get('/api/v1/persons/' + person['uuid']).json()['display_name'] == 'Concurrent update'


def test_sessions_revoke_other_then_current(portal, playwright, base_url):
    page, account = portal
    with device_client(playwright, base_url) as other:
        login(other, account)
        page.get_by_role('button', name='Sessions', exact=True).click()
        expect(page.locator('#session-list .row')).to_have_count(2)
        expect(page.locator('#session-list').get_by_role('button', name='Revoke')).to_have_count(0)
        elevate(page, account)
        page.get_by_role('button', name='Sessions', exact=True).click()
        page.locator('#session-list .row').filter(has_text='Account session').get_by_role('button', name='Revoke').click()
        expect(page.locator('#session-list .row')).to_have_count(1)
        assert other.get('/api/v1/auth/session').status == 401
        assert page.request.get(base_url + '/api/v1/auth/session').status == 200
        page.locator('#session-list .row').filter(has_text='This session').get_by_role('button', name='Revoke').click()
        expect(page.get_by_role('heading', name='A place for your identities.')).to_be_visible()
        expect(page.locator('#navigation')).to_be_hidden()
        assert page.request.get(base_url + '/api/v1/auth/session').status == 401
        page.reload()
        expect(page.locator('#login-form')).to_be_visible()


def test_browser_password_totp_enrollment_login_and_stepup(api, person, page, base_url):
    reset = invitation(api, person)
    page.goto(base_url + '/ui/reset')
    page.get_by_label('Enrollment token', exact=True).fill(reset)
    page.get_by_role('button', name='Continue', exact=True).click()
    expect(page.get_by_role('heading', name='Manage your credentials')).to_be_visible()
    expect(page.get_by_label('Enrollment token')).to_have_value('')
    password = 'Amethyst-lantern-harbor-violin-' + uuid4().hex
    page.locator('#mfa-form').get_by_label('Credential label', exact=True).fill('Browser authenticator')
    page.get_by_label('New password', exact=True).fill(password)
    page.get_by_role('button', name='Set up authenticator', exact=True).click()
    expect(page.locator('#totp-secret')).not_to_be_empty()
    secret = page.locator('#totp-secret').inner_text()
    accessible(page)
    expect(page.get_by_label('New password', exact=True)).to_have_value('')
    expect(page.get_by_role('button', name='Commit changes')).to_be_disabled()
    page.get_by_label('Authenticator code', exact=True).fill('invalid')
    page.get_by_role('button', name='Verify authenticator', exact=True).click()
    expect(page.get_by_role('alert')).to_be_visible()
    assert api.get('/api/v1/persons/' + person['uuid'] + '/credentials').json() == []
    page.get_by_label('Authenticator code', exact=True).fill(otp(secret))
    page.get_by_role('button', name='Verify authenticator', exact=True).click()
    expect(page.locator('#recovery-codes')).to_be_visible()
    codes = page.locator('#recovery-values').inner_text().splitlines()
    accessible(page)
    assert len(codes) == len(set(codes)) == 10
    expect(page.locator('#totp-secret')).to_be_empty()
    expect(page.get_by_label('Authenticator code', exact=True)).to_have_value('')
    expect(page.locator('#pending-list')).to_contain_text('Browser authenticator')
    page.get_by_role('button', name='Commit changes').click()
    expect(page.locator('#login-form')).to_be_visible()
    expect(page.locator('#recovery-values')).to_be_empty()
    credentials = api.get('/api/v1/persons/' + person['uuid'] + '/credentials').json()
    assert [(item['label'], item['kind']) for item in credentials] == [('Browser authenticator', 'mfa')]
    # The next accepted TOTP window avoids reusing the enrollment proof.
    browser_login(page, person['name'], password, otp(secret, 1))
    expect(page.locator('#privilege')).to_have_text('Read-only session')
    browser_login(page, person['name'], password, codes.pop(), step_up=True)
    expect(page.locator('#privilege')).to_have_text('Changes enabled')
    page.get_by_role('button', name='Sign out', exact=True).click()
    expect(page.locator('#login-form')).to_be_visible()
    assert page.request.get(base_url + '/api/v1/auth/session').status == 401


def test_applications_launch_and_membership_withdrawal(api, person, portal, base_url):
    page, _ = portal
    group = create_group(api)
    replace_members(api, group, [person['uuid']])
    app = create_client(api, group)
    hidden = create_client(api, create_group(api))
    config = dict(app['config'], landing_url=base_url + '/status')
    assert api.put('/api/v1/system/oauth2/' + app['name'], data={'revision': app['revision'], 'config': config}).status == 200
    page.get_by_role('button', name='Applications', exact=True).click()
    row = page.locator('#application-list .row').filter(has_text=app['name'])
    expect(row).to_be_visible()
    expect(page.locator('#application-list')).not_to_contain_text(hidden['name'])
    expect(row.get_by_role('link', name='Open application')).to_have_attribute('href', base_url + '/status')
    row.get_by_role('link', name='Open application').click()
    expect(page).to_have_url(base_url + '/status')
    expect(page.locator('body')).to_contain_text('true')
    page.go_back()
    replace_members(api, group, [])
    page.get_by_role('button', name='Applications', exact=True).click()
    expect(page.locator('#application-list .row')).to_have_count(0)


def test_browser_recovery_code_revocation(api, person, portal, playwright, base_url):
    page, account = portal
    elevate(page, account)
    page.get_by_role('button', name='Credentials', exact=True).click()
    page.get_by_role('button', name='Manage credentials', exact=True).click()
    page.get_by_role('button', name='Revoke recovery codes', exact=True).click()
    expect(page.locator('#pending-list')).to_contain_text('0 recovery codes')
    page.get_by_role('button', name='Commit changes', exact=True).click()
    expect(page.get_by_role('heading', name='Profile', exact=True)).to_be_visible()
    with device_client(playwright, base_url) as other:
        assert other.post('/api/v1/auth/start', data={'name': person['name']}).status == 200
        assert other.post('/api/v1/auth/totp', data={'code': account['codes'].pop()}).status == 200
        assert other.post('/api/v1/auth/password', data={'password': account['password']}).status == 401


def test_oauth_waits_for_authorization_before_login(page, base_url, oidc):
    """A slow authorization lookup cannot lose the application's continuation."""
    app, account, _ = oidc
    _, params = parameters(app)
    pending, starts = [], []
    page.route('**/oauth2/authorise?*', lambda route: pending.append(route))
    page.on('request', lambda request: starts.append(request) if request.url.endswith('/api/v1/auth/start') else None)
    with page.expect_request('**/oauth2/authorise?*'):
        page.goto(base_url + '/ui/oauth2?' + urlencode(params))
    expect(page.locator('#login-submit')).to_be_disabled()
    page.locator('#username').fill(account['person']['name'])
    page.locator('#username').press('Enter')
    expect(page.locator('#otp-step')).to_be_hidden()
    assert starts == []
    assert len(pending) == 1
    pending.pop().continue_()
    expect(page.get_by_role('status')).to_have_text('Sign in to continue to the application.')
    expect(page.locator('#login-submit')).to_be_enabled()
    with page.expect_request('**/api/v1/auth/start') as started:
        page.locator('#login-submit').click()
    continuation = started.value.post_data_json['continuation']
    assert continuation['route'] == 'oauth' and continuation['oauth_flow']
    page.get_by_label('Authenticator or recovery code', exact=True).fill(account['codes'].pop())
    page.get_by_role('button', name='Continue', exact=True).click()
    page.get_by_label('Password', exact=True).fill(account['password'])
    page.get_by_role('button', name='Sign in', exact=True).click()
    expect(page.locator('#oauth-consent')).to_be_visible()
    expect(page.locator('#oauth-application')).to_have_text(app['config']['display_name'])
