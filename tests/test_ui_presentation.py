"""Automated WCAG checks, keyboard navigation, reflow and reviewed visual baselines.

Only synthetic, secret-free screens are captured. Authentication ceremonies never
produce screenshots, videos or traces, including when a test fails.
"""

import io
import hashlib
import os
from pathlib import Path

import pytest
from PIL import Image, ImageChops
from playwright.sync_api import expect

from test_auth import enroll, grant, login
from test_groups import create_group
from test_oidc import create_client, replace_members
from test_ui_workflows import elevate, portal
from ui_checks import accessible

BASELINES = Path(__file__).parent / 'snapshots'


@pytest.fixture
def person_data(person_data, request):
    # Stable synthetic names keep line wrapping identical across fresh databases.
    return {**person_data, 'name': 'person_' + hashlib.sha256(request.node.nodeid.encode()).hexdigest()[:32]}


@pytest.fixture
def oidc(api, anonymous, person, request):
    group = create_group(api)
    replace_members(api, group, [person['uuid']])
    name = 'oidc_' + hashlib.sha256(request.node.nodeid.encode()).hexdigest()[:32]
    app = create_client(api, group, name=name)
    account = enroll(api, anonymous, person)
    login(anonymous, account)
    return app, account, group


def reflows(page):
    """Detect page overflow and controls extending outside the viewport."""
    overflow = page.evaluate("""() => {
        if (document.documentElement.scrollWidth <= innerWidth) return null;
        return {width: document.documentElement.scrollWidth,
          elements: [...document.querySelectorAll('body *')]
          .filter(n => n.getClientRects().length && n.getBoundingClientRect().right > innerWidth + 1)
          .map(n => n.id || n.tagName + '.' + n.className)};
    }""")
    assert overflow is None, f'Horizontal page overflow: {overflow}'
    outside = page.locator('button, input, select, textarea, a').evaluate_all("""nodes =>
        nodes.filter(n => n.getClientRects().length && getComputedStyle(n).visibility !== 'hidden')
          .filter(n => {const r = n.getBoundingClientRect(); return r.left < -1 || r.right > innerWidth + 1;})
          .map(n => n.id || n.textContent)
    """)
    assert outside == [], outside


def visual(page, browser_name, width, name, *, target=None, mask=(), normalize=(), hide=()):
    """Compare engine-specific pixels; never silently create missing baselines."""
    page.evaluate('document.fonts.ready')
    # Pointer placement must not accidentally capture hover styles.
    page.mouse.move(0, 0)
    options = dict(animations='disabled', caret='hide', mask=list(mask))
    dates = page.locator('#session-list small')
    # CSP rejects injected stylesheets. CSSOM changes hide only variable dates
    # during capture, preserving row geometry and the real session controls.
    visibility = dates.evaluate_all("nodes => nodes.map(n => {const old = n.style.visibility; n.style.visibility = 'hidden'; return old;})")
    originals = [(node, node.inner_text()) for node, _ in normalize]
    displays = [(node, node.evaluate("n => n.style.display")) for node in hide]
    try:
        for node in hide:
            node.evaluate("n => n.style.display = 'none'")
        # Normalize variable display text before masking it: proportional glyphs
        # otherwise change the mask width or wrap a code onto an additional line.
        for node, value in normalize:
            node.evaluate('(node, value) => node.textContent = value', value)
        assert dates.evaluate_all("nodes => nodes.every(n => getComputedStyle(n).visibility === 'hidden')")
        actual = (target or page).screenshot(**options, **({} if target else {'full_page': True}))
    finally:
        dates.evaluate_all('(nodes, values) => nodes.forEach((n, i) => n.style.visibility = values[i])', visibility)
        for node, value in originals:
            node.evaluate('(node, value) => node.textContent = value', value)
        for node, value in displays:
            node.evaluate('(node, value) => node.style.display = value', value)
    path = BASELINES / browser_name / f'{name}-{width}.png'
    if os.environ.get('DGP_UPDATE_SNAPSHOTS') == '1':
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(actual)
        return
    assert path.exists(), f'Missing reviewed baseline: {path}'
    expected = Image.open(path).convert('RGB')
    observed = Image.open(io.BytesIO(actual)).convert('RGB')
    mismatch = 1.0
    difference = None
    if expected.size == observed.size:
        difference = ImageChops.difference(expected, observed)
        red, green, blue = difference.split()
        histogram = ImageChops.lighter(ImageChops.lighter(red, green), blue).histogram()
        # Allow tiny antialiasing variation, not meaningful layout/color changes.
        mismatch = sum(histogram[17:]) / (observed.width * observed.height)
    if mismatch > 0.001:
        artifacts = Path('/tests/test-results/visual') / browser_name
        artifacts.mkdir(parents=True, exist_ok=True)
        (artifacts / path.name).write_bytes(actual)
        expected.save(artifacts / (path.stem + '-expected.png'))
        if difference:
            difference.save(artifacts / (path.stem + '-diff.png'))
        pytest.fail(f'{path.name}: {mismatch:.2%} changed pixels; inspect {artifacts}')


@pytest.mark.parametrize('width', [320, 1280])
@pytest.mark.parametrize('route,heading', [
    ('', 'A place for your identities.'),
    ('/reset', 'Enroll your credentials'),
    ('/recovery', 'Recover your account'),
    ('/signup', 'Create an account'),
])
def test_public_accessibility_reflow_and_visuals(page, base_url, browser_name, width, route, heading):
    page.set_viewport_size({'width': width, 'height': 900})
    page.goto(base_url + '/ui' + route)
    expect(page.get_by_role('heading', name=heading, exact=True)).to_be_visible()
    page.wait_for_load_state('networkidle')
    accessible(page)
    reflows(page)
    visual(page, browser_name, width, route.strip('/') or 'signin')


@pytest.mark.parametrize('width', [320, 1280])
def test_account_accessibility_reflow_and_visuals(api, person, portal, browser_name, width):
    from test_attestation import Authenticator, profile as attestation_profile

    # Other suites may register hardware models. Explicitly provision one so
    # the optional hardware controls have the same state in focused/full runs.
    attestation_profile(api, Authenticator())
    page, account = portal
    for role in ['idm_ui_enable_experimental_features', 'idm_people_admins', 'idm_group_admins', 'idm_oauth2_admins']:
        grant(api, person, role)
    elevate(page, account)
    page.set_viewport_size({'width': width, 'height': 900})
    for name in ['Profile', 'Applications', 'Sessions', 'Verify identity', 'Credentials']:
        page.get_by_role('button', name=name, exact=True).click()
        expect(page.get_by_role('heading', name=name, exact=True)).to_be_visible()
        page.wait_for_load_state('networkidle')
        accessible(page)
        reflows(page)
        visual(page, browser_name, width, name.lower().replace(' ', '-'),
               mask=[page.locator('#profile-name')])
    page.get_by_role('button', name='Manage credentials', exact=True).click()
    expect(page.locator('#existing-credentials')).to_contain_text('Test authenticator')
    accessible(page)
    reflows(page)
    visual(page, browser_name, width, 'credential-editor')
    page.get_by_role('button', name='Cancel changes', exact=True).click()
    expect(page.get_by_role('status')).to_have_text('Changes cancelled.')
    expect(page.get_by_role('heading', name='Credentials', exact=True)).to_be_visible()
    page.get_by_role('button', name='Administration', exact=True).click()
    expect(page.get_by_role('heading', name='Administration', exact=True)).to_be_visible()
    page.wait_for_load_state('networkidle')
    for kind in ['persons', 'groups', 'oauth2']:
        page.get_by_label('Administrative section', exact=True).select_option(kind)
        page.get_by_role('button', name='Create entry', exact=True).click()
        expect(page.locator('#admin-details')).to_be_visible()
        accessible(page)
        reflows(page)
        # List length and the pager change the form's fractional crop position.
        # Hide those only for this form-only capture, after scanning the real
        # page's accessibility/layout. Keep every form control in the image.
        visual(page, browser_name, width, 'admin-' + kind, target=page.locator('#admin-details'),
               hide=[page.locator('#admin-list'), page.locator('#admin-more')])


def test_signin_keyboard_order_focus_and_validation(page, base_url):
    page.goto(base_url + '/ui')
    page.locator('.brand').focus()
    page.keyboard.press('Tab')
    expect(page.locator('#login-form').get_by_label('Account name', exact=True)).to_be_focused()
    assert page.locator('#username').evaluate("n => getComputedStyle(n).outlineStyle") != 'none'
    page.keyboard.press('Tab')
    expect(page.get_by_role('button', name='Continue', exact=True)).to_be_focused()
    page.keyboard.press('Enter')
    expect(page.locator('#login-form').get_by_label('Account name', exact=True)).to_be_focused()
    assert page.locator('#username').evaluate('n => n.validity.valueMissing')
    page.keyboard.type('missing_' + '0' * 32)
    page.keyboard.press('Enter')
    expect(page.get_by_role('alert')).to_be_visible()
    accessible(page)


def test_account_keyboard_navigation(portal):
    page, _ = portal
    page.get_by_role('button', name='Applications', exact=True).focus()
    page.keyboard.press('Enter')
    expect(page.get_by_role('heading', name='Applications', exact=True)).to_be_visible()
    page.keyboard.press('Tab')
    expect(page.get_by_role('button', name='Profile', exact=True)).to_be_focused()
    page.keyboard.press('Enter')
    expect(page.get_by_role('heading', name='Profile', exact=True)).to_be_visible()
    page.keyboard.press('Tab')
    expect(page.get_by_role('button', name='Credentials', exact=True)).to_be_focused()
    page.keyboard.press('Enter')
    expect(page.get_by_role('heading', name='Credentials', exact=True)).to_be_visible()


@pytest.mark.parametrize('width', [320, 1280])
def test_oauth_accessibility_reflow_and_visuals(api, anonymous, oidc, browser, base_url, browser_name, width):
    from urllib.parse import urlencode
    from test_oidc import parameters
    from test_oidc_device import configure, issue

    app, _, _ = oidc
    with browser.new_context(storage_state=anonymous.storage_state(), viewport={'width': width, 'height': 900}) as context:
        page = context.new_page()
        _, params = parameters(app)
        page.goto(base_url + '/ui/oauth2?' + urlencode(params))
        expect(page.locator('#oauth-consent')).to_be_visible()
        accessible(page)
        reflows(page)
        visual(page, browser_name, width, 'oauth-consent')
        app = configure(api, app, device_flow=True)
        device = issue(anonymous, app).json()
        page.goto(device['verification_uri_complete'])
        page.get_by_role('button', name='Review request', exact=True).click()
        expect(page.locator('#oauth-device-review')).to_be_visible()
        expect(page.locator('#oauth-device-confirm-code')).to_have_text(device['user_code'])
        accessible(page)
        reflows(page)
        visual(page, browser_name, width, 'oauth-device', mask=[
            page.locator('#oauth-device-account'), page.locator('#oauth-device-code'),
            page.locator('#oauth-device-client'), page.locator('#oauth-device-confirm-code')],
            normalize=[(page.locator('#oauth-device-confirm-code'), 'ABCD-EFGH')])
