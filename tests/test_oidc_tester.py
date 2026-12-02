"""Exercise the packaged Rust relying party over real TLS, including hostile responses."""
import base64
import hashlib
import json
import os
import selectors
import ssl
import subprocess
import threading
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlencode, urlsplit

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from playwright.sync_api import expect

from test_auth import enroll
from test_groups import create_group
from test_oidc import b64, create_client, replace_members

BINARY = '/usr/local/bin/dgp-oidc-test'
CALLBACK = 'https://localhost:9443/callback'
ISSUER = 'https://localhost:9444'
SECRET = 'private-test-client-secret'
ACCESS = 'private-test-access-token'
CODE = 'private-test-authorization-code'


def configuration(tmp_path, issuer=ISSUER, client_id='tester', secret=None, **extra):
    """Keep even the disposable client secret out of argv and the main config."""
    values = dict(issuer=issuer, client_id=client_id, redirect_uri=CALLBACK,
                  tls_certificate='/run/dgp/server.crt', tls_private_key='/run/dgp/server.key',
                  ca_path='/run/dgp/ca.crt', timeout_seconds=30, **extra)
    if secret is not None:
        secret_path = tmp_path / 'secret'
        secret_path.write_text(secret + '\n')
        secret_path.chmod(0o600)
        values['client_secret_file'] = str(secret_path)
    path = tmp_path / 'tester.toml'
    path.write_text(''.join(f'{key} = {json.dumps(value)}\n' for key, value in values.items()))
    return path


@contextmanager
def running(path, *, env=None):
    process = subprocess.Popen([BINARY, '--config', str(path)], stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, text=True, env=env)
    try:
        yield process
    finally:
        if process.poll() is None:
            process.kill()
        process.communicate(timeout=10)


def authorization(process):
    with selectors.DefaultSelector() as selector:
        selector.register(process.stdout, selectors.EVENT_READ)
        assert selector.select(20), 'tester did not start its callback server'
    line = process.stdout.readline()
    if not line:
        _, errors = process.communicate(timeout=10)
        pytest.fail('tester exited before authorization: ' + errors)
    message = json.loads(line)
    assert message['redirect_uri'] == CALLBACK
    return message['authorization_url']


def result(process, success, algorithm="ES256"):
    output, errors = process.communicate(timeout=20)
    assert (process.returncode == 0) == success, (output, errors)
    for private in (SECRET, ACCESS, CODE):
        assert private not in output + errors
    if success:
        report = json.loads(output)
        assert report['verified'] and report['userinfo_verified']
        assert report['id_token_algorithm'] == algorithm
        return report
    assert not output
    return errors


@pytest.mark.parametrize('public, legacy', [(False, False), (True, False), (False, True)])
def test_oidc_tester_real_browser(api, anonymous, browser, base_url, person, tmp_path, public, legacy):
    group = create_group(api)
    replace_members(api, group, [person['uuid']])
    client = create_client(api, group, public=public)
    config = dict(client['config'], redirect_uris=[CALLBACK], legacy_crypto=legacy)
    response = api.put('/api/v1/system/oauth2/' + client['name'],
                       data={'revision': client['revision'], 'config': config})
    assert response.status == 200, response.text()
    account = enroll(api, anonymous, person)
    path = configuration(tmp_path, base_url + '/oauth2/openid/' + client['name'],
                         client['name'], client['secret'], legacy_crypto=legacy)
    with running(path) as process:
        url = authorization(process)
        params = parse_qs(urlsplit(url).query)
        assert params['code_challenge_method'] == ['S256']
        # An unrelated request must not consume the real browser ceremony.
        bad = anonymous.get(CALLBACK, params={'code': 'wrong', 'state': 'wrong'})
        assert bad.status == 400
        context = browser.new_context()
        try:
            page = context.new_page()
            page.goto(url)
            page.locator('#username').fill(person['name'])
            page.locator('#login-submit').click()
            page.locator('#login-code').fill(account['codes'].pop())
            page.locator('#login-submit').click()
            page.locator('#login-password').fill(account['password'])
            page.locator('#login-submit').click()
            expect(page.locator('#oauth-consent')).to_be_visible()
            page.locator('#oauth-approve').click()
            expect(page.locator('body')).to_contain_text('verified successfully')
            assert page.locator('body').evaluate('(node) => getComputedStyle(node).backgroundColor') == 'rgb(255, 255, 255)'
            report = result(process, True, 'RS256' if legacy else 'ES256')
            assert report['subject'] == person['uuid']
            assert report['client_id'] == client['name']
        finally:
            context.close()


class Provider:
    """An independent TLS OP using cryptography, with deliberately selectable defects."""
    def __init__(self, mode, issuer=ISSUER, bind="127.0.0.1"):
        self.mode = mode
        self.issuer, self.bind = issuer, bind
        self.subject = "independent-subject"
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.parameters = None
        self.calls = []
        self.errors = []
        self.token_entered = threading.Event()
        self.release_token = threading.Event()

    def token(self):
        now = int(time.time())
        claims = dict(iss=self.issuer, aud='tester', sub=self.subject, iat=now, auth_time=now,
                      exp=now + 120, nonce=self.parameters['nonce'][0],
                      at_hash=b64(hashlib.sha256(ACCESS.encode()).digest()[:16]),
                      c_hash=b64(hashlib.sha256(CODE.encode()).digest()[:16]))
        changes = {'nonce': ('nonce', 'different-nonce'), 'audience': ('aud', 'other-client'),
                   'issuer': ('iss', 'https://other.invalid'), 'expired': ('exp', now - 60),
                   'future': ('nbf', now + 60), 'at_hash': ('at_hash', 'wrong-hash'),
                   'c_hash': ('c_hash', 'wrong-hash')}
        if self.mode == 'stale_auth': claims['auth_time'] = now - 600
        if self.mode == 'missing_auth': claims.pop('auth_time')
        if self.mode == 'wrong_subject': claims['sub'] = 'another-person'
        if self.mode == 'remote_roles': claims.update(groups=['system_admins'], acr='mfa', amr=['pwd','otp'])
        if self.mode in changes:
            name, value = changes[self.mode]
            claims[name] = value
        head = b64(json.dumps({'alg': 'ES256', 'kid': 'key-1'}).encode())
        body = b64(json.dumps(claims).encode())
        key = ec.generate_private_key(ec.SECP256R1()) if self.mode == 'signature' else self.key
        r, s = decode_dss_signature(key.sign((head + '.' + body).encode(), ec.ECDSA(hashes.SHA256())))
        return head + '.' + body + '.' + b64(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))

    def serve(self):
        provider = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def send(self, value, status=200, location=None):
                body = json.dumps(value).encode()
                self.send_response(status)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(body)))
                if location:
                    self.send_header('Location', location)
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                provider.calls.append(self.path.split('?')[0])
                if self.path == '/.well-known/openid-configuration':
                    if provider.mode == 'redirect':
                        return self.send({}, 307, provider.issuer + '/leaked')
                    if provider.mode == 'large':
                        return self.send({'padding': 'x' * (1024 * 1024)})
                    if provider.mode == 'large_stream':
                        self.send_response(200)
                        self.send_header('Content-Type', 'application/json')
                        self.send_header('Connection', 'close')
                        self.end_headers()
                        self.close_connection = True
                        try:
                            self.wfile.write(b'x' * (1024 * 1024 + 64))
                        except (BrokenPipeError, ConnectionResetError):
                            pass
                        return
                    return self.send(dict(issuer=provider.issuer, authorization_endpoint=provider.issuer + '/authorize',
                        token_endpoint=provider.issuer + '/token', jwks_uri=provider.issuer + '/keys',
                        userinfo_endpoint=provider.issuer + '/userinfo', response_types_supported=['code'],
                        subject_types_supported=['public'], id_token_signing_alg_values_supported=['ES256'],
                        token_endpoint_auth_methods_supported=['client_secret_basic'],
                        code_challenge_methods_supported=['S256'], authorization_response_iss_parameter_supported=True))
                if self.path == '/keys':
                    public = provider.key.public_key().public_numbers()
                    return self.send({'keys': [dict(kty='EC', crv='P-256', use='sig', alg='ES256',
                        kid='key-1', x=b64(public.x.to_bytes(32, 'big')), y=b64(public.y.to_bytes(32, 'big')))]})
                if self.path.startswith('/authorize?'):
                    provider.parameters = parse_qs(urlsplit(self.path).query)
                    p = provider.parameters
                    return self.send({}, 302, p['redirect_uri'][0] + '?' + urlencode(
                        {'state': p['state'][0], 'code': CODE, 'iss': provider.issuer}))
                self.send({}, 404)

            def do_POST(self):
                provider.calls.append(self.path)
                form = parse_qs(self.rfile.read(int(self.headers.get('Content-Length', '0'))).decode())
                try:
                    if self.path == '/token':
                        assert self.headers['Authorization'] == 'Basic ' + base64.b64encode(('tester:' + SECRET).encode()).decode()
                        assert form['grant_type'] == ['authorization_code']
                        assert form['redirect_uri'] == provider.parameters['redirect_uri'] and form['code'] == [CODE]
                        assert b64(hashlib.sha256(form['code_verifier'][0].encode()).digest()) == provider.parameters['code_challenge'][0]
                        if provider.mode == 'concurrent':
                            provider.token_entered.set()
                            assert provider.release_token.wait(10)
                        if provider.mode == 'token_redirect':
                            return self.send({}, 307, provider.issuer + '/leaked')
                        return self.send(dict(access_token=ACCESS, id_token=provider.token(),
                                              token_type='Bearer', scope='openid profile'))
                    if self.path == '/userinfo':
                        assert self.headers['Authorization'] == 'Bearer ' + ACCESS
                        return self.send({'sub': 'another-person' if provider.mode == 'userinfo' else provider.subject})
                except Exception as error:
                    provider.errors.append(type(error).__name__)
                    return self.send({}, 400)
                self.send({}, 404)

        self.server = ThreadingHTTPServer((self.bind, 9444), Handler)
        self.server.daemon_threads = True
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain('/run/dgp/server.crt', '/run/dgp/server.key')
        self.server.socket = tls.wrap_socket(self.server.socket, server_side=True)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        return self

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)


@pytest.fixture
def provider(request):
    value = Provider(request.param).serve()
    yield value
    value.close()
    assert not value.errors
    assert '/leaked' not in value.calls


@pytest.mark.parametrize('provider', ['valid', 'signature', 'nonce', 'audience', 'issuer',
                                      'expired', 'future', 'at_hash', 'c_hash', 'userinfo', 'token_redirect'], indirect=True)
def test_oidc_tester_independent_signatures(provider, anonymous, tmp_path):
    path = configuration(tmp_path, secret=SECRET)
    with running(path) as process:
        url = authorization(process)
        params = parse_qs(urlsplit(url).query)
        bad = {'state': params['state'][0], 'code': CODE, 'iss': 'https://wrong.invalid'}
        assert anonymous.get(CALLBACK, params=bad).status == 400
        bad['iss'] = ISSUER
        duplicated = CALLBACK + '?' + urlencode(bad) + '&state=' + params['state'][0]
        assert anonymous.get(duplicated).status == 400
        assert anonymous.get(CALLBACK, params=bad, headers={'Host': 'app:9443'}).status == 400
        assert '/token' not in provider.calls
        response = anonymous.get(url)
        assert response.status == (200 if provider.mode == 'valid' else 400)
        assert response.headers['cache-control'] == 'no-store'
        assert response.headers['referrer-policy'] == 'no-referrer'
        assert CODE not in response.text() and ACCESS not in response.text()
        report = result(process, provider.mode == 'valid')
        if provider.mode == 'valid':
            assert report['subject'] == 'independent-subject'
        elif provider.mode == 'userinfo':
            assert 'userinfo verification failed' in report
            assert '/userinfo' in provider.calls
        elif provider.mode != 'token_redirect':
            assert 'ID token verification failed' in report
            assert '/userinfo' not in provider.calls


@pytest.mark.parametrize('provider', ['redirect', 'large', 'large_stream'], indirect=True)
def test_oidc_tester_bounded_discovery(provider, tmp_path):
    with running(configuration(tmp_path, secret=SECRET)) as process:
        assert 'provider discovery failed' in result(process, False)


@pytest.mark.parametrize('provider', ['valid'], indirect=True)
def test_oidc_tester_local_config_and_timeout(provider, tmp_path):
    assert subprocess.run([BINARY, '--help'], capture_output=True, text=True, timeout=5).returncode == 0
    path = configuration(tmp_path, secret=SECRET)
    (tmp_path / 'secret').chmod(0o644)
    with running(path) as process:
        assert 'secret files' in result(process, False)
    path = configuration(tmp_path, secret=SECRET)
    path.write_text(path.read_text().replace('ca_path = "/run/dgp/ca.crt"\n', ''))
    # The browser runner trusts the disposable CA globally. Give this negative
    # subprocess an unrelated trust anchor and an empty certificate directory.
    empty_roots = tmp_path / 'empty-roots'
    empty_roots.mkdir()
    untrusted = dict(os.environ, SSL_CERT_FILE='/run/dgp/db.crt', SSL_CERT_DIR=str(empty_roots))
    with running(path, env=untrusted) as process:
        assert 'provider discovery failed' in result(process, False)
    path = configuration(tmp_path, secret=SECRET)
    path.write_text(path.read_text().replace('timeout_seconds = 30', 'timeout_seconds = 5'))
    with running(path) as process:
        authorization(process)
        assert 'callback timed out' in result(process, False)


@pytest.mark.parametrize('provider', ['concurrent'], indirect=True)
def test_oidc_tester_consumes_callback_once(provider, anonymous, tmp_path):
    from concurrent.futures import ThreadPoolExecutor
    import urllib.request
    with running(configuration(tmp_path, secret=SECRET)) as process:
        url = authorization(process)
        location = anonymous.get(url, max_redirects=0).headers['location']
        def follow():
            with urllib.request.urlopen(location, context=ssl.create_default_context(cafile='/run/dgp/ca.crt'), timeout=15) as response:
                return response.status
        with ThreadPoolExecutor(max_workers=1) as workers:
            first = workers.submit(follow)
            try:
                assert provider.token_entered.wait(5)
                assert anonymous.get(location).status == 409
                assert provider.calls.count('/token') == 1
            finally:
                provider.release_token.set()
            assert first.result(timeout=10) == 200
        assert result(process, True)['subject'] == 'independent-subject'
