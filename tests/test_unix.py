"""Real POSIX/SSH operations and Linux NSS/PAM clients, exclusively in containers."""

import base64
import json
import os
from pathlib import Path
import subprocess
import sys
import threading
import time
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

sys.path.insert(0, '/tests/client')
from dgp_client import ApiError
from dgp_unix import Provider, Server, Handler, request_socket
from test_auth import enroll, login, grant
from test_groups import create_group, replace_members
from test_services import owner, service

PASSWORD = 'Quartz volcano lantern orbit acorn 2026!'


def posix(api, entry, **extra):
    response = api.put(f"/api/v1/entries/{entry['uuid']}/posix", data={'revision': 0, **extra})
    assert response.status == 200, response.text()
    return response.json()


def public_key():
    return ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH).decode()


def test_unix_server_partitions_unprivileged_workers_and_reserves_root(tmp_path):
    path = tmp_path / 'admission.sock'
    with Server(str(path), Handler) as server:
        admitted = []
        for uid in range(1000, 1007):
            for _ in range(8):
                assert server.acquire_uid(uid)
                admitted.append(uid)
        assert not server.acquire_uid(2000)
        for _ in range(8):
            assert server.acquire_uid(0)
            admitted.append(0)
        assert not server.acquire_uid(0)
        for uid in admitted:
            server.release_uid(uid)
        assert server.uid_slots == {}

        for _ in range(8):
            assert server.acquire_uid(3000)
        assert not server.acquire_uid(3000)
        assert server.acquire_uid(3001)
        for _ in range(8):
            server.release_uid(3000)
        server.release_uid(3001)


def test_posix_namespace_private_groups_and_rename(api, anonymous, person, person_data):
    identity = posix(api, person)
    derived = 0x70000000 | (int(person['uuid'].replace('-', ''), 16) & 0xFFFFFF)
    assert identity['gidnumber'] == derived
    group = create_group(api)
    assert api.put(f"/api/v1/entries/{group['uuid']}/posix", data={'revision': 0, 'gidnumber': derived}).status == 409
    group_unix = posix(api, group)
    assert replace_members(api, group, [person['uuid']]).status == 200
    resolved = anonymous.get('/api/v1/unix/accounts/' + person['name']).json()
    assert resolved['home'] == '/home/' + person['uuid']
    assert resolved['groups'][0]['uuid'] == group['uuid']
    assert not {'mail', 'legal_name', 'name_history'}.intersection(resolved)
    private = anonymous.get('/api/v1/unix/groups/' + str(derived)).json()
    assert private['private'] and private['members'] == [person['name']]
    assert anonymous.get('/api/v1/unix/groups/' + group['name']).json()['members'] == [person['name']]
    renamed = 'unix_' + uuid4().hex
    assert api.put(f"/api/v1/persons/{person['uuid']}?revision=1", data=dict(person_data, name=renamed)).status == 200
    later = anonymous.get('/api/v1/unix/accounts/' + renamed).json()
    assert later['home'] == resolved['home'] and later['gidnumber'] == derived
    assert anonymous.get('/api/v1/unix/accounts/' + person['name']).status == 404
    assert api.put(f"/api/v1/entries/{person['uuid']}/posix", data={'revision': 1, 'gidnumber': 0}).status == 400
    assert api.put(f"/api/v1/entries/{person['uuid']}/posix", data={'revision': 1, 'shell': '/bin/sh\nroot'}).status == 400
    assert api.put(f"/api/v1/entries/{person['uuid']}/posix", data={'revision': 1, 'gidnumber': group_unix['gidnumber']}).status == 409


def test_posix_authority_password_isolation_and_softlock(api, anonymous, person, db):
    account = enroll(api, anonymous, person)
    login(anonymous, account)
    login(anonymous, account, reauth=True)
    path = f"/api/v1/entries/{person['uuid']}"
    assert anonymous.put(path + '/posix', data={'revision': 0}).status == 403
    posix(api, person)
    assert anonymous.put(path + '/unix-password', data={'password': 'short'}).status == 400
    assert anonymous.put(path + '/unix-password', data={'password': PASSWORD}).status == 204
    row = db.execute('SELECT material,changed_at FROM unix_password WHERE entry_id=%s', (person['uuid'],)).fetchone()
    assert PASSWORD not in row[0] and row[1]
    response = anonymous.post('/api/v1/unix/authenticate', data={'name': person['name'], 'password': PASSWORD})
    assert response.status == 200 and 'token' not in response.json() and 'set-cookie' not in response.headers
    assert anonymous.post('/api/v1/unix/authenticate', data={'name': person['name'], 'password': 'incorrect'}).status == 401
    assert anonymous.post('/api/v1/unix/authenticate', data={'name': person['name'], 'password': PASSWORD}).status == 401
    # The failing peer is held; the account-wide lock waits for repeated failures.
    assert db.execute("SELECT failures,locked_until IS NULL FROM unix_password WHERE entry_id=%s", (person['uuid'],)).fetchone() == (1, True)
    assert api.post(f"/api/v1/persons/{person['uuid']}/softlock-reset").status == 204
    assert anonymous.post('/api/v1/unix/authenticate', data={'name': person['name'], 'password': PASSWORD}).status == 200
    assert anonymous.delete(path + '/unix-password').status == 204
    assert anonymous.post('/api/v1/unix/authenticate', data={'name': person['name'], 'password': PASSWORD}).status == 401
    assert anonymous.get('/api/v1/auth/session').status == 200


def test_ssh_validation_owner_and_expiry(api, anonymous, person, person_data, owner):
    path = f"/api/v1/entries/{person['uuid']}/ssh/work"
    key = public_key()
    assert anonymous.put(path, data={'public_key': key + ' laptop@example.com'}).status == 200
    stored = api.get(f"/api/v1/entries/{person['uuid']}/ssh").json()['items']
    assert stored[0]['public_key'] == key and stored[0]['fingerprint'].startswith('SHA256:')
    for invalid in [key + '\n' + key, 'ssh-ed25519 AAAA', '-----BEGIN OPENSSH PRIVATE KEY-----', 'command="id" ' + key, key.replace('ssh-ed25519', 'ssh-rsa', 1)]:
        assert anonymous.put(path, data={'public_key': invalid}).status == 400
    machine = service(api, owner)
    assert anonymous.put(f"/api/v1/entries/{machine['uuid']}/ssh/deploy", data={'public_key': public_key()}).status == 200
    expired = dict(person_data, expires_at='2020-01-01T00:00:00Z')
    assert api.put(f"/api/v1/persons/{person['uuid']}?revision=1", data=expired).status == 200
    assert api.get('/api/v1/unix/ssh/' + person['name']).status == 404
    assert api.get(f"/api/v1/entries/{person['uuid']}/ssh").status == 200


@pytest.fixture
def host(api, person, base_url, tmp_path, db):
    # Host integration tests need distinct IDs, not random 24-bit derivation.
    # A test-only sequence also spans the separate bind-mount test process.
    db.execute('CREATE SEQUENCE IF NOT EXISTS dgp_test_host_number START 600000')
    group = create_group(api)
    posix(api, group, gidnumber=db.execute("SELECT nextval('dgp_test_host_number')").fetchone()[0])
    posix(api, person, gidnumber=db.execute("SELECT nextval('dgp_test_host_number')").fetchone()[0])
    assert replace_members(api, group, [person['uuid']]).status == 200
    assert api.put(f"/api/v1/entries/{person['uuid']}/unix-password", data={'password': PASSWORD}).status == 204
    config = {'uri': base_url, 'ca_path': '/run/dgp/ca.crt', 'cache_path': str(tmp_path / 'cache'), 'cache_timeout': 0, 'offline_timeout': 300, 'provider': {'pam_allowed_login_groups': [group['name']]}}
    provider = Provider(config)
    path = '/tmp/dgp-unixd.sock'
    with Server(path, Handler) as server:
        server.provider = provider
        os.chmod(path, 0o666)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        yield provider, config, group
        server.shutdown()
        worker.join(timeout=5)
    os.unlink(path)


def test_encrypted_cache_offline_limits_live_denial_and_group_revocation(api, person, host, monkeypatch):
    provider, config, group = host
    assert provider.authenticate(person['name'], PASSWORD)
    cached = provider.lookup('accounts', person['name'])
    assert provider.lookup('accounts', str(cached['gidnumber']))['uuid'] == person['uuid']
    cache_bytes = (Path(config['cache_path']) / 'cache.sqlite').read_bytes()
    assert PASSWORD.encode() not in cache_bytes and b'/bin/sh' not in cache_bytes
    real = provider.client.request
    def offline(*args, **kwargs):
        raise ApiError('offline')
    monkeypatch.setattr(provider.client, 'request', offline)
    assert provider.authenticate(person['name'], PASSWORD)
    assert provider.lookup('accounts', person['name'])['uuid'] == person['uuid']
    assert not provider.authenticate(person['name'], 'bad password')
    assert not provider.authenticate(person['name'], PASSWORD)
    monkeypatch.setattr(provider.client, 'request', real)
    assert provider.authenticate(person['name'], PASSWORD)
    current = api.get('/api/v1/groups/' + group['uuid']).json()
    assert replace_members(api, current, []).status == 200
    assert not provider.authenticate(person['name'], PASSWORD)
    monkeypatch.setattr(provider.client, 'request', offline)
    assert not provider.authenticate(person['name'], PASSWORD)
    assert provider.dispatch({'command': 'authorize', 'name': person['name']}, 0) is False
    with pytest.raises(ApiError):
        provider.dispatch({'command': 'authenticate', 'name': person['name'], 'password': PASSWORD}, 65534)


def test_real_glibc_nss_and_pam(api, person, host):
    provider, config, group = host
    nss_path = Path('/etc/nsswitch.conf')
    original = nss_path.read_text()
    import re
    updated = re.sub(r'^(passwd|group):.*$', r'\1: dgp files', original, flags=re.MULTILINE)
    nss_path.write_text(updated)
    pam = Path('/etc/pam.d/dgp-test')
    pam.write_text('auth required pam_dgp.so\naccount required pam_dgp.so\nsession required pam_mkhomedir.so skel=/etc/skel umask=0077\n')
    try:
        result = subprocess.run(['getent', 'passwd', person['name']], text=True, capture_output=True)
        assert result.returncode == 0, result.stderr
        fields = result.stdout.strip().split(':')
        assert fields[0] == person['name'] and fields[2] == fields[3] and fields[5].endswith(person['uuid'])
        resolved_group = subprocess.run(['getent', 'group', group['name']], text=True, capture_output=True, check=True).stdout
        assert person['name'] in resolved_group
        ids = subprocess.run(['id', '-G', person['name']], text=True, capture_output=True, check=True).stdout.split()
        assert str(provider.lookup('groups', group['name'])['gidnumber']) in ids
        assert person['name'] in subprocess.run(['getent', '-s', 'dgp', 'passwd'], text=True, capture_output=True, check=True).stdout
        # Local system identities take precedence and preserve their distinct UID/GID.
        assert subprocess.run(['getent', 'passwd', 'root'], text=True, capture_output=True, check=True).stdout.startswith('root:x:0:0:')
        result = subprocess.run(['pamtester', 'dgp-test', person['name'], 'authenticate', 'acct_mgmt', 'open_session'], input=PASSWORD + '\n', text=True, capture_output=True)
        assert result.returncode == 0, result.stdout + result.stderr
        home = Path('/home') / person['uuid']
        assert home.is_dir() and home.stat().st_uid == int(fields[2])
        import shutil
        shutil.rmtree(home)
        result = subprocess.run(['pamtester', 'dgp-test', person['name'], 'authenticate'], input='wrong\n', text=True, capture_output=True)
        assert result.returncode != 0
    finally:
        nss_path.write_text(original)
        pam.unlink()


def test_authorized_keys_direct_and_cached(api, person, host, tmp_path):
    provider, config, group = host
    key = public_key()
    path = f"/api/v1/entries/{person['uuid']}/ssh/laptop"
    assert api.put(path, data={'public_key': key}).status == 200
    config_path = tmp_path / 'unixd.toml'
    config_path.write_text(f'uri = "{config["uri"]}"\nca_path = "/run/dgp/ca.crt"\nsocket_path = "/tmp/dgp-unixd.sock"\n')
    command = [sys.executable, '-c', 'from dgp_unix import authorized_keys_main; raise SystemExit(authorized_keys_main())', '--config', str(config_path)]
    env = dict(os.environ, PYTHONPATH='/tests/client')
    for flags in [[], ['--direct']]:
        result = subprocess.run(command + flags + [person['name']], env=env, text=True, capture_output=True)
        assert result.returncode == 0 and result.stdout.strip() == key, result.stderr
    assert api.delete(path).status == 204
    assert request_socket('/tmp/dgp-unixd.sock', {'command': 'ssh', 'name': person['name']}) == []


def test_real_openssh_fetches_keys_and_rejects_revocation(api, person, host, tmp_path):
    """An actual sshd uses the installed NSS/PAM modules and AuthorizedKeysCommand."""
    provider, config, group = host
    import re
    import socket
    import shutil
    root = Path('/opt/dgp-ssh-integration')
    root.mkdir(mode=0o755)
    key = root / 'client'
    host_key = root / 'host'
    for path in [key, host_key]:
        subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(path)], check=True)
    key_path = f"/api/v1/entries/{person['uuid']}/ssh/real-client"
    assert api.put(key_path, data={'public_key': key.with_suffix('.pub').read_text()}).status == 200
    config_path = root / 'unixd.toml'
    config_path.write_text(f'uri = "{config["uri"]}"\nca_path = "/run/dgp/ca.crt"\nsocket_path = "/tmp/dgp-unixd.sock"\n')
    helper = root / 'authorized-keys'
    helper.write_text(f'#!{sys.executable}\nimport sys\nsys.path.insert(0,"/tests/client")\nfrom dgp_unix import authorized_keys_main\nsys.argv[1:1]=["--config","{config_path}"]\nraise SystemExit(authorized_keys_main())\n')
    helper.chmod(0o755)
    nss_path = Path('/etc/nsswitch.conf')
    nss_original = nss_path.read_text()
    pam_path = Path('/etc/pam.d/sshd')
    pam_original = pam_path.read_text()
    log = (root / 'sshd.log').open('w+')
    process = None
    try:
        nss_path.write_text(re.sub(r'^(passwd|group):.*$', r'\1: dgp files', nss_original, flags=re.MULTILINE))
        pam_path.write_text('account required pam_dgp.so\nsession required pam_permit.so\n')
        Path('/run/sshd').mkdir(exist_ok=True)
        sshd_config = root / 'sshd_config'
        sshd_config.write_text(f'''Port 2222
ListenAddress 127.0.0.1
HostKey {host_key}
PidFile {root}/sshd.pid
UsePAM yes
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
AuthorizedKeysFile none
AuthorizedKeysCommand {helper} %u
AuthorizedKeysCommandUser nobody
StrictModes yes
LogLevel VERBOSE
''')
        process = subprocess.Popen(['/usr/sbin/sshd', '-D', '-e', '-f', str(sshd_config)], stdout=log, stderr=log)
        for _ in range(50):
            if process.poll() is not None:
                raise AssertionError((root / 'sshd.log').read_text())
            try:
                with socket.create_connection(('127.0.0.1', 2222), timeout=0.1):
                    break
            except OSError:
                time.sleep(0.1)
        known_hosts = root / 'known_hosts'
        known_hosts.write_text('[127.0.0.1]:2222 ' + host_key.with_suffix('.pub').read_text())
        command = ['ssh', '-F', '/dev/null', '-i', str(key), '-p', '2222', '-o', 'IdentitiesOnly=yes', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes', '-o', f'UserKnownHostsFile={known_hosts}', person['name'] + '@127.0.0.1', 'id -u']
        result = subprocess.run(command, capture_output=True, text=True, timeout=20)
        assert result.returncode == 0, result.stderr + (root / 'sshd.log').read_text()
        assert result.stdout.strip() == str(provider.lookup('accounts', person['name'])['gidnumber'])
        assert api.delete(key_path).status == 204
        assert subprocess.run(command, capture_output=True, text=True, timeout=20).returncode != 0
    finally:
        if process:
            process.terminate()
            process.wait(timeout=10)
        log.close()
        nss_path.write_text(nss_original)
        pam_path.write_text(pam_original)
        shutil.rmtree(root)


def test_structured_cli_posix_and_ssh(api, person, base_url, token, tmp_path):
    from test_cli import run_cli
    created = run_cli(base_url, tmp_path, 'person', 'posix', 'set', person['name'], '--shell', '/bin/bash', token=token)
    assert created['shell'] == '/bin/bash'
    shown = run_cli(base_url, tmp_path, 'person', 'posix', 'show', person['name'], token=token)
    assert shown['gidnumber'] == created['gidnumber']
    key_file = tmp_path / 'host.pub'
    key_file.write_text(public_key())
    added = run_cli(base_url, tmp_path, 'person', 'ssh', 'add-publickey', person['name'], 'host', str(key_file), token=token)
    assert added['label'] == 'host'
    assert len(run_cli(base_url, tmp_path, 'person', 'ssh', 'list-publickeys', person['name'], token=token)['items']) == 1
    run_cli(base_url, tmp_path, 'person', 'ssh', 'delete-publickey', person['name'], 'host', token=token)


def test_staged_host_credentials_cancel_commit_and_policy_recheck(api, anonymous, person, db):
    from test_auth import invitation, update
    account = enroll(api, anonymous, person)
    posix(api, person)
    key = public_key()
    reset = invitation(api, person)
    edit = anonymous.post('/api/v1/credential-updates', data={'reset_token': reset}).json()['token']
    status = update(anonymous, edit, '', method='get').json()
    assert status['existing'] and status['posix']
    assert update(anonymous, edit, '/ssh', method='put', data={'label': 'laptop', 'public_key': key}).status == 200
    assert update(anonymous, edit, '/unix-password', method='put', data={'password': PASSWORD}).status == 200
    assert api.get(f"/api/v1/entries/{person['uuid']}/ssh").json()['items'] == []
    assert anonymous.post('/api/v1/unix/authenticate', data={'name': person['name'], 'password': PASSWORD}).status == 401
    assert update(anonymous, edit, '', method='delete').status == 204
    assert db.execute('SELECT count(*) FROM unix_password WHERE entry_id=%s', (person['uuid'],)).fetchone()[0] == 0
    edit = anonymous.post('/api/v1/credential-updates', data={'reset_token': reset}).json()['token']
    assert update(anonymous, edit, '/ssh', method='put', data={'label': 'laptop', 'public_key': key}).status == 200
    assert update(anonymous, edit, '/unix-password', method='put', data={'password': PASSWORD}).status == 200
    policy_group = create_group(api)
    assert replace_members(api, policy_group, [person['uuid']]).status == 200
    policy_url = '/api/v1/groups/' + policy_group['uuid'] + '/policy'
    assert api.put(policy_url + '?revision=2', data={'password_minimum_length': 64}).status == 200
    assert update(anonymous, edit, '/commit').status == 400
    assert api.get(f"/api/v1/entries/{person['uuid']}/ssh").json()['items'] == []
    assert api.delete(policy_url + '?revision=3').status == 200
    assert update(anonymous, edit, '/commit').status == 200
    assert api.get(f"/api/v1/entries/{person['uuid']}/ssh").json()['items'][0]['public_key'] == key
    assert anonymous.post('/api/v1/unix/authenticate', data={'name': person['name'], 'password': PASSWORD}).status == 200
    # The web credential still works; machine enrollment never replaces it.
    login(anonymous, account)


def test_portal_stages_ssh_and_machine_password(api, anonymous, person, page, base_url):
    from test_auth import invitation
    from playwright.sync_api import expect
    enroll(api, anonymous, person)
    posix(api, person)
    reset = invitation(api, person)
    page.goto(base_url + '/ui/reset#token=' + reset)
    expect(page.get_by_role('heading', name='Manage your credentials', exact=True)).to_be_visible()
    page.get_by_label('Key label', exact=True).fill('Work laptop')
    page.get_by_label('SSH public key', exact=True).fill(public_key())
    page.get_by_role('button', name='Stage SSH key', exact=True).click()
    expect(page.get_by_text('Set SSH key Work laptop', exact=True)).to_be_visible()
    page.get_by_label('New machine password', exact=True).fill(PASSWORD)
    page.get_by_role('button', name='Stage machine password', exact=True).click()
    expect(page.get_by_text('Set machine password', exact=True)).to_be_visible()
    page.get_by_role('button', name='Commit changes', exact=True).click()
    expect(page.get_by_role('heading', name='A place for your identities.', exact=True)).to_be_visible()
    assert api.get(f"/api/v1/entries/{person['uuid']}/ssh").json()['items'][0]['label'] == 'Work laptop'
    assert anonymous.post('/api/v1/unix/authenticate', data={'name': person['name'], 'password': PASSWORD}).status == 200
