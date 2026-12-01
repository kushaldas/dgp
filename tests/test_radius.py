"""Live FreeRADIUS PAP/PEAP clients consume dedicated, revocable DGP authority."""
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from uuid import uuid4

import pytest
from test_auth import enroll, login, grant
from test_groups import create_group, replace_members
from test_services import owner, service, token as issue_token

sys.path.insert(0, '/tests/radius')
from configure import configure, write_runtime
NAS_SECRET = 'container-only-radius-nas-shared-secret-123456'


@pytest.fixture
def network(api, anonymous, owner, playwright, base_url):
    person = owner['person']
    group = create_group(api)
    assert replace_members(api, group, [person['uuid']]).status == 200
    machine = service(api, owner)
    grant(api, machine, 'idm_radius_servers')
    token = issue_token(anonymous, machine)
    current = api.get('/api/v1/system/radius').json()
    config = {'allowed_groups': [group['uuid']], 'vlan_rules': [{'group': group['uuid'], 'vlan': 317}], 'reply_attributes': {'Filter-Id': 'staff', 'Reply-Message': '%{exec:never-expand-this}'}}
    assert api.put('/api/v1/system/radius', data={'config': config, 'revision': current['revision']}).status == 200
    response = anonymous.post(f"/api/v1/persons/{person['uuid']}/radius")
    assert response.status == 201, response.text()
    reader = playwright.request.new_context(base_url=base_url, extra_http_headers={'Authorization': 'Bearer ' + token['token']})
    yield {'person': person, 'owner': owner, 'group': group, 'machine': machine, 'token': token,
           'secret': response.json()['secret'], 'reader': reader, 'config': config}
    reader.dispose()
    current = api.get('/api/v1/system/radius').json()
    assert api.put('/api/v1/system/radius', data={'config': {'allowed_groups': [], 'vlan_rules': [], 'reply_attributes': {}}, 'revision': current['revision']}).status == 200


def test_radius_secret_authority_isolation_and_live_groups(api, anonymous, network, db, playwright, base_url):
    data = network
    person = data['person']
    path = f"/api/v1/persons/{person['uuid']}/radius"
    lookup = '/api/v1/radius/accounts/' + person['name']
    assert anonymous.get(path).json()['secret'] == data['secret']
    assert api.get(path).status == 403
    assert api.get(lookup).status == 403
    assert anonymous.get(lookup).status == 403
    assert data['reader'].get(path).status == 403
    assert db.execute('SELECT material FROM radius_secret WHERE person_id=%s', (person['uuid'],)).fetchone()[0] != data['secret']
    result = data['reader'].get(lookup)
    assert result.status == 200, result.text()
    assert result.json()['control:Cleartext-Password']['value'] == [data['secret']]
    assert result.json()['reply:Tunnel-Private-Group-Id']['value'] == ['317']
    assert not result.json()['reply:Reply-Message']['do_xlat']
    assert 'no-store' in result.headers['cache-control']
    assert anonymous.get('/api/v1/auth/session', headers={'Authorization': 'Bearer ' + data['secret']}).status == 401
    assert anonymous.post('/api/v1/unix/authenticate', data={'name': person['name'], 'password': data['secret']}).status == 401
    writable = issue_token(anonymous, data['machine'], readwrite=True)
    assert data['reader'].get(lookup, headers={'Authorization': 'Bearer ' + writable['token']}).status == 403
    current = api.get(f"/api/v1/groups/{data['group']['uuid']}").json()
    assert replace_members(api, current, []).status == 200
    assert data['reader'].get(lookup).status == 403
    assert anonymous.get(path).json()['secret'] == data['secret']  # A person may still enroll a device before access is granted.
    current = api.get(f"/api/v1/groups/{data['group']['uuid']}").json()
    assert replace_members(api, current, [person['uuid']]).status == 200
    assert anonymous.delete(path).status == 204
    assert data['reader'].get(lookup).status == 404
    assert api.post(path).status == 204  # Admin reset never returns another person's secret.
    assert api.post(f"/api/v1/persons/{data['machine']['uuid']}/radius").status == 404
    assert anonymous.delete(f"/api/v1/service-accounts/{data['machine']['uuid']}/tokens/{data['token']['uuid']}").status == 204
    assert data['reader'].get(lookup).status == 401


@pytest.fixture
def radius(network, base_url, tmp_path):
    token = tmp_path / 'token'
    token.write_text(network['token']['token']); token.chmod(0o600)
    configuration = tmp_path / 'radius.toml'
    configuration.write_text(f'''uri = {json.dumps(base_url)}
token_file = {json.dumps(str(token))}
ca = "/run/dgp/ca.crt"
certificate = "/run/dgp/server.crt"
key = "/run/dgp/server.key"
client_ca = "/run/dgp/ca.crt"
[[radius_clients]]
ipaddr = "127.0.0.1"
secret = "{NAS_SECRET}"
''')
    root = tmp_path / 'runtime'
    data, secret = configure(configuration, root)
    write_runtime(data, secret, root)
    log = tmp_path / 'radius.log'
    with log.open('w') as stream:
        process = subprocess.Popen(['freeradius', '-f', '-l', 'stdout', '-d', str(root)] + (['-X'] if os.getenv('DGP_RADIUS_TEST_DEBUG') else []), stdout=stream, stderr=subprocess.STDOUT)
    try:
        for _ in range(100):
            if process.poll() is not None:
                raise AssertionError(log.read_text())
            if 'Ready to process requests' in log.read_text(): break
            time.sleep(.1)
        else: raise AssertionError(log.read_text())
        yield log
    finally:
        process.terminate()
        process.wait(timeout=10)


def pap(person, secret):
    packet = f'User-Name = "{person["name"]}"\nUser-Password = "{secret}"\nMessage-Authenticator = 0x00\n'
    result = subprocess.run(['radclient', '-x', '-r', '1', '-t', '3', '127.0.0.1:1812', 'auth', NAS_SECRET], input=packet, text=True, capture_output=True, timeout=10)
    return result


def test_radius_real_pap_vlan_and_immediate_revocation(api, anonymous, network, radius):
    result = pap(network['person'], network['secret'])
    assert result.returncode == 0 and 'Access-Accept' in result.stdout, result.stderr
    assert 'Tunnel-Private-Group-Id:0 = "317"' in result.stdout
    assert '%{exec:never-expand-this}' in result.stdout
    assert 'Access-Reject' in pap(network['person'], 'not-the-network-secret').stdout
    assert anonymous.post(f"/api/v1/persons/{network['person']['uuid']}/radius").status == 201
    assert 'Access-Reject' in pap(network['person'], network['secret']).stdout
    new = anonymous.get(f"/api/v1/persons/{network['person']['uuid']}/radius").json()['secret']
    assert 'Access-Accept' in pap(network['person'], new).stdout
    current = api.get(f"/api/v1/groups/{network['group']['uuid']}").json()
    assert replace_members(api, current, []).status == 200
    assert 'Access-Reject' in pap(network['person'], new).stdout
    assert network['secret'] not in radius.read_text() and new not in radius.read_text()


def test_radius_real_peap_mschapv2_and_server_trust(network, radius, tmp_path):
    config = tmp_path / 'eap.conf'
    config.write_text(f'''network={{
 key_mgmt=WPA-EAP
 eap=PEAP
 identity="{network['person']['name']}"
 anonymous_identity="anonymous"
 password="{network['secret']}"
 ca_cert="/run/dgp/ca.crt"
 domain_match="app"
 phase2="auth=MSCHAPV2"
}}\n''')
    result = subprocess.run(['eapol_test', '-c', str(config), '-a', '127.0.0.1', '-p', '1812', '-s', NAS_SECRET, '-t', '10'], capture_output=True, text=True, timeout=20)
    assert result.returncode == 0 and 'SUCCESS' in result.stdout, result.stdout[-3500:] + result.stderr
    config.write_text(config.read_text().replace('domain_match="app"', 'domain_match="wrong.example"'))
    result = subprocess.run(['eapol_test', '-c', str(config), '-a', '127.0.0.1', '-p', '1812', '-s', NAS_SECRET, '-t', '10'], capture_output=True, text=True, timeout=20)
    assert result.returncode != 0 and 'SUCCESS' not in result.stdout


def test_radius_cli_and_portal_secret_lifecycle(api, anonymous, network, token, base_url, tmp_path, browser):
    from test_cli import run_cli
    from playwright.sync_api import expect
    person = network['person']
    session_token = next(c['value'] for c in anonymous.storage_state()['cookies'] if c['name'] == '__Host-dgp-session')
    result = run_cli(base_url, tmp_path, 'person', 'radius', 'show-secret', person['name'], token=session_token)
    assert result['secret'] == network['secret']
    policy = tmp_path / 'policy.json'
    policy.write_text(json.dumps(network['config']))
    run_cli(base_url, tmp_path, 'system', 'radius', 'configure', str(policy), token=token)
    assert run_cli(base_url, tmp_path, 'system', 'radius', 'show', token=token)['config'] == network['config']
    context = browser.new_context(storage_state=anonymous.storage_state())
    page = context.new_page()
    page.goto(base_url + '/ui')
    page.get_by_role('button', name='Credentials', exact=True).click()
    page.get_by_role('button', name='Show network secret', exact=True).click()
    expect(page.locator('#radius-value')).to_have_text(network['secret'])
    page.get_by_role('button', name='Hide network secret', exact=True).click()
    expect(page.locator('#radius-value')).to_have_text('')
    page.get_by_role('button', name='Generate network secret', exact=True).click()
    expect(page.locator('#radius-result')).to_be_visible()
    replacement = page.locator('#radius-value').inner_text()
    assert replacement and replacement != network['secret']
    page.get_by_role('button', name='Delete network secret', exact=True).click()
    expect(page.locator('#radius-result')).to_be_hidden()
    assert anonymous.get(f"/api/v1/persons/{person['uuid']}/radius").status == 404
    context.close()


def eap_tls(cert, identity, tmp_path, capture=False):
    """Use the real supplicant; optionally inspect the actual Access-Accept VLAN TLV."""
    import socket
    import threading
    config = tmp_path / ('eap-tls-' + uuid4().hex + '.conf')
    config.write_text(f'''network={{
 key_mgmt=WPA-EAP
 eap=TLS
 identity="{identity}"
 ca_cert="/run/dgp/ca.crt"
 domain_match="app"
 client_cert="{cert['certificate']}"
 private_key="{cert['key_path']}"
}}\n''')
    accepted = []
    stop = threading.Event()
    proxy = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    proxy.bind(('127.0.0.1', 0)); proxy.settimeout(.1)
    def relay():
        client = None
        while not stop.is_set():
            try: packet, address = proxy.recvfrom(65536)
            except socket.timeout: continue
            if address == ('127.0.0.1', 1812):
                if packet[0] == 2: accepted.append(packet)
                if client: proxy.sendto(packet, client)
            else:
                client = address; proxy.sendto(packet, ('127.0.0.1', 1812))
    thread = threading.Thread(target=relay); thread.start()
    try:
        result = subprocess.run(['eapol_test', '-c', str(config), '-a', '127.0.0.1', '-p', str(proxy.getsockname()[1]), '-s', NAS_SECRET, '-t', '10'], capture_output=True, text=True, timeout=20)
    finally:
        stop.set(); thread.join(timeout=2); proxy.close()
    if capture and result.returncode == 0:
        assert accepted
        attributes = []
        for packet in accepted:
            index = 20
            while index < len(packet):
                kind, length = packet[index:index+2]
                assert length >= 2
                attributes.append((kind, packet[index+2:index+length]))
                index += length
        assert any(kind == 81 and (value[1:] if value and value[0] <= 31 else value) == b'317' for kind, value in attributes)
    return result


def test_radius_eap_tls_key_mapping_identity_and_revocation(api, network, radius, tmp_path):
    from test_certificates import certificate_files, enroll_certificate
    cert = certificate_files(tmp_path)
    mapping = enroll_certificate(api, network['person'], cert)
    result = eap_tls(cert, network['person']['uuid'], tmp_path, capture=True)
    assert result.returncode == 0 and 'SUCCESS' in result.stdout, result.stdout[-3500:] + result.stderr
    # A trusted key cannot impersonate another immutable EAP identity.
    assert eap_tls(cert, network['machine']['uuid'], tmp_path).returncode != 0
    assert api.delete(f"/api/v1/entries/{network['person']['uuid']}/certificates/{mapping['uuid']}").status == 204
    assert eap_tls(cert, network['person']['uuid'], tmp_path).returncode != 0
    untrusted = certificate_files(tmp_path, trusted=False)
    enroll_certificate(api, network['person'], untrusted)
    assert eap_tls(untrusted, network['person']['uuid'], tmp_path).returncode != 0


def test_radius_eap_tls_service_identity_needs_no_shared_password(api, network, radius, tmp_path):
    from test_certificates import certificate_files, enroll_certificate
    target = service(api, network['owner'])
    current = api.get(f"/api/v1/groups/{network['group']['uuid']}").json()
    assert replace_members(api, current, [network['person']['uuid'], target['uuid']]).status == 200
    cert = certificate_files(tmp_path)
    enroll_certificate(api, target, cert)
    result = eap_tls(cert, target['uuid'], tmp_path, capture=True)
    assert result.returncode == 0 and 'SUCCESS' in result.stdout, result.stdout[-3500:] + result.stderr
    current = api.get(f"/api/v1/groups/{network['group']['uuid']}").json()
    assert replace_members(api, current, [network['person']['uuid']]).status == 200
    assert eap_tls(cert, target['uuid'], tmp_path).returncode != 0


def test_radius_configuration_refuses_public_token_and_interpolation(tmp_path):
    from configure import literal
    for value in ['bad\nline', '%{exec:command}', '${variable}']:
        with pytest.raises(ValueError): literal(value)
    token = tmp_path / 'token'
    token.write_text('svc_' + 'x'*80); token.chmod(0o644)
    config = tmp_path / 'radius.toml'
    config.write_text(f'''uri = "https://app:8443"
token_file = "{token}"
ca = "/run/dgp/ca.crt"
certificate = "/run/dgp/server.crt"
key = "/run/dgp/server.key"
client_ca = "/run/dgp/ca.crt"
[[radius_clients]]
ipaddr = "127.0.0.1"
secret = "{NAS_SECRET}"
''')
    with pytest.raises(ValueError, match='private'): configure(config, tmp_path/'invalid')
    token.chmod(0o600)
    configure(config, tmp_path/'valid')
