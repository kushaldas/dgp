"""Independent X.509 issuance tests runtime-verified, read-only client identity."""
import datetime as dt
import hashlib
import http.client
import json
from pathlib import Path
import ssl
from uuid import uuid4

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from test_auth import grant


def certificate_files(tmp_path, key=None, subject='Client device', trusted=True, expired=False, lifetime_seconds=None):
    """Use the test CA only inside the container; subjects deliberately do not identify accounts."""
    key = key or rsa.generate_private_key(public_exponent=65537, key_size=2048)
    if trusted:
        ca = x509.load_pem_x509_certificate(Path('/run/dgp/ca.crt').read_bytes())
        issuer_key = serialization.load_pem_private_key(Path('/run/dgp-ca/ca.key').read_bytes(), password=None)
        issuer = ca.subject
    else:
        issuer_key = key
        issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Untrusted issuer')])
    now = dt.datetime.now(dt.UTC)
    cert = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)]))
            .issuer_name(issuer).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now-dt.timedelta(days=2)).not_valid_after(now+(dt.timedelta(seconds=lifetime_seconds) if lifetime_seconds else dt.timedelta(days=-1 if expired else 2)))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=True,
                                        data_encipherment=False, key_agreement=False, key_cert_sign=False,
                                        crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
            .sign(issuer_key, hashes.SHA256()))
    tag = uuid4().hex
    cert_path = tmp_path / (tag+'.crt')
    key_path = tmp_path / (tag+'.key')
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    key_path.chmod(0o600)
    spki = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return {'certificate':cert_path,'key_path':key_path,'key':key,'fingerprint':hashlib.sha256(spki).hexdigest()}


def enroll_certificate(api, person, cert):
    response = api.post(f"/api/v1/entries/{person['uuid']}/certificates", data={'label':'Client device','certificate_pem':cert['certificate'].read_text()})
    assert response.status == 201, response.text()
    return response.json()


def connection(cert):
    context = ssl.create_default_context(cafile='/run/dgp/ca.crt')
    context.load_cert_chain(cert['certificate'], cert['key_path'])
    return http.client.HTTPSConnection('app', 8443, context=context, timeout=5)


def request(client, path='/api/v1/auth/session', method='GET', data=None, headers=None):
    client.request(method, path, body=None if data is None else json.dumps(data),
                   headers={'Content-Type':'application/json', **(headers or {})})
    response = client.getresponse()
    body = response.read()
    return response.status, json.loads(body) if body else None


def test_certificate_key_binding_readonly_and_live_revocation(api, anonymous, person, person_data, tmp_path):
    cert = certificate_files(tmp_path)
    client = connection(cert)
    try:
        assert request(client)[0] == 401  # Trusted TLS is not directory enrollment.
        enrolled = enroll_certificate(api, person, cert)
        assert enrolled['spki_sha256'] == cert['fingerprint']
        status, body = request(client)
        assert status == 200 and body['person'] == person['uuid'] and not body['writable'] and body['session'] is None
        grant(api, person, 'idm_people_admins')
        assert request(client)[1]['roles']
        assert request(client, '/api/v1/persons', 'POST', dict(person_data, name='blocked_'+uuid4().hex))[0] == 403
        assert request(client, headers={'Authorization':'Bearer invalid'})[0] == 401
        assert anonymous.get('/api/v1/auth/session', headers={'X-Client-Cert':cert['certificate'].read_text().replace('\n',' ')}).status == 401
        assert api.delete(f"/api/v1/entries/{person['uuid']}/certificates/{enrolled['uuid']}").status == 204
        assert request(client)[0] == 401  # Same TLS connection, newly revoked mapping.
    finally: client.close()


def test_certificate_admins_cannot_bind_keys_to_privileged_accounts(api, anonymous, person, person_data, tmp_path):
    from test_auth import enroll, login
    operator = enroll(api, anonymous, person)
    grant(api, person, 'idm_client_certificate_admins')
    login(anonymous, operator)
    login(anonymous, operator, reauth=True)
    privileged = api.post('/api/v1/persons', data=dict(person_data, name='privileged_' + uuid4().hex)).json()
    ordinary = api.post('/api/v1/persons', data=dict(person_data, name='ordinary_' + uuid4().hex)).json()
    grant(api, privileged, 'idm_people_admins')
    cert = certificate_files(tmp_path)
    response = anonymous.post(f"/api/v1/entries/{privileged['uuid']}/certificates", data={'label':'Client device','certificate_pem':cert['certificate'].read_text()})
    assert response.status == 403
    assert api.get(f"/api/v1/entries/{privileged['uuid']}/certificates").json()['items'] == []
    enroll_certificate(anonymous, ordinary, cert)
    # Binding one's own key grants nothing new.
    enroll_certificate(anonymous, person, certificate_files(tmp_path))


def test_certificate_renewal_uses_public_key_not_subject_or_serial(api, person, tmp_path):
    cert = certificate_files(tmp_path, subject='Old subject')
    enrolled = enroll_certificate(api, person, cert)
    renewed = certificate_files(tmp_path, key=cert['key'], subject='Completely different subject')
    other = certificate_files(tmp_path, subject='Old subject')
    for certificate, expected in [(renewed,200),(other,401)]:
        client = connection(certificate)
        try: assert request(client)[0] == expected
        finally: client.close()
    assert api.post(f"/api/v1/entries/{person['uuid']}/certificates", data={'label':'Duplicate','certificate_pem':renewed['certificate'].read_text()}).status == 409
    expired = certificate_files(tmp_path, expired=True)
    assert api.post(f"/api/v1/entries/{person['uuid']}/certificates", data={'label':'Expired','certificate_pem':expired['certificate'].read_text()}).status == 400
    untrusted = certificate_files(tmp_path, trusted=False)
    enroll_certificate(api, person, untrusted)  # Enrollment never adds a trusted CA.
    client = connection(untrusted)
    try:
        with pytest.raises((ssl.SSLError, ConnectionError, http.client.RemoteDisconnected)):
            request(client)
    finally: client.close()


def test_certificate_cli_and_stricter_account_policy(api, person, token, base_url, tmp_path):
    from test_cli import run_cli
    from test_groups import create_group, replace_members
    cert = certificate_files(tmp_path)
    command = lambda *args: run_cli(base_url,tmp_path,'person','certificate',*args,token=token)
    enrolled = command('create',person['name'],str(cert['certificate']),'Laptop')
    assert command('status',person['name'])['items'][0]['uuid'] == enrolled['uuid']
    group = create_group(api)
    group = api.put(f"/api/v1/groups/{group['uuid']}/policy?revision={group['revision']}", data={'credential_type_minimum':'passkey'}).json()
    assert replace_members(api,group,[person['uuid']]).status == 200
    client = connection(cert)
    try: assert request(client)[0] == 401
    finally: client.close()
    command('delete',person['name'],enrolled['uuid'])


def test_certificate_expiry_on_existing_tls_connection(api, person, tmp_path):
    import time
    cert = certificate_files(tmp_path, lifetime_seconds=5)
    enroll_certificate(api, person, cert)
    client = connection(cert)
    try:
        assert request(client)[0] == 200
        # Keep the connection active past expiry instead of hitting the server's
        # idle keep-alive timeout and accidentally testing a new TLS handshake.
        socket = client.sock
        deadline = time.monotonic() + 7
        while time.monotonic() < deadline:
            time.sleep(0.25)
            status = request(client)[0]
            assert client.sock is socket
            if status == 401:
                break
            assert status == 200
        else:
            pytest.fail('Expired certificate retained HTTP authority')
    finally: client.close()
