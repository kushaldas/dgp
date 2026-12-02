"""Independent signed WebAuthn proofs exercise current manufacturer/model policy."""
import base64
import hashlib
import json
import os
from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid4
from urllib.parse import urlsplit

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from test_auth import invitation, update, enroll, login
from test_groups import create_group, replace_members
from test_cli import run_cli

ORIGIN = os.environ['DGP_TEST_URL']
RP_ID = urlsplit(ORIGIN).hostname.encode()


def b64(value):
    return base64.urlsafe_b64encode(value).decode().rstrip('=')


def unb64(value):
    return base64.urlsafe_b64decode(value + '=' * (-len(value) % 4))


def cbor(value):
    """Encode only the RFC 8949 primitive forms used by our independent fixture."""
    def header(major, size):
        if size < 24: return bytes([major * 32 + size])
        if size < 256: return bytes([major * 32 + 24, size])
        return bytes([major * 32 + 25]) + size.to_bytes(2, 'big')
    if isinstance(value, int): return header(0, value) if value >= 0 else header(1, -1-value)
    if isinstance(value, bytes): return header(2, len(value)) + value
    if isinstance(value, str):
        raw = value.encode(); return header(3, len(raw)) + raw
    if isinstance(value, list): return header(4, len(value)) + b''.join(map(cbor, value))
    if isinstance(value, dict): return header(5, len(value)) + b''.join(cbor(k)+cbor(v) for k,v in value.items())
    raise TypeError(type(value))


class Authenticator:
    """Generate a manufacturer CA, packed attestation leaf and separate user key."""
    def __init__(self):
        self.model = uuid4()
        self.root_key = ec.generate_private_key(ec.SECP256R1())
        self.attest_key = ec.generate_private_key(ec.SECP256R1())
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.id = uuid4().bytes + uuid4().bytes
        self.counter = 0
        root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'DGP test manufacturer '+str(uuid4()))])
        leaf_name = x509.Name([x509.NameAttribute(NameOID.COUNTRY_NAME, 'SE'), x509.NameAttribute(NameOID.ORGANIZATION_NAME, 'DGP test manufacturer'), x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, 'Authenticator Attestation'), x509.NameAttribute(NameOID.COMMON_NAME, 'DGP test authenticator')])
        def certificate(subject, public, ca):
            return x509.CertificateBuilder().subject_name(subject).issuer_name(root_name).public_key(public).serial_number(x509.random_serial_number()).not_valid_before(datetime.now(timezone.utc)-timedelta(days=1)).not_valid_after(datetime.now(timezone.utc)+timedelta(days=30)).add_extension(x509.BasicConstraints(ca=ca, path_length=None),critical=True).add_extension(x509.KeyUsage(digital_signature=True,content_commitment=False,key_encipherment=False,data_encipherment=False,key_agreement=False,key_cert_sign=ca,crl_sign=ca,encipher_only=False,decipher_only=False),critical=True).sign(self.root_key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)
        self.root = certificate(root_name, self.root_key.public_key(), True)
        self.leaf = certificate(leaf_name, self.attest_key.public_key(), False)

    def trust(self, model=None):
        return {'cas': {b64(hashlib.sha256(self.root).digest()): {'ca':b64(self.root), 'aaguids':{str(model or self.model):{'en':'Container test model','localised':{}}},'blanket_allow':False}}}

    def registration(self, options, *, uv=True, origin=ORIGIN):
        client=json.dumps({'type':'webauthn.create','challenge':options['publicKey']['challenge'],'origin':origin}).encode()
        point=self.key.public_key().public_numbers()
        cose=cbor({1:2,3:-7,-1:1,-2:point.x.to_bytes(32,'big'),-3:point.y.to_bytes(32,'big')})
        auth=hashlib.sha256(RP_ID).digest()+bytes([0x45 if uv else 0x41])+bytes(4)+self.model.bytes+len(self.id).to_bytes(2,'big')+self.id+cose
        signature=self.attest_key.sign(auth+hashlib.sha256(client).digest(),ec.ECDSA(hashes.SHA256()))
        attestation=cbor({'fmt':'packed','authData':auth,'attStmt':{'alg':-7,'sig':signature,'x5c':[self.leaf]}})
        return {'id':b64(self.id),'rawId':b64(self.id),'type':'public-key','response':{'attestationObject':b64(attestation),'clientDataJSON':b64(client),'transports':['usb']},'extensions':{}}

    def assertion(self, options):
        self.counter += 1
        client=json.dumps({'type':'webauthn.get','challenge':options['publicKey']['challenge'],'origin':ORIGIN}).encode()
        auth=hashlib.sha256(RP_ID).digest()+bytes([5])+self.counter.to_bytes(4,'big')
        signature=self.key.sign(auth+hashlib.sha256(client).digest(),ec.ECDSA(hashes.SHA256()))
        return {'id':b64(self.id),'rawId':b64(self.id),'type':'public-key','response':{'authenticatorData':b64(auth),'clientDataJSON':b64(client),'signature':b64(signature),'userHandle':None},'extensions':{}}


def profile(api, hardware):
    response=api.post('/api/v1/system/attestation',data={'name':'test_'+uuid4().hex,'trust':hardware.trust()})
    assert response.status==201,response.text()
    return response.json()


def policy(api, person, **values):
    group=create_group(api)
    response=api.put('/api/v1/groups/'+group['uuid']+'/policy?revision=1',data=values)
    assert response.status==200,response.text()
    response=replace_members(api,response.json(),[person['uuid']])
    assert response.status==200,response.text()
    return response.json()


def edit(api, client, person):
    response=client.post('/api/v1/credential-updates',data={'reset_token':invitation(api,person)})
    assert response.status==201,response.text()
    return response.json()['token']


def stage(client, token, hardware):
    response=update(client,token,'/passkey/start',data={'label':'Approved hardware','attested':True})
    assert response.status==200,response.text()
    assert response.json()['publicKey']['attestation']=='direct'
    result=update(client,token,'/passkey/finish',data=hardware.registration(response.json()))
    assert result.status==200,result.text()
    return result.json()['uuid']


def authenticate(client,person,credential,hardware,reauth=False):
    response=client.post('/api/v1/auth/start',data={'name':person['name'],'credential':credential,'reauth':reauth})
    assert response.status==200,response.text()
    proof=hardware.assertion(response.json()['challenge'])
    result=client.post('/api/v1/auth/passkey',data=proof)
    assert result.status==200,result.text()
    return result.json(),proof


def test_attestation_signed_enrollment_login_stepup_model_withdrawal(api,anonymous,person,db):
    hardware=Authenticator(); trusted=profile(api,hardware)
    policy(api,person,credential_type_minimum='attested_passkey',webauthn_attestation_ca_list=[trusted['name']])
    token=edit(api,anonymous,person)
    status=update(anonymous,token,method='get').json()
    assert status['attestation_required'] and status['attestation_available']
    credential=stage(anonymous,token,hardware)
    assert update(anonymous,token,'/commit').status==200
    session,proof=authenticate(anonymous,person,credential,hardware)
    assert not session['writable']
    assert anonymous.post('/api/v1/auth/passkey',data=proof).status==401
    assert authenticate(anonymous,person,credential,hardware,True)[0]['writable']
    assert anonymous.get('/api/v1/auth/session').status==200
    # Keep exactly the same trusted CA: only model permission changes.
    response=api.put('/api/v1/system/attestation/'+trusted['name'],data={'revision':1,'trust':hardware.trust(uuid4())})
    assert response.status==200,response.text()
    assert anonymous.get('/api/v1/auth/session').status==401
    assert anonymous.post('/api/v1/auth/start',data={'name':person['name']}).status==401
    assert db.execute('SELECT kind FROM credential WHERE id=%s',(credential,)).fetchone()[0]=='attested_passkey'
    assert db.execute('SELECT count(*) FROM attestation_event WHERE profile_id=%s',(trusted['uuid'],)).fetchone()[0]==2


@pytest.mark.parametrize('bad_proof',['model','ca','uv','origin'])
def test_attestation_rejects_bad_proofs_and_consumes_challenge(api,anonymous,person,bad_proof):
    hardware=Authenticator(); trusted=profile(api,hardware)
    policy(api,person,webauthn_attestation_ca_list=[trusted['name']])
    token=edit(api,anonymous,person)
    challenge=update(anonymous,token,'/passkey/start',data={'label':'Hardware'});assert challenge.status==200
    if bad_proof=='model': hardware.model=uuid4()
    if bad_proof=='ca': hardware=Authenticator()
    proof=hardware.registration(challenge.json(),uv=bad_proof!='uv',origin='https://evil.example' if bad_proof=='origin' else ORIGIN)
    assert update(anonymous,token,'/passkey/finish',data=proof).status==401
    assert update(anonymous,token,'/passkey/finish',data=proof).status==400
    assert update(anonymous,token,method='get').json()['add']==[]


def test_attestation_commit_rechecks_models_and_empty_intersection(api,anonymous,person):
    hardware=Authenticator(); trusted=profile(api,hardware); token=edit(api,anonymous,person)
    stage(anonymous,token,hardware)
    policy(api,person,webauthn_attestation_ca_list=[trusted['name']])
    other=profile(api,Authenticator())
    policy(api,person,webauthn_attestation_ca_list=[other['name']])
    assert update(anonymous,token,'/commit').status==400
    state=update(anonymous,token,method='get').json()
    assert state['attestation_required'] and not state['attestation_available']
    assert update(anonymous,token,'/passkey/start',data={'label':'Hardware'}).status==400
    assert api.get('/api/v1/persons/'+person['uuid']+'/credentials').json()==[]


def test_attestation_management_authority_validation_cas_cli(api,anonymous,person,base_url,token,tmp_path):
    hardware=Authenticator(); trust=hardware.trust(); path=tmp_path/'trust.json';path.write_text(json.dumps(trust))
    name='cli_'+uuid4().hex
    created=run_cli(base_url,tmp_path,'system','attestation','create',name,str(path),token=token)
    got=run_cli(base_url,tmp_path,'system','attestation','get',name,token=token)
    assert got==created
    assert any(p['name']==name for p in run_cli(base_url,tmp_path,'system','attestation','list',token=token))
    account=enroll(api,anonymous,person);login(anonymous,account);login(anonymous,account,True)
    assert anonymous.get('/api/v1/system/attestation').status==403
    assert anonymous.put('/api/v1/system/attestation/'+name,data={'revision':1,'trust':trust}).status==403
    result=run_cli(base_url,tmp_path,'system','attestation','update',name,str(path),'--revision','1',token=token)
    assert result['revision']==2
    assert api.delete('/api/v1/system/attestation/'+name+'?revision=1').status==409
    run_cli(base_url,tmp_path,'system','attestation','delete',name,'--revision','2',token=token)
    assert api.get('/api/v1/system/attestation/'+name).status==404
    bad=hardware.trust();item=next(iter(bad['cas'].values()));bad['cas']={b64(bytes(32)):item}
    assert api.post('/api/v1/system/attestation',data={'name':'bad_'+uuid4().hex,'trust':bad}).status==400
    item['aaguids']={}
    assert api.post('/api/v1/system/attestation',data={'name':'bad_'+uuid4().hex,'trust':hardware.trust() | {'cas':{b64(hashlib.sha256(hardware.root).digest()):item}}}).status==400


@pytest.mark.only_browser("chromium")
def test_attestation_policy_invalidates_ordinary_session_and_guides_browser(api,anonymous,person,page,base_url):
    from playwright.sync_api import expect
    devtools=page.context.new_cdp_session(page)
    devtools.send('WebAuthn.enable')
    devtools.send('WebAuthn.addVirtualAuthenticator',{'options':{'protocol':'ctap2','transport':'internal','hasResidentKey':True,'hasUserVerification':True,'isUserVerified':True,'automaticPresenceSimulation':True}})
    page.goto(base_url+'/ui/reset#token='+invitation(api,person))
    page.get_by_label('Passkey label',exact=True).fill('Ordinary passkey')
    page.get_by_role('button',name='Enroll passkey',exact=True).click()
    expect(page.get_by_text('Add Ordinary passkey',exact=True)).to_be_visible()
    page.get_by_role('button',name='Commit changes',exact=True).click()
    expect(page.get_by_role('heading',name='A place for your identities.')).to_be_visible()
    page.get_by_label('Account name',exact=True).first.fill(person['name'])
    page.get_by_role('button',name='Continue',exact=True).first.click()
    expect(page.get_by_role('heading',name='Profile',exact=True)).to_be_visible()
    assert page.request.get(base_url+'/api/v1/auth/session').status==200
    hardware=Authenticator();trusted=profile(api,hardware)
    # Manufacturer restriction applies independently of credential strength minimum.
    policy(api,person,webauthn_attestation_ca_list=[trusted['name']])
    assert page.request.get(base_url+'/api/v1/auth/session').status==401
    assert anonymous.post('/api/v1/auth/start',data={'name':person['name']}).status==401
    page.goto(base_url+'/ui/reset#token='+invitation(api,person))
    expect(page.get_by_label('Approved hardware passkey',exact=True)).to_be_checked()
    expect(page.get_by_label('Approved hardware passkey',exact=True)).to_be_disabled()
    expect(page.get_by_text('Your account requires an approved hardware authenticator.',exact=True)).to_be_visible()


def test_attestation_commit_rechecks_same_ca_model_withdrawal(api,anonymous,person):
    hardware=Authenticator();trusted=profile(api,hardware)
    policy(api,person,webauthn_attestation_ca_list=[trusted['name']])
    token=edit(api,anonymous,person);stage(anonymous,token,hardware)
    assert api.put('/api/v1/system/attestation/'+trusted['name'],data={'revision':1,'trust':hardware.trust(uuid4())}).status==200
    assert update(anonymous,token,'/commit').status==400
    assert api.get('/api/v1/persons/'+person['uuid']+'/credentials').json()==[]


def test_attestation_withdrawal_invalidates_oauth_source_session(api,anonymous,person):
    from test_oidc import create_client, authorize, exchange, info, inspect, refresh
    hardware=Authenticator();trusted=profile(api,hardware)
    token=edit(api,anonymous,person);credential=stage(anonymous,token,hardware)
    assert update(anonymous,token,'/commit').status==200
    authenticate(anonymous,person,credential,hardware)
    group=create_group(api);assert replace_members(api,group,[person['uuid']]).status==200
    app=create_client(api,group)
    code,verifier,_=authorize(anonymous,app)
    response=exchange(anonymous,app,code,verifier);assert response.status==200,response.text()
    tokens=response.json()
    assert info(anonymous,app,tokens['access_token']).status==200
    assert api.delete('/api/v1/system/attestation/'+trusted['name']+'?revision=1').status==204
    assert info(anonymous,app,tokens['access_token']).status==401
    assert not inspect(anonymous,app,tokens['access_token'])['active']
    assert refresh(anonymous,app,tokens['refresh_token']).status==400


def test_attestation_empty_list_does_not_disable_permitted_mfa(api,anonymous,person):
    policy(api,person,credential_type_minimum='mfa',webauthn_attestation_ca_list=[])
    account=enroll(api,anonymous,person)
    assert login(anonymous,account)['token']
    assert anonymous.get('/api/v1/auth/session').status==200
    token=edit(api,anonymous,person)
    assert update(anonymous,token,'/passkey/start',data={'label':'Ordinary'}).status==400
