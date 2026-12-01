"""Migrated primary passwords remain single factor across login, editing and sync."""
import base64
import hashlib
import hmac
import json
from pathlib import Path
from uuid import uuid4

import psycopg
import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from playwright.sync_api import expect
from test_auth import enroll, login, update, grant
from test_groups import create_group, replace_members
from test_legacy_passwords import encoded, PASSWORD
from test_sync import sync, user, send, settings
from test_sync_host import extension
from test_unix import posix
from test_ldap import Connection, BASE
from test_cli import run_cli


def import_primary(api,person,value,status=200):
    result=api.post('/api/v1/persons/'+person['uuid']+'/credentials/import-password',data={'hash':value})
    assert result.status==status,result.text()
    return result.json()


def stored(db,id):
    return db.execute('SELECT material,password_changed_at,import_fingerprint,kind FROM credential WHERE id=%s',(id,)).fetchone()


def plaintext(id,material):
    key=hmac.new(Path('/run/dgp/state-key').read_bytes(),b'dgp:credentials:v1',hashlib.sha256).digest()
    raw=base64.urlsafe_b64decode(material+'='*(-len(material)%4))
    return json.loads(AESGCM(key).decrypt(raw[:12],raw[12:],('primary-password:'+id).encode()))


def start(client,person,id,reauth=False,status=200):
    response=client.post('/api/v1/auth/start',data={'name':person['name'],'credential':id,'reauth':reauth})
    assert response.status==status,response.text()
    if status==200:assert response.json()['step']=='password'
    return response


def password_login(client,person,id,password=PASSWORD,reauth=False):
    start(client,person,id,reauth)
    response=client.post('/api/v1/auth/password',data={'password':password})
    assert response.status==200,response.text()
    return response.json()


@pytest.mark.parametrize('kind',['ssha512','argon2','nt-hex','crypt-sha256','pbkdf2-sha512'])
def test_legacy_primary_upgrade_reimport_stepup_and_replacement(api,anonymous,person,db,kind):
    value=encoded(kind);id=import_primary(api,person,value)['credential'];before=stored(db,id)
    assert before[3]=='password' and plaintext(id,before[0])=={'password':{'legacy':value}}
    start(anonymous,person,id)
    assert anonymous.post('/api/v1/auth/totp',data={'code':'000000'}).status==401
    assert anonymous.post('/api/v1/auth/password',data={'password':'wrong'}).status==401
    assert stored(db,id)==before
    assert api.post('/api/v1/persons/'+person['uuid']+'/softlock-reset').status==204
    session=password_login(anonymous,person,id);assert not session['writable']
    upgraded=stored(db,id)
    assert upgraded[1:]==before[1:] and set(plaintext(id,upgraded[0])['password'])=={'salt','hash'}
    assert password_login(anonymous,person,id,reauth=True)['writable']
    assert import_primary(api,person,value)['credential']==id
    assert stored(db,id)==upgraded and anonymous.get('/api/v1/auth/session').status==200
    # Replacement invalidates both issued sessions and an in-flight proof.
    start(anonymous,person,id)
    replacement='Changed-primary-'+uuid4().hex
    assert import_primary(api,person,encoded(kind,replacement))['credential']==id
    assert anonymous.post('/api/v1/auth/password',data={'password':replacement}).status==401
    assert anonymous.get('/api/v1/auth/session').status==401
    password_login(anonymous,person,id,replacement)


def test_legacy_primary_policy_blocks_challenges_sessions_and_preserves_mfa(api,anonymous,person,db):
    mfa=enroll(api,anonymous,person)
    id=import_primary(api,person,encoded('ssha256'))['credential']
    login(anonymous,mfa)  # Migration does not replace enrolled authenticators.
    password_login(anonymous,person,id)
    group=create_group(api)
    assert replace_members(api,group,[person['uuid']]).status==200
    group=api.get('/api/v1/groups/'+group['uuid']).json()
    start(anonymous,person,id)
    assert api.put('/api/v1/groups/'+group['uuid']+'/policy?revision='+str(group['revision']),data={'credential_type_minimum':'mfa'}).status==200
    assert anonymous.post('/api/v1/auth/password',data={'password':PASSWORD}).status==401
    assert anonymous.get('/api/v1/auth/session').status==401
    start(anonymous,person,id,status=401)
    login(anonymous,mfa)
    assert anonymous.get('/api/v1/auth/session').status==200
    assert stored(db,id)[3]=='password'


def test_legacy_primary_source_authority_upgrade_and_removal(api,anonymous,sync,db,person):
    source,worker,_=sync;entry=extension(user(),primary_password=encoded('ssha256'))
    result=send(worker,[entry]);assert result.status==200,result.text()
    target=api.get('/api/v1/persons/'+entry['data']['externalId']).json()
    id=api.get('/api/v1/persons/'+target['uuid']+'/credentials').json()[0]['uuid']
    before=stored(db,id)
    import_primary(api,target,encoded('ssha256'),403)
    with pytest.raises(psycopg.DatabaseError) as failure:
        with db.transaction():
            db.execute("SELECT set_config('dgp.verified_credential',%s,true)",(id,))
            db.execute("UPDATE credential SET import_fingerprint='wrong' WHERE id=%s",(id,))
    assert failure.value.sqlstate=='DG001'
    password_login(anonymous,target,id)
    upgraded=stored(db,id);assert upgraded[1:]==before[1:]
    assert send(worker,[entry]).status==200 and stored(db,id)==upgraded
    assert anonymous.get('/api/v1/auth/session').status==200
    settings(api,source,['primary_password'])
    entry=extension(entry,primary_password=None)
    assert send(worker,[entry]).status==200 and stored(db,id)==upgraded
    settings(api,source,[])
    assert send(worker,[entry]).status==200
    assert anonymous.get('/api/v1/auth/session').status==401
    start(anonymous,target,id,status=401)


def test_legacy_primary_local_authority_and_transactional_password_editor(api,anonymous,person,db):
    id=import_primary(api,person,encoded('nt-hex'))['credential']
    password_login(anonymous,person,id);password_login(anonymous,person,id,reauth=True)
    import_primary(anonymous,person,encoded('sha1'),403)  # Self-service cannot import weak hashes.
    edit=anonymous.post('/api/v1/persons/'+person['uuid']+'/credential-updates').json()['token']
    assert update(anonymous,edit,'/password',method='put',data={'credential':id,'password':PASSWORD}).status==400
    feedback=update(anonymous,edit,'/password-feedback',data={'purpose':'single_factor','password':'short'})
    assert feedback.status==200 and feedback.json()['minimum_length']==15
    assert update(anonymous,edit,'/recovery-codes',data={'credential':id}).status==400
    password='Hummingbird-copper-lantern-'+uuid4().hex
    assert update(anonymous,edit,'/password',method='put',data={'credential':id,'password':password}).status==200
    before=stored(db,id)
    assert update(anonymous,edit,'/label',method='put',data={'credential':id,'label':'Migrated workstation'}).status==200
    assert update(anonymous,edit,'/commit').status==200
    assert stored(db,id)[1]!=before[1] and stored(db,id)[2] is None
    assert anonymous.get('/api/v1/auth/session').status==401
    password_login(anonymous,person,id,password)
    grant(api,person,'idm_people_admins');password_login(anonymous,person,id,password,reauth=True)
    import_primary(anonymous,person,encoded('sha512'))


def test_legacy_primary_ldap_fallback_reduced_view_and_generation(api,person,db):
    posix(api,person);id=import_primary(api,person,encoded('ssha512'))['credential']
    connection=Connection()
    try:
        assert connection.bind(person['name'],PASSWORD)==49
        group=create_group(api);assert replace_members(api,group,[person['uuid']]).status==200
        group=api.get('/api/v1/groups/'+group['uuid']).json()
        assert api.put('/api/v1/groups/'+group['uuid']+'/policy?revision='+str(group['revision']),data={'allow_primary_cred_fallback':True}).status==200
        before=stored(db,id)
        assert connection.bind(person['name'],PASSWORD)==0
        assert stored(db,id)[1:]==before[1:] and set(plaintext(id,stored(db,id)[0])['password'])=={'salt','hash'}
        dn=f"name={person['name']},{BASE}"
        assert connection.compare(dn,'name',person['name'])==6
        import_primary(api,person,encoded('ssha512'))
        assert connection.compare(dn,'name',person['name'])==6
        import_primary(api,person,encoded('ssha512','Changed-'+uuid4().hex))
        assert connection.compare(dn,'name',person['name'])==49
    finally:connection.close()


def test_legacy_primary_browser_login_and_private_cli_import(api,anonymous,person,base_url,browser,tmp_path,token):
    path=tmp_path/'primary.hash';path.write_text(encoded('nt-hex')+'\n');path.chmod(0o600)
    result=run_cli(base_url,tmp_path,'person','credential','import-password',person['name'],str(path),token=token)
    assert result['kind']=='password'
    assert not run_cli(base_url,tmp_path,'login',name=person['name'],password=PASSWORD)['writable']
    assert run_cli(base_url,tmp_path,'reauth',name=person['name'],password=PASSWORD)['writable']
    context=browser.new_context();page=context.new_page();page.goto(base_url+'/ui')
    page.locator('#username').fill(person['name']);page.locator('#login-submit').click()
    expect(page.locator('#password-step')).to_be_visible();expect(page.locator('#otp-step')).to_be_hidden()
    page.locator('#login-password').fill(PASSWORD);page.locator('#login-submit').click()
    expect(page.get_by_role('button',name='Credentials',exact=True)).to_be_visible()
    assert page.locator('body').evaluate('(element)=>getComputedStyle(element).backgroundColor')=='rgb(255, 255, 255)'
    context.close()
