"""Independent legacy hash generators, real authentication and source-owned upgrades."""
import base64
import ctypes
import ctypes.util
import hashlib
import hmac
import json
from pathlib import Path
import subprocess
from uuid import uuid4

import psycopg
import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from test_auth import enroll, login, grant, builtin
from test_cli import run_cli
from test_groups import replace_members
from test_ldap import ldap, Connection, BASE, DOMAIN
from test_sync import sync, user, send, settings
from test_unix import posix
from test_services import owner, service

PASSWORD='password'  # A migration hash is not a request to create this weak password.
SALT=b'legacy-salt-12345'
KINDS=['sha1','ssha1','sha256','ssha256','sha512','ssha512',
       'pbkdf2-sha1','pbkdf2-sha256','pbkdf2-sha512','django',
       'passlib-sha1','passlib-sha256','passlib-sha512','argon2','ldap-argon2',
       'nt-hex','nt-base64','crypt-md5','ldap-crypt-md5','crypt-sha256','crypt-sha512','ldap-crypt-sha512']


def b64(value):return base64.b64encode(value).decode()


def encoded(kind,password=PASSWORD):
    """Use hashlib, OpenSSL and libargon2, independently of Rust's verifier crates."""
    if kind.startswith(('sha','ssha')):
        salted=kind.startswith('ssha');algorithm=kind[1:] if salted else kind
        value=hashlib.new(algorithm,password.encode()+(SALT if salted else b'')).digest()
        prefix=kind.upper().replace('SHA1','SHA')
        return '{'+prefix+'}'+b64(value+(SALT if salted else b''))
    if kind.startswith(('pbkdf2-','passlib-')) or kind=='django':
        algorithm='sha256' if kind=='django' else kind.split('-',1)[1]
        key=hashlib.pbkdf2_hmac(algorithm,password.encode(),SALT,1200)
        if kind=='django':return 'pbkdf2_sha256$1200$'+SALT.decode()+'$'+b64(key)
        if kind.startswith('passlib'):
            prefix='pbkdf2' if algorithm=='sha1' else 'pbkdf2-'+algorithm
            return '$'+prefix+'$1200$'+b64(SALT).rstrip('=').replace('+','.')+'$'+b64(key).rstrip('=').replace('+','.')
        prefix='PBKDF2' if algorithm=='sha1' else 'PBKDF2-'+algorithm.upper()
        return '{'+prefix+'}1200$'+b64(SALT)+'$'+b64(key)
    if kind in ('argon2','ldap-argon2'):
        lib=ctypes.CDLL(ctypes.util.find_library('argon2'))
        lib.argon2id_hash_encoded.argtypes=[ctypes.c_uint32,ctypes.c_uint32,ctypes.c_uint32,ctypes.c_void_p,ctypes.c_size_t,ctypes.c_void_p,ctypes.c_size_t,ctypes.c_size_t,ctypes.c_void_p,ctypes.c_size_t]
        result=ctypes.create_string_buffer(256);raw=password.encode()
        assert lib.argon2id_hash_encoded(2,8192,1,raw,len(raw),SALT,len(SALT),32,result,len(result))==0
        return ('{ARGON2}' if kind=='ldap-argon2' else '')+result.value.decode()
    if kind.startswith('nt-'):
        value=subprocess.run(['openssl','dgst','-md4','-provider','legacy','-binary'],input=password.encode('utf-16le'),capture_output=True,check=True).stdout
        return 'sambaNTPassword: '+value.hex().upper() if kind=='nt-hex' else 'ipaNTHash: '+base64.urlsafe_b64encode(value).decode().rstrip('=')
    algorithm=kind.rsplit('-',1)[1]
    flag={'md5':'-1','sha256':'-5','sha512':'-6'}[algorithm]
    value=subprocess.run(['openssl','passwd',flag,'-salt','testsalt','-stdin'],input=password+'\n',text=True,capture_output=True,check=True).stdout.strip()
    return ('{CRYPT}' if kind.startswith('ldap-') else '')+value


def imported(api,person,value,status=204):
    response=api.post('/api/v1/entries/'+person['uuid']+'/unix-password/import',data={'hash':value})
    assert response.status==status,response.text()
    return response


def stored(db,person):
    return db.execute('SELECT material,changed_at,import_fingerprint FROM unix_password WHERE entry_id=%s',(person['uuid'],)).fetchone()


def decrypted(person,material):
    """Inspect encrypted test storage with the isolated instance key, never log it."""
    key=hmac.new(Path('/run/dgp/state-key').read_bytes(),b'dgp:credentials:v1',hashlib.sha256).digest()
    raw=base64.urlsafe_b64decode(material+'='*(-len(material)%4))
    return json.loads(AESGCM(key).decrypt(raw[:12],raw[12:],('unix-password:'+person['uuid']).encode()))


@pytest.mark.parametrize('kind',KINDS)
def test_legacy_password_import_authentication_and_native_upgrade(api,anonymous,person,db,kind):
    posix(api,person);value=encoded(kind)
    imported(api,person,value)
    initial=stored(db,person)
    assert value not in initial[0] and value not in initial[2]
    assert decrypted(person,initial[0])=={'legacy':value}
    # Failed proof must neither upgrade material nor erase the imported identity.
    assert anonymous.post('/api/v1/unix/authenticate',data={'name':person['name'],'password':'incorrect'}).status==401
    assert stored(db,person)==initial
    assert api.post('/api/v1/persons/'+person['uuid']+'/softlock-reset').status==204
    result=anonymous.post('/api/v1/unix/authenticate',data={'name':person['name'],'password':PASSWORD})
    assert result.status==200,result.text()
    assert 'token' not in result.json() and 'set-cookie' not in result.headers
    upgraded=stored(db,person)
    assert upgraded[0]!=initial[0] and upgraded[1:]==initial[1:]
    assert set(decrypted(person,upgraded[0]))=={'salt','hash'}
    assert anonymous.post('/api/v1/unix/authenticate',data={'name':person['uuid'],'password':PASSWORD}).status==200
    assert stored(db,person)==upgraded
    imported(api,person,value)
    assert stored(db,person)==upgraded  # Repeated source material never downgrades.
    assert api.put('/api/v1/entries/'+person['uuid']+'/unix-password',data={'password':PASSWORD}).status==400


def test_legacy_password_ldap_upgrade_preserves_age_and_invalidates_changed_password(api,person,db):
    posix(api,person);value=encoded('ssha256');imported(api,person,value);initial=stored(db,person)
    connection=Connection()
    try:
        assert connection.bind(person['name'],PASSWORD)==0
        upgraded=stored(db,person)
        assert set(decrypted(person,upgraded[0]))=={'salt','hash'} and upgraded[1:]==initial[1:]
        dn=f"name={person['name']},{BASE}"
        assert connection.compare(dn,'name',person['name'])==6
        imported(api,person,value)
        assert connection.compare(dn,'name',person['name'])==6
        replacement='Replacement-legacy-'+uuid4().hex
        imported(api,person,encoded('ssha256',replacement))
        assert stored(db,person)[1]!=initial[1]
        assert connection.compare(dn,'name',person['name'])==49
        assert ldap('ldapwhoami',dn=person['name'],password=replacement).strip()==f"u: {person['name']}@{DOMAIN}"
        strong='Iridescent-planet-copper-lantern-'+uuid4().hex
        assert api.put('/api/v1/entries/'+person['uuid']+'/unix-password',data={'password':strong}).status==204
        assert stored(db,person)[2] is None
    finally:connection.close()


def test_legacy_password_import_requires_current_elevated_unix_administrator(api,anonymous,person,person_data):
    account=enroll(api,anonymous,person);grant(api,person,'idm_unix_admins');login(anonymous,account)
    target=api.post('/api/v1/persons',data={**person_data,'name':'legacy_'+uuid4().hex}).json();posix(api,target)
    value=encoded('ssha512')
    imported(anonymous,target,value,403)
    login(anonymous,account,reauth=True);imported(anonymous,target,value)
    group=builtin(api,'idm_unix_admins');members=api.get('/api/v1/groups/'+group['uuid']+'/members',params={'limit':100}).json()['items']
    assert replace_members(api,group,[m['uuid'] for m in members if m['uuid']!=person['uuid']]).status==200
    imported(anonymous,target,value,403)
    posix(api,person)
    imported(anonymous,person,value,403)  # Ordinary self-service cannot bypass strength.


def test_legacy_password_source_owned_upgrade_is_proof_scoped(api,anonymous,sync,db,person):
    source,worker,_=sync;entry=user();assert send(worker,[entry]).status==200
    target=api.get('/api/v1/persons/'+entry['data']['externalId']).json()
    settings(api,source,['posix','unix_password']);posix(api,target)
    value=encoded('ssha256');imported(api,target,value)
    settings(api,source,['posix'])
    imported(api,target,value,403)  # Even matching material rechecks source ownership.
    with pytest.raises(psycopg.DatabaseError) as failure:
        with db.transaction():
            db.execute("SELECT set_config('dgp.verified_unix_password',%s,true)",(person['uuid'],))
            db.execute("UPDATE unix_password SET material='denied' WHERE entry_id=%s",(target['uuid'],))
    assert failure.value.sqlstate=='DG001'
    with pytest.raises(psycopg.DatabaseError) as failure:
        with db.transaction():
            db.execute("SELECT set_config('dgp.verified_unix_password',%s,true)",(target['uuid'],))
            db.execute('UPDATE unix_password SET changed_at=now() WHERE entry_id=%s',(target['uuid'],))
    assert failure.value.sqlstate=='DG001'
    initial=stored(db,target)
    response=anonymous.post('/api/v1/unix/authenticate',data={'name':target['name'],'password':PASSWORD})
    assert response.status==200,response.text()
    upgraded=stored(db,target)
    assert upgraded[1:]==initial[1:] and set(decrypted(target,upgraded[0]))=={'salt','hash'}
    assert str(db.execute('SELECT source_id FROM sync_entry WHERE entry_id=%s',(target['uuid'],)).fetchone()[0])==source['uuid']


def test_legacy_password_rejects_unbounded_malformed_and_nonportable_material(api,person,db):
    value=encoded('argon2');imported(api,person,value,400)  # Must enable POSIX first.
    posix(api,person);imported(api,person,value);initial=stored(db,person)
    invalid=['plaintext-secret','{CLEAR}plaintext-secret','{TPM_ARGON2ID}missing-original-hardware',
             '{SHA}'+b64(b'short'),'{SSHA}'+b64(bytes(20)),
             '{SSHA512}'+b64(bytes(129)), 'sambaNTPassword: '+'z'*32,
             value.replace('m=8192','m=131073'),value.replace('t=2','t=99'),value.replace('p=1','p=0'),
             value.replace('m=8192','m=8192,m=8192'),value.replace('v=19','v=99'),
             value.replace('m=8192,t=2','m=131072,t=8'),
             '{PBKDF2-SHA256}2000001$'+b64(SALT)+'$'+b64(bytes(32)),
             '{PBKDF2-SHA1}1000000$'+b64(SALT)+'$'+b64(bytes(64)),
             '{PBKDF2-SHA256}0$'+b64(SALT)+'$'+b64(bytes(32)),
             '{PBKDF2-SHA256}1000$'+b64(bytes(65))+'$'+b64(bytes(32)),
             '$6$rounds=200001$testsalt$'+'A'*86,'$1$toolongsalt$'+'A'*22,
             '{SHA}'+b64(bytes(20))+'\n', 'x'*4097]
    for item in invalid:
        response=imported(api,person,item,400)
        assert item not in response.text()
        assert stored(db,person)==initial


def test_legacy_password_cli_reads_private_file_and_unicode_nt_hash(api,anonymous,person,db,base_url,tmp_path,token):
    posix(api,person);password='Tulp-åäö-\U0001f331-'+uuid4().hex
    path=tmp_path/'legacy.hash';path.write_text(encoded('nt-hex',password)+'\n');path.chmod(0o600)
    assert run_cli(base_url,tmp_path,'person','posix','import-password',person['name'],str(path),token=token) is None
    assert anonymous.post('/api/v1/unix/authenticate',data={'name':person['name'],'password':password}).status==200
    assert set(decrypted(person,stored(db,person)[0]))=={'salt','hash'}
    path.write_text('x'*5000)
    run_cli(base_url,tmp_path,'person','posix','import-password',person['name'],str(path),token=token,expected=1)


def test_legacy_password_service_account_import_keeps_machine_scope(api,anonymous,owner,db):
    machine=service(api,owner);posix(api,machine)
    value=encoded('pbkdf2-sha512')
    imported(anonymous,machine,value,403)
    imported(api,machine,value)
    response=anonymous.post('/api/v1/unix/authenticate',data={'name':machine['name'],'password':PASSWORD})
    assert response.status==200 and response.json()['uuid']==machine['uuid']
    assert set(decrypted(machine,stored(db,machine)[0]))=={'salt','hash'}
    assert anonymous.post('/api/v1/auth/start',data={'name':machine['name']}).status==401
