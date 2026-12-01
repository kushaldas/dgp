"""Source authority, native upgrades and host attributes share one SCIM transaction."""
from copy import deepcopy
import base64
import json
import os
import subprocess
from uuid import uuid4

import pytest
from test_sync import sync, user, group, send, settings, body, new_source
from test_legacy_passwords import encoded, stored, decrypted, PASSWORD
from test_sync_ldap import ldap_source

ACCOUNT='urn:dgp:params:scim:schemas:extension:1.0:Account'
GROUP='urn:dgp:params:scim:schemas:extension:1.0:Group'


def extension(entry,**attrs):
    name=ACCOUNT if entry['path'].startswith('/Users/') else GROUP
    if name not in entry['data']['schemas']:entry['data']['schemas'].append(name)
    entry['data'][name]=attrs
    return entry


def key(tmp_path,name='key'):
    path=tmp_path/name
    subprocess.run(['ssh-keygen','-q','-t','ed25519','-N','','-f',str(path)],check=True)
    return path.with_suffix('.pub').read_text().strip()


def number(db):
    db.execute("CREATE SEQUENCE IF NOT EXISTS dgp_test_host_number START 600000")
    return db.execute("SELECT nextval('dgp_test_host_number')").fetchone()[0]


def account(api,entry):
    result=api.get('/api/v1/persons/'+entry['data']['externalId'])
    assert result.status==200,result.text()
    return result.json()


def test_sync_host_import_upgrade_replay_yields_and_removal(api,anonymous,sync,db,tmp_path):
    source,worker,_=sync
    ssh=key(tmp_path)
    entry=extension(user(),posix={'gidnumber':number(db),'shell':'/bin/bash'},
                    ssh_public_keys={'source':ssh},unix_password=encoded('ssha512'))
    request=body(worker,[entry]);response=worker.post('/scim/v2/Bulk',data=request)
    assert response.status==200,response.text()
    digest=db.execute('SELECT digest FROM sync_batch WHERE id=%s',(request['batch_id'],)).fetchone()[0]
    assert digest.startswith('hmac-sha256:')
    person=account(api,entry);path='/api/v1/entries/'+person['uuid']
    assert anonymous.post('/api/v1/unix/authenticate',data={'name':person['name'],'password':PASSWORD}).status==200
    upgraded=stored(db,person);assert set(decrypted(person,upgraded[0]))=={'salt','hash'}
    assert worker.post('/scim/v2/Bulk',data=request).json()==response.json()
    assert send(worker,[entry]).status==200
    assert stored(db,person)==upgraded
    assert api.get(path+'/posix').json()['revision']==1
    assert len(api.get('/api/v1/entries/'+person['uuid']+'/ssh').json()['items'])==1
    assert api.put(path+'/unix-password',data={'password':'Strong-planet-river-'+uuid4().hex}).status==403
    settings(api,source,['unix_password','ssh_public_keys','posix'])
    local='Local-birch-watermelon-'+uuid4().hex
    assert api.put(path+'/unix-password',data={'password':local}).status==204
    before=stored(db,person)
    changed=deepcopy(entry);changed['data'][ACCOUNT]={'unix_password':None,'ssh_public_keys':{},'posix':{'gidnumber':number(db)}}
    assert send(worker,[changed]).status==200
    assert stored(db,person)==before
    assert api.get(path+'/posix').json()['gidnumber']==entry['data'][ACCOUNT]['posix']['gidnumber']
    assert len(api.get('/api/v1/entries/'+person['uuid']+'/ssh').json()['items'])==1
    settings(api,source,[])
    assert send(worker,[changed]).status==200
    assert db.execute('SELECT entry_id FROM unix_password WHERE entry_id=%s',(person['uuid'],)).fetchone() is None
    assert api.get('/api/v1/entries/'+person['uuid']+'/ssh').json()['items']==[]
    assert anonymous.post('/api/v1/unix/authenticate',data={'name':person['name'],'password':local}).status==401


def test_sync_host_atomic_validation_and_foreign_authority(api,sync,db,tmp_path,playwright,base_url):
    source,worker,_=sync;ssh=key(tmp_path)
    entry=extension(user(),posix={'gidnumber':number(db)},unix_password=encoded('nt-hex'))
    assert send(worker,[entry]).status==200
    person=account(api,entry);before=stored(db,person)
    checkpoint=worker.get('/scim/v2/SyncState').json()
    invalid=[{'unix_password':'{CLEAR}secret'}, {'posix':None}, {'posix':{'gidnumber':0}},
             {'posix':{'gidnumber':number(db),'shell':'/bin/../sh'}},
             {'ssh_public_keys':{'one':ssh,'duplicate':ssh}},
             {'ssh_public_keys':{'bad':'ssh-ed25519 invalid'}},
             {'unix_password':{'hash':encoded('sha1')}}]
    for value in invalid:
        bad=extension(deepcopy(entry),**value);fresh=user()
        rejected=send(worker,[fresh,bad]);assert rejected.status==400,rejected.text()
        assert worker.get('/scim/v2/SyncState').json()==checkpoint
        assert stored(db,person)==before
        assert api.get('/api/v1/persons/'+fresh['data']['externalId']).status==404
    team=extension(group(),unix_password=encoded('sha1'))
    assert send(worker,[team]).status==400
    # Numeric conflicts roll back metadata and checkpoint alongside credentials.
    conflict=extension(user(),posix=entry['data'][ACCOUNT]['posix'])
    assert send(worker,[conflict]).status==409
    other,foreign,_=new_source(api,playwright,base_url)
    try:assert send(foreign,[entry]).status==403
    finally:foreign.dispose()
    assert worker.get('/scim/v2/SyncState').json()==checkpoint


def test_sync_host_new_yields_are_local_and_posix_groups_are_supported(api,sync,db):
    source,worker,_=sync
    settings(api,source,['unix_password','ssh_public_keys'])
    entry=extension(user(),posix={'gidnumber':number(db)},unix_password=encoded('sha1'),ssh_public_keys={'ignored':'not a key'})
    team=extension(group([entry['data']['externalId']]),posix={'gidnumber':number(db)})
    result=send(worker,[team,entry]);assert result.status==200,result.text()
    person=account(api,entry)
    assert db.execute('SELECT entry_id FROM unix_password WHERE entry_id=%s',(person['uuid'],)).fetchone() is None
    view=api.get('/api/v1/unix/groups/'+team['data']['externalId']).json()
    assert view['members']==[person['name']]
    # Omitted fields preserve host state, including retained numeric allocations.
    entry['data'].pop(ACCOUNT)
    assert send(worker,[entry]).status==200
    assert api.get('/api/v1/entries/'+person['uuid']+'/posix').status==200


def test_sync_worker_real_legacy_password_and_posix_transfer(api,anonymous,sync,ldap_source,db,base_url,tmp_path):
    source,worker,token=sync
    uid=number(db);name='legacy_'+uuid4().hex
    password='Source-cedar-forest-'+uuid4().hex
    hashed=encoded('ssha512',password)
    dn=f'uid={name},dc=example,dc=test'
    ssh=key(tmp_path)
    if ldap_source['backend']=='389':
        ldap_source['modify']("dn: cn=schema\nchangetype: modify\nadd: attributeTypes\nattributeTypes: ( 1.3.6.1.4.1.55555.1.4 NAME 'ipaSshPubKey' EQUALITY octetStringMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.40 )\n\n")
    ldap_source['modify'](f'''dn: {dn}
objectClass: inetOrgPerson
objectClass: posixAccount
objectClass: extensibleObject
ipaSshPubKey: {ssh}
uid: {name}
cn: Migration user
sn: User
uidNumber: {uid}
gidNumber: {uid}
homeDirectory: /home/{name}
loginShell: /bin/bash
userPassword: {hashed}

''','ldapadd')
    secret=tmp_path/'sync-token';secret.write_text(token);secret.chmod(0o600)
    config=tmp_path/'host.toml'
    config.write_text(f'''[dgp]
uri={json.dumps(base_url)}
ca="/run/dgp/ca.crt"
token_file={json.dumps(str(secret))}
[source]
uri={json.dumps(ldap_source['uri'])}
ca="/run/dgp/ca.crt"
bind_dn={json.dumps('cn=Directory Manager' if ldap_source['backend']=='389' else 'cn=admin,dc=example,dc=test')}
password_file={json.dumps(str(ldap_source['password']))}
base="dc=example,dc=test"
uuid_attribute={json.dumps('nsUniqueId' if ldap_source['backend']=='389' else 'entryUUID')}
import_posix=true
unix_password_attribute="userPassword"
primary_password_attribute="userPassword"
ssh_attribute="ipaSshPubKey"
''')
    def run():
        return subprocess.run(['/usr/bin/python3','/tests/sync/dgp_sync.py',str(config)],
            env=dict(os.environ,PYTHONPATH='/tests/client:/tests/sync'),capture_output=True,text=True,timeout=90)
    result=run();assert result.returncode==0,result.stderr
    entries=worker.get('/scim/v2/SyncState').json()['entries'];assert len(entries)==1
    person=api.get('/api/v1/persons/'+entries[0]['id']).json()
    assert api.get('/api/v1/entries/'+person['uuid']+'/posix').json()['gidnumber']==uid
    assert anonymous.post('/api/v1/unix/authenticate',data={'name':name,'password':password}).status==200
    before=stored(db,person);assert set(decrypted(person,before[0]))=={'salt','hash'}
    # Explicitly map the same source hash to both scopes; no implicit copying occurs.
    credential=api.get('/api/v1/persons/'+person['uuid']+'/credentials').json()[0]['uuid']
    result=anonymous.post('/api/v1/auth/start',data={'name':name,'credential':credential})
    assert result.status==200 and result.json()['step']=='password'
    assert anonymous.post('/api/v1/auth/password',data={'password':password}).status==200
    primary_before=db.execute('SELECT material,password_changed_at,import_fingerprint FROM credential WHERE id=%s',(credential,)).fetchone()
    keys=api.get('/api/v1/entries/'+person['uuid']+'/ssh').json()['items']
    assert len(keys)==1 and keys[0]['public_key'].split()[:2]==ssh.split()[:2]
    # A changed non-secret LDAP field retransfers the same source hash without downgrade.
    ldap_source['modify'](f'dn: {dn}\nchangetype: modify\nreplace: cn\ncn: Changed name\n\n')
    result=run();assert result.returncode==0,result.stderr
    assert stored(db,person)==before
    assert db.execute('SELECT material,password_changed_at,import_fingerprint FROM credential WHERE id=%s',(credential,)).fetchone()==primary_before
    # Invalid source material rolls back metadata and checkpoint together.
    checkpoint=worker.get('/scim/v2/SyncState').json()
    if ldap_source['backend']=='openldap':
        ldap_source['modify'](f'dn: {dn}\nchangetype: modify\nreplace: userPassword\nuserPassword: unsupported-hash\n\n')
        result=run();assert result.returncode==1
        assert 'unsupported-hash' not in result.stderr+result.stdout
        assert worker.get('/scim/v2/SyncState').json()==checkpoint
        assert stored(db,person)==before
