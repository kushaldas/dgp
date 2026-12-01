"""Exercise the packaged worker against an actual TLS OpenLDAP syncprov source."""
import json
import os
from pathlib import Path
import subprocess
import time
from uuid import uuid4
import pytest
from test_sync import sync, settings, person_input


@pytest.fixture(params=['openldap','389'])
def ldap_source(tmp_path,request):
    if request.param == '389':
        yield from source_389(tmp_path)
        return
    root=tmp_path/'ldap';root.mkdir();(root/'db').mkdir()
    password=root/'password';password.write_text('Source-only-'+uuid4().hex);password.chmod(0o600)
    config=root/'slapd.conf'
    config.write_text(f'''include /etc/ldap/schema/core.schema
include /etc/ldap/schema/cosine.schema
include /etc/ldap/schema/inetorgperson.schema
include /etc/ldap/schema/nis.schema
attributetype ( 1.3.6.1.4.1.55555.1.4 NAME 'ipaSshPubKey' EQUALITY octetStringMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.40 )
pidfile {root}/slapd.pid
argsfile {root}/slapd.args
modulepath /usr/lib/ldap
moduleload back_mdb
moduleload syncprov
TLSCertificateFile /run/dgp/server.crt
TLSCertificateKeyFile /run/dgp/server.key
TLSCACertificateFile /run/dgp/ca.crt
database mdb
maxsize 10485760
suffix "dc=example,dc=test"
rootdn "cn=admin,dc=example,dc=test"
rootpw {password.read_text()}
directory {root}/db
index objectClass eq
index entryUUID eq
index entryCSN eq
overlay syncprov
syncprov-checkpoint 100 10
syncprov-sessionlog 100
''')
    uri='ldaps://127.0.0.1:1636'
    env=dict(os.environ,LDAPTLS_CACERT='/run/dgp/ca.crt',LDAPTLS_REQCERT='demand')
    options=['-x','-H',uri,'-D','cn=admin,dc=example,dc=test','-y',str(password)]
    with (root/'log').open('w') as stream:
        process=subprocess.Popen(['/usr/sbin/slapd','-f',str(config),'-h',uri,'-d','0'],stdout=stream,stderr=subprocess.STDOUT)
    try:
        for _ in range(100):
            result=subprocess.run(['ldapwhoami',*options],env=env,capture_output=True)
            if result.returncode==0:break
            if process.poll() is not None:raise AssertionError((root/'log').read_text())
            time.sleep(.1)
        else:raise AssertionError('TLS source did not become ready')
        def modify(ldif,command='ldapmodify'):
            result=subprocess.run([command,*options],input=ldif,text=True,env=env,capture_output=True,timeout=10)
            assert result.returncode==0,result.stderr
        modify('''dn: dc=example,dc=test
objectClass: domain
dc: example

''','ldapadd')
        yield {'uri':uri,'password':password,'modify':modify,'root':root,'backend':'openldap'}
    finally:process.terminate();process.wait(timeout=10)


def source_389(tmp_path):
    """Use 389's actual content-sync/retro-changelog plugins and NSS TLS stack."""
    root=tmp_path/'389';root.mkdir()
    name='dgp'+uuid4().hex[:12]
    password=root/'password';password.write_text('Source-only-'+uuid4().hex);password.chmod(0o600)
    config=root/'instance.inf'
    config.write_text(f"""[general]
config_version = 2
full_machine_name = localhost
strict_host_checking = False
start = False
[slapd]
instance_name = {name}
root_password = {password.read_text()}
port = 16389
secure_port = 16636
self_sign_cert = False
[backend-userroot]
suffix = dc=example,dc=test
create_suffix_entry = True
""")
    created=subprocess.run(['dscreate','from-file',str(config)],capture_output=True,text=True,timeout=60)
    assert created.returncode==0,created.stdout+created.stderr
    certdir=Path('/etc/dirsrv/slapd-'+name)
    bundle=root/'server.p12'
    for command in [
        ['openssl','pkcs12','-export','-in','/run/dgp/server.crt','-inkey','/run/dgp/server.key','-certfile','/run/dgp/ca.crt','-name','Server-Cert','-out',str(bundle),'-passout','file:'+str(password)],
        ['pk12util','-i',str(bundle),'-d','sql:'+str(certdir),'-k',str(certdir/'pwdfile.txt'),'-w',str(password)],
        ['certutil','-A','-n','DGP CA','-t','CT,,','-a','-i','/run/dgp/ca.crt','-d','sql:'+str(certdir),'-f',str(certdir/'pwdfile.txt')],
    ]:
        result=subprocess.run(command,capture_output=True,text=True,timeout=15)
        assert result.returncode==0,result.stderr
    path=certdir/'dse.ldif'
    entries=path.read_text().split('\n\n')
    for index,entry in enumerate(entries):
        first=entry.splitlines()[0].lower() if entry else ''
        if first=='dn: cn=config':
            lines=[line for line in entry.splitlines() if not line.lower().startswith('nsslapd-security:')]
            entries[index]='\n'.join(lines+['nsslapd-security: on'])
        elif first in ('dn: cn=content synchronization,cn=plugins,cn=config','dn: cn=retro changelog plugin,cn=plugins,cn=config'):
            entries[index]=entry.replace('nsslapd-pluginEnabled: off','nsslapd-pluginEnabled: on')
            if first.startswith('dn: cn=retro changelog'):
                entries[index]+='\nnsslapd-attribute: nsuniqueid:targetUniqueId'
    path.write_text('\n\n'.join(entries))
    result=subprocess.run(['dsctl',name,'start'],capture_output=True,text=True,timeout=45)
    assert result.returncode==0,result.stdout+result.stderr
    uri='ldaps://127.0.0.1:16636'
    env=dict(os.environ,LDAPTLS_CACERT='/run/dgp/ca.crt',LDAPTLS_REQCERT='demand')
    options=['-x','-H',uri,'-D','cn=Directory Manager','-y',str(password)]
    def modify(ldif,command='ldapmodify'):
        result=subprocess.run([command,*options],input=ldif,text=True,env=env,capture_output=True,timeout=10)
        assert result.returncode==0,result.stderr
    try:
        result=subprocess.run(['ldapwhoami',*options],env=env,capture_output=True,text=True,timeout=10)
        assert result.returncode==0,result.stderr
        yield {'uri':uri,'password':password,'modify':modify,'root':root,'backend':'389'}
    finally:subprocess.run(['dsctl',name,'stop'],capture_output=True,timeout=45)


def test_sync_worker_real_incremental_tls_ldap_and_rollback(api,sync,ldap_source,base_url,tmp_path):
    source,client,token=sync
    suffix=uuid4().hex[:12]
    ldap_source['modify'](f'''dn: cn=Alice Source,dc=example,dc=test
objectClass: inetOrgPerson
uid: alice_{suffix}
cn: Alice Source
sn: Source
mail: alice@example.test

dn: cn=network_{suffix},dc=example,dc=test
objectClass: groupOfNames
cn: network_{suffix}
member: cn=Alice Source,dc=example,dc=test

''','ldapadd')
    secret=tmp_path/'sync-token';secret.write_text(token);secret.chmod(0o600)
    config=tmp_path/'worker.toml'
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
''')
    def run():
        return subprocess.run(['/usr/bin/python3','-c','import json,sys,tomllib; from dgp_sync import synchronize; print(json.dumps(synchronize(tomllib.load(open(sys.argv[1], \"rb\")))))',str(config)],env=dict(os.environ,PYTHONPATH='/tests/client:/tests/sync'),capture_output=True,text=True,timeout=75)
    original=config.read_text()
    # Fail against an unrelated trust anchor before any source state is committed.
    sections=original.split('[source]')
    config.write_text(sections[0]+'[source]'+sections[1].replace('ca="/run/dgp/ca.crt"','ca="/run/dgp/db.crt"'))
    assert run().returncode!=0
    assert client.get('/scim/v2/SyncState').json()['state'] is None
    config.write_text(original)
    result=run();assert result.returncode==0,result.stderr
    assert json.loads(result.stdout)['operations']==2
    checkpoint=client.get('/scim/v2/SyncState').json()
    person=next(e for e in checkpoint['entries'] if e['kind']=='person')
    group=next(e for e in checkpoint['entries'] if e['kind']=='group')
    id=person['id']
    assert api.get('/api/v1/groups/'+group['id']+'/members').json()['items'][0]['uuid']==id
    # RFC 4533 allows a provider to refresh unchanged entries instead of emitting
    # only present UUIDs; either representation must preserve identity.
    unchanged=run();assert unchanged.returncode==0,unchanged.stderr
    assert json.loads(unchanged.stdout)['operations']==0
    settings(api,source,['display_name'])
    p,data=person_input(api,id,display_name='Local name')
    assert api.put(f'/api/v1/persons/{id}?revision={p["revision"]}',data=data).status==200
    before=client.get('/scim/v2/SyncState').json()
    ldap_source['modify'](f'''dn: cn=Alice Source,dc=example,dc=test
changetype: modify
replace: uid
uid: bad/name

''')
    failed=run();assert failed.returncode==1
    assert client.get('/scim/v2/SyncState').json()==before
    ldap_source['modify'](f'''dn: cn=Alice Source,dc=example,dc=test
changetype: modify
replace: uid
uid: alice_renamed_{suffix}

''')
    result=run();assert result.returncode==0,result.stderr
    p=api.get('/api/v1/persons/'+id).json()
    assert p['name']=='alice_renamed_'+suffix and p['display_name']=='Local name'
    if ldap_source['backend']=='389':
        for locked,status in [('TRUE','expired'),('FALSE','active')]:
            ldap_source['modify'](f'''dn: cn=Alice Source,dc=example,dc=test
changetype: modify
replace: nsAccountLock
nsAccountLock: {locked}

''')
            result=run();assert result.returncode==0,result.stderr
            assert api.get('/api/v1/persons/'+id).json()['status']==status
    assert api.post('/api/v1/system/sync/'+source['uuid']+'/force-refresh').status==200
    assert run().returncode==0
    assert api.get('/api/v1/persons/'+id).json()['display_name']=='Local name'
    ldap_source['modify'](f'''dn: cn=network_{suffix},dc=example,dc=test
changetype: delete

dn: cn=Alice Source,dc=example,dc=test
changetype: delete

''')
    result=run();assert result.returncode==0,result.stderr
    assert api.get('/api/v1/persons/'+id).status==404
    assert api.get('/api/v1/groups/'+group['id']).status==404
    assert all(e['deleted'] for e in client.get('/scim/v2/SyncState').json()['entries'])
