"""Emergency identities use ordinary authentication and transaction-time guards."""
import hashlib
import json
from uuid import UUID, uuid4

import psycopg
import pytest
from test_auth import builtin, enroll, grant, login
from test_groups import replace_members
from test_declarative import declarations, reload
from test_sync import sync, user, send


def identity(name):
    return str(UUID(hashlib.md5(('dgp:person:'+name).encode()).hexdigest()))


def account(api,name):
    response=api.get('/api/v1/persons/'+identity(name))
    assert response.status==200,response.text()
    return response.json()


@pytest.fixture
def emergency_sessions(api,playwright,base_url,db):
    """Use actual enrollment; revoke our credentials afterward without reseeding."""
    contexts=[];accounts=[]
    initial_bootstrap=db.execute('SELECT bootstrap_enabled FROM domain_security').fetchone()[0]
    try:
        for name in ('admin','idm_admin'):
            context=playwright.request.new_context(base_url=base_url);contexts.append(context)
            enrolled=enroll(api,context,account(api,name));accounts.append(enrolled)
        yield contexts,accounts
    finally:
        # Bootstrap retirement is tested against the real shared application;
        # restoring this test-only flag lets the remaining acceptance suite run.
        db.execute('UPDATE domain_security SET bootstrap_enabled=%s',(initial_bootstrap,))
        for enrolled in accounts:
            db.execute('UPDATE credential SET revoked_at=now() WHERE id=%s',(enrolled['credential'],))
            db.execute('UPDATE user_session SET revoked_at=now() WHERE credential_id=%s',(enrolled['credential'],))
        for context in contexts:context.dispose()


def test_builtin_administrators_have_fixed_identity_but_no_default_credential(api,anonymous,db,person):
    assert not person['builtin']
    for name,role in [('admin','system_admins'),('idm_admin','idm_admins')]:
        value=account(api,name)
        assert value['builtin'] and value['uuid']==identity(name) and value['status']=='active'
        assert db.execute('SELECT count(*) FROM credential WHERE person_id=%s AND revoked_at IS NULL',(value['uuid'],)).fetchone()[0]==0
        members=api.get('/api/v1/groups/'+builtin(api,role)['uuid']+'/members').json()['items']
        assert value['uuid'] in [item['uuid'] for item in members]
        start=anonymous.post('/api/v1/auth/start',data={'name':name})
        assert start.status in (200,401)
        if start.status==200: assert not start.json().get('credentials')
        assert api.post('/api/v1/persons',data={'name':name,'display_name':'Impersonation'}).status==400
        assert api.patch('/api/v1/persons/'+person['uuid']+'?revision=1',data={'name':name}).status==400
    # Without usable credentials in both roles, provisioning remains available.
    # Other suite modules may already have enrolled named admins; evaluate the
    # actual gate predicate before asserting this fresh-install control.
    enrolled=db.execute("SELECT count(*) FROM person p WHERE EXISTS(SELECT 1 FROM credential c WHERE c.person_id=p.id AND c.revoked_at IS NULL) AND EXISTS(SELECT 1 FROM dgp_memberof(p.id) m JOIN directory_group g ON g.id=m.id WHERE g.name='system_admins')").fetchone()[0]
    if not enrolled: assert api.post('/api/v1/bootstrap/complete').status==400


def test_builtin_administrators_real_enrollment_separation_and_bootstrap_retirement(api,anonymous,emergency_sessions,person_data):
    (platform,people),(platform_account,people_account)=emergency_sessions
    login(platform,platform_account);login(people,people_account)
    settings=platform.get('/api/v1/system/domain').json()
    body={key:settings[key] for key in ('display_name','allow_easter_eggs','hmac_name_feature','revision')}
    assert platform.put('/api/v1/system/domain',data=body).status==403
    assert people.post('/api/v1/persons',data=person_data).status==403
    assert login(platform,platform_account,reauth=True)['writable']
    assert login(people,people_account,reauth=True)['writable']
    assert platform.put('/api/v1/system/domain',data=body).status==200
    assert people.get('/api/v1/system/domain').status==403
    assert people.put('/api/v1/system/domain',data=body).status==403
    assert platform.post('/api/v1/persons',data=person_data).status==403
    assert people.post('/api/v1/persons',data=person_data).status==201
    assert platform.post('/api/v1/persons/'+identity('idm_admin')+'/credential-reset',data={'ttl':600}).status==403
    # The people silo cannot take over the platform emergency account either.
    assert people.post('/api/v1/persons/'+identity('admin')+'/credential-reset',data={'ttl':600}).status==403
    provisioning=api.post('/api/v1/persons',data=dict(person_data,name='provisioned_'+person_data['name'])).json()
    leftover=api.post('/api/v1/persons/'+provisioning['uuid']+'/credential-reset',data={'ttl':600}).json()['token']
    assert people.post('/api/v1/bootstrap/complete').status==403
    assert platform.post('/api/v1/bootstrap/complete').status==204
    # Unused provisioning invitations do not survive bootstrap retirement.
    assert anonymous.post('/api/v1/credential-updates',data={'reset_token':leftover}).status==401
    assert api.get('/api/v1/persons').status==401
    assert people.get('/api/v1/persons').status==200
    assert platform.get('/api/v1/system/domain').status==200


def test_builtin_administrators_identity_guard_and_normal_metadata(api,db):
    value=account(api,'admin');path='/api/v1/persons/'+value['uuid']
    try:
        changed=api.patch(path+'?revision='+str(value['revision']),data={'display_name':'Emergency platform operator'})
        assert changed.status==200,changed.text()
        current=changed.json()
        assert current['builtin'] and current['name']=='admin'
        original_audit=db.execute('SELECT count(*) FROM audit_event WHERE person_id=%s',(value['uuid'],)).fetchone()[0]
        assert api.patch(path+'?revision='+str(current['revision']),data={'name':'renamed_'+uuid4().hex}).status==403
        assert api.delete(path+'?revision='+str(current['revision'])).status==403
        for statement in ('DELETE FROM person WHERE id=%s','UPDATE person SET name=\'renamed_builtin\' WHERE id=%s','UPDATE person SET deleted_at=now() WHERE id=%s'):
            with pytest.raises(psycopg.DatabaseError) as error:
                with db.transaction():db.execute(statement,(value['uuid'],))
            assert error.value.sqlstate=='DG002'
        assert api.get(path).json()['revision']==current['revision']
        assert db.execute('SELECT count(*) FROM audit_event WHERE person_id=%s',(value['uuid'],)).fetchone()[0]==original_audit
        # Expiration is deliberately ordinary account metadata, not bypassed.
        expired=api.patch(path+'?revision='+str(current['revision']),data={'expires_at':'2000-01-01T00:00:00Z'})
        assert expired.status==200 and expired.json()['status']=='expired'
    finally:
        current=api.get(path).json()
        assert api.patch(path+'?revision='+str(current['revision']),data={'display_name':value['display_name'],'expires_at':value['expires_at']}).status==200


def test_builtin_administrators_required_role_edge_checks_final_transaction(api,db,person):
    for name,role in [('admin','system_admins'),('idm_admin','idm_admins')]:
        group=builtin(api,role);path='/api/v1/groups/'+group['uuid']
        members=api.get(path+'/members',params={'limit':100}).json()['items']
        original=[m['uuid'] for m in members]
        assert identity(name) in original
        denied=replace_members(api,group,[m for m in original if m!=identity(name)])
        assert denied.status==403,denied.text()
        assert api.get(path).json()['revision']==group['revision']
        assert sorted(m['uuid'] for m in api.get(path+'/members',params={'limit':100}).json()['items'])==sorted(original)
        replaced=replace_members(api,group,original+[person['uuid']])
        assert replaced.status==200,replaced.text()
        assert replace_members(api,replaced.json(),original).status==200
        with pytest.raises(psycopg.DatabaseError) as error:
            with db.transaction():db.execute('DELETE FROM group_member WHERE group_id=%s AND member_id=%s',(group['uuid'],identity(name)))
        assert error.value.sqlstate=='DG002'


def test_builtin_administrators_declarative_metadata_and_atomic_remove_rejection(api,declarations,db):
    value=account(api,'idm_admin');identifier=str(uuid4());new=str(uuid4())
    path=declarations('65-emergency-'+uuid4().hex+'.json',{'id':identifier,'assertions':[{'state':'present','id':value['uuid'],'displayname':'Emergency people operator'}]})
    try:
        reload(api)
        assert account(api,'idm_admin')['display_name']=='Emergency people operator'
        digest=db.execute('SELECT digest FROM entry_migration WHERE id=%s',(identifier,)).fetchone()[0]
        path.write_text(json.dumps({'id':identifier,'assertions':[
            {'state':'present','id':new,'class':['person'],'name':'rolled_back_'+uuid4().hex,'displayname':'Rollback'},
            {'state':'absent','id':value['uuid']},
        ]}))
        reload(api,403)
        assert api.get('/api/v1/persons/'+new).status==404
        assert account(api,'idm_admin')['status']=='active'
        assert db.execute('SELECT digest FROM entry_migration WHERE id=%s',(identifier,)).fetchone()[0]==digest
    finally:
        path.unlink(missing_ok=True)
        current=account(api,'idm_admin')
        assert api.patch('/api/v1/persons/'+value['uuid']+'?revision='+str(current['revision']),data={'display_name':value['display_name']}).status==200


def test_builtin_administrators_helpdesk_and_sync_cannot_take_over(api,anonymous,person,sync):
    enrolled=enroll(api,anonymous,person);grant(api,person,'idm_service_desk');login(anonymous,enrolled);login(anonymous,enrolled,reauth=True)
    source,worker,_=sync
    for name in ('admin','idm_admin'):
        value=account(api,name);path='/api/v1/persons/'+value['uuid']
        assert anonymous.post(path+'/credential-reset',data={'ttl':600}).status==403
        assert anonymous.patch(path+'?revision='+str(value['revision']),data={'expires_at':'2000-01-01T00:00:00Z'}).status==403
        entry=user(value['uuid'])
        response=send(worker,[entry])
        assert response.status in (403,409),response.text()
        assert account(api,name)['revision']==value['revision']
