"""Atomic source batches cannot mutate another authority or bypass local ownership."""
from concurrent.futures import ThreadPoolExecutor
import json
from uuid import uuid4
import pytest
from test_auth import enroll, login

USER = 'urn:ietf:params:scim:schemas:core:2.0:User'
GROUP = 'urn:ietf:params:scim:schemas:core:2.0:Group'
BULK = 'urn:ietf:params:scim:api:messages:2.0:BulkRequest'


def new_source(api, playwright, base_url):
    result=api.post('/api/v1/system/sync', data={'name':'source_'+uuid4().hex})
    assert result.status==201,result.text()
    source=result.json()
    token=api.post(f"/api/v1/system/sync/{source['uuid']}/tokens",data={'label':'Worker'})
    assert token.status==201,token.text()
    value=token.json()['token']
    client=playwright.request.new_context(base_url=base_url,extra_http_headers={'Authorization':'Bearer '+value})
    return source,client,value


@pytest.fixture
def sync(api,playwright,base_url):
    source,client,token=new_source(api,playwright,base_url)
    yield source,client,token
    client.dispose()


def user(id=None,name=None,**extra):
    id=id or str(uuid4())
    return {'method':'PUT','path':'/Users/'+id,'data':{'schemas':[USER],'externalId':id,'userName':name or 'import_'+uuid4().hex,'displayName':'Imported person',**extra}}


def group(members=(),id=None):
    id=id or str(uuid4())
    return {'method':'PUT','path':'/Groups/'+id,'data':{'schemas':[GROUP],'externalId':id,'displayName':'group_'+uuid4().hex,'members':[{'value':m} for m in members]}}


def body(client,operations,**extra):
    checkpoint=client.get('/scim/v2/SyncState')
    assert checkpoint.status==200,checkpoint.text()
    return {'schemas':[BULK],'batch_id':str(uuid4()),'from_state':checkpoint.json()['revision'],'to_state':'cookie-'+uuid4().hex,'Operations':operations,**extra}


def send(client,operations,**extra):
    return client.post('/scim/v2/Bulk',data=body(client,operations,**extra))


def settings(api,source,attributes=(),portal=None):
    path='/api/v1/system/sync/'+source['uuid']
    current=api.get(path).json()
    result=api.put(path,data={'revision':current['revision'],'yield_attributes':list(attributes),'credential_portal':portal})
    assert result.status==200,result.text()
    return result.json()


def person_input(api,id,**changes):
    p=api.get('/api/v1/persons/'+id).json()
    data={k:p[k] for k in ('name','display_name','legal_name','mail','valid_from','expires_at')}
    data.update(changes)
    return p,data


def test_sync_atomic_batches_replay_and_reference_scope(api,sync,person,db):
    source,client,_=sync
    first=user(); id=first['data']['externalId']; team=group([id])
    request=body(client,[team,first])  # New groups may reference later new users.
    result=client.post('/scim/v2/Bulk',data=request)
    assert result.status==200,result.text()
    assert client.post('/scim/v2/Bulk',data=request).json()==result.json()
    tampered=dict(request,to_state='tampered')
    assert client.post('/scim/v2/Bulk',data=tampered).status==409
    assert client.post('/scim/v2/Bulk',data=dict(request,batch_id=str(uuid4()))).status==409
    members=api.get('/api/v1/groups/'+team['data']['externalId']+'/members').json()['items']
    assert [m['uuid'] for m in members]==[id]
    before=client.get('/scim/v2/SyncState').json()
    good=user(); bad=group([person['uuid']])
    assert send(client,[good,bad]).status==403
    assert api.get('/api/v1/persons/'+good['data']['externalId']).status==404
    assert client.get('/scim/v2/SyncState').json()==before
    assert send(client,[user(person['uuid'])]).status==403
    a,b=str(uuid4()),str(uuid4())
    assert send(client,[group([b],a),group([a],b)]).status==400
    assert api.get('/api/v1/groups/'+a).status==404
    # The same rejected checkpoint remains usable by a legitimate successor.
    assert send(client,[good]).status==200
    assert client.get('/api/v1/persons').status==401
    assert api.get('/scim/v2/SyncState').status==401
    assert db.execute('SELECT count(*) FROM sync_batch WHERE source_id=%s',(source['uuid'],)).fetchone()[0]==2
    assert db.execute('SELECT actor FROM audit_event WHERE person_id=%s ORDER BY revision LIMIT 1',(id,)).fetchone()[0]=='sync:'+source['uuid']


def test_sync_local_ownership_yields_refresh_and_finalise(api,sync,anonymous,browser,base_url):
    source,client,token=sync
    entry=user();id=entry['data']['externalId']
    assert send(client,[entry]).status==200
    p,data=person_input(api,id,display_name='Local change')
    assert api.put(f'/api/v1/persons/{id}?revision={p["revision"]}',data=data).status==403
    assert api.delete(f'/api/v1/persons/{id}?revision={p["revision"]}').status==403
    assert api.post(f'/api/v1/persons/{id}/radius').status==403
    assert api.put(f'/api/v1/entries/{id}/posix',data={'revision':0}).status==403
    settings(api,source,['display_name','primary_password'], 'https://legacy.example.test/credentials')
    assert api.put(f'/api/v1/persons/{id}?revision={p["revision"]}',data=data).status==200
    assert send(client,[entry]).status==200
    assert api.get('/api/v1/persons/'+id).json()['display_name']=='Local change'
    account=enroll(api,anonymous,api.get('/api/v1/persons/'+id).json())
    login(anonymous,account)
    assert anonymous.get(f'/api/v1/persons/{id}/sync').json()['credential_portal']=='https://legacy.example.test/credentials'
    from playwright.sync_api import expect
    context=browser.new_context(storage_state=anonymous.storage_state())
    page=context.new_page();page.goto(base_url+'/ui')
    page.get_by_role('button',name='Credentials',exact=True).click()
    expect(page.locator('#source-credentials')).to_be_visible()
    expect(page.locator('#source-credential-link')).to_have_attribute('href','https://legacy.example.test/credentials')
    assert page.locator('body').evaluate('(element) => getComputedStyle(element).backgroundColor')=='rgb(255, 255, 255)'
    context.close()
    path='/api/v1/system/sync/'+source['uuid']
    assert api.post(path+'/force-refresh').status==200
    assert client.get('/scim/v2/SyncState').json()['state'] is None
    assert send(client,[entry]).status==200
    assert api.get('/api/v1/persons/'+id).json()['display_name']=='Local change'
    current=api.get(path).json()
    assert api.post(path+'/finalise',data={'confirm':'wrong','revision':current['revision']}).status==409
    assert api.post(path+'/finalise',data={'confirm':source['name'],'revision':current['revision']}).status==200
    assert client.get('/scim/v2/SyncState').status==401
    p,data=person_input(api,id,display_name='Now local')
    assert api.put(f'/api/v1/persons/{id}?revision={p["revision"]}',data=data).status==200
    assert api.post(path+'/tokens',data={'label':'Resurrect'}).status==404


def test_sync_source_isolation_rotation_and_termination(api,sync,playwright,base_url):
    source,client,_=sync
    other,foreign,_=new_source(api,playwright,base_url)
    try:
        entry=user();id=entry['data']['externalId']
        assert send(client,[entry]).status==200
        assert send(foreign,[entry]).status==403
        assert send(foreign,[{'method':'DELETE','path':'/Users/'+id}]).status==403
        path='/api/v1/system/sync/'+source['uuid']
        assert api.delete(path+'/tokens').status==204
        assert client.get('/scim/v2/SyncState').status==401
        replacement=api.post(path+'/tokens',data={'label':'Rotated'}).json()['token']
        rotated=playwright.request.new_context(base_url=base_url,extra_http_headers={'Authorization':'Bearer '+replacement})
        try:
            assert len(rotated.get('/scim/v2/SyncState').json()['entries'])==1
            current=api.get(path).json()
            assert api.post(path+'/terminate',data={'confirm':source['name'],'revision':current['revision']}).status==200
            assert rotated.get('/scim/v2/SyncState').status==401
            assert api.get('/api/v1/persons/'+id).status==404
            assert send(foreign,[entry]).status==403
        finally:rotated.dispose()
    finally:foreign.dispose()


def test_sync_credential_write_families_and_yield_removal(api,anonymous,sync,tmp_path,db):
    from test_auth import invitation, update, otp
    from test_certificates import certificate_files
    from test_unix import public_key, PASSWORD
    source,client,_=sync
    entry=user();id=entry['data']['externalId'];team=group([id])
    assert send(client,[entry,team]).status==200
    group_id=team['data']['externalId']
    current=api.get('/api/v1/groups/'+group_id).json()
    assert api.put(f'/api/v1/groups/{group_id}/members?revision={current["revision"]}',data={'members':[]}).status==403
    assert api.put(f'/api/v1/groups/{group_id}/policy?revision={current["revision"]}',data={'auth_expiry':1200}).status==403
    assert api.put(f'/api/v1/groups/{group_id}/manager?revision={current["revision"]}',data={'entry_managed_by':id}).status==403
    key=public_key()
    assert api.put(f'/api/v1/entries/{id}/ssh/laptop',data={'public_key':key}).status==403
    certificate=certificate_files(tmp_path)
    enrollment={'label':'Laptop','certificate_pem':certificate['certificate'].read_text()}
    assert api.post(f'/api/v1/entries/{id}/certificates',data=enrollment).status==403
    person=api.get('/api/v1/persons/'+id).json()
    reset=invitation(api,person)
    edit=anonymous.post('/api/v1/credential-updates',data={'reset_token':reset}).json()['token']
    mfa=update(anonymous,edit,'/mfa/start',data={'label':'Device','password':PASSWORD})
    assert mfa.status==200
    assert update(anonymous,edit,'/mfa/finish',data={'code':otp(mfa.json()['secret'])}).status==200
    assert update(anonymous,edit,'/commit').status==403
    assert db.execute('SELECT count(*) FROM credential WHERE person_id=%s',(id,)).fetchone()[0]==0
    settings(api,source,['primary_password','posix','ssh_public_keys','certificates'])
    account=enroll(api,anonymous,person)
    login(anonymous,account);login(anonymous,account,reauth=True)
    assert api.put(f'/api/v1/entries/{id}/posix',data={'revision':0}).status==200
    assert api.put(f'/api/v1/entries/{id}/ssh/laptop',data={'public_key':key}).status==200
    assert api.post(f'/api/v1/entries/{id}/certificates',data=enrollment).status==201
    assert api.put(f'/api/v1/entries/{id}/unix-password',data={'password':PASSWORD}).status==403
    name='application_'+uuid4().hex
    assert api.post('/api/v1/system/application',data={'name':name,'display_name':'Network','allow_group':group_id}).status==201
    assert anonymous.post('/api/v1/self/application-passwords',data={'application':name,'label':'Device'}).status==403
    assert anonymous.post(f'/api/v1/persons/{id}/radius').status==403
    settings(api,source,['primary_password','unix_password','application_passwords','radius_secret'])
    assert api.put(f'/api/v1/entries/{id}/unix-password',data={'password':PASSWORD}).status==204
    assert anonymous.post('/api/v1/self/application-passwords',data={'application':name,'label':'Device'}).status==201
    assert anonymous.post(f'/api/v1/persons/{id}/radius').status==201
    settings(api,source,[])
    # Taking enrollment authority back must not break valid authentication bookkeeping.
    assert anonymous.post('/api/v1/auth/logout').status==204
    login(anonymous,account)
    assert api.delete(f'/api/v1/entries/{id}/ssh/laptop').status==403


def test_sync_concurrent_checkpoint_and_cli(api,sync,base_url,token,tmp_path):
    from test_cli import run_cli
    from dgp_client import Client, ApiError
    source,client,sync_token=sync
    checkpoint=client.get('/scim/v2/SyncState').json()
    batches=[body(client,[user()]) for _ in range(2)]
    def submit(request):
        try:return Client(base_url,'/run/dgp/ca.crt',sync_token).request('POST','/scim/v2/Bulk',request)['revision']
        except ApiError as error:return error.status
    with ThreadPoolExecutor(max_workers=2) as pool:results=list(pool.map(submit,batches))
    assert sorted(results)==[checkpoint['revision']+1,409]
    command=lambda *args:run_cli(base_url,tmp_path,'system','sync',*args,token=token)
    assert command('get',source['name'])['uuid']==source['uuid']
    command('set-yield-attributes',source['name'],'passkeys','display_name')
    assert command('get-yield-attributes',source['name'])==['display_name','passkeys']
    command('set-credential-portal',source['name'],'https://legacy.example.test/credentials')
    assert command('get-credential-portal',source['name'])=='https://legacy.example.test/credentials'
    command('finalise',source['name'],'--confirm',source['name'])
    assert command('get',source['name'])['status']=='finalised'


def test_sync_final_batch_graph_allows_edge_reversal(api, sync):
    _, client, _ = sync
    a, b = str(uuid4()), str(uuid4())
    first, second = group([b], a), group([], b)
    assert send(client, [first, second]).status == 200
    first['data']['members'] = []
    second['data']['members'] = [{'value': a}]
    result = send(client, [second, first])
    assert result.status == 200, result.text()
    assert api.get('/api/v1/groups/' + a + '/members').json()['items'] == []
    assert api.get('/api/v1/groups/' + b + '/members').json()['items'][0]['uuid'] == a


def test_sync_cannot_change_members_of_privileged_owner_group(api, sync):
    from test_auth import grant
    _, client, _ = sync
    alice, mallory = user(), user()
    owners = group([alice['data']['externalId']])
    assert send(client, [alice, mallory, owners]).status == 200
    gid = owners['data']['externalId']
    machine = api.post('/api/v1/service-accounts', data={'name': 'machine_' + uuid4().hex, 'display_name': 'Owned by a source group', 'entry_managed_by': gid})
    assert machine.status == 201, machine.text()
    grant(api, {'uuid': machine.json()['uuid']}, 'idm_radius_servers')
    # Unchanged membership still reconciles; adding a member would mint privileged tokens.
    assert send(client, [owners]).status == 200
    owners['data']['members'].append({'value': mallory['data']['externalId']})
    assert send(client, [owners]).status == 403
    members = api.get('/api/v1/groups/' + gid + '/members').json()['items']
    assert [m['uuid'] for m in members] == [alice['data']['externalId']]
