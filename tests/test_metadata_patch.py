"""Partial metadata changes preserve hidden fields and reuse live mutation authority."""
from uuid import uuid4
from test_auth import enroll, login, grant
from test_cli import run_cli
from test_groups import create_group
from test_services import owner, service
from test_sync import sync, user, send, settings


def test_metadata_patch_helpdesk_validity_preserves_hidden_personal_data(api,anonymous,person,person_data,base_url,tmp_path):
    account=enroll(api,anonymous,person);grant(api,person,'idm_service_desk');session=login(anonymous,account)
    target=api.post('/api/v1/persons',data={**person_data,'name':'target_'+uuid4().hex}).json()
    endpoint='/api/v1/persons/'+target['uuid']
    hidden=anonymous.get(endpoint).json()
    assert 'mail' not in hidden and 'legal_name' not in hidden
    assert anonymous.patch(endpoint+'?revision=1',data={'expires_at':'2020-01-01T00:00:00Z'}).status==403
    login(anonymous,account,reauth=True)
    changed=run_cli(base_url,tmp_path,'person','validity','expire-at',target['name'],'now',token=session['token'])
    assert changed['expires_at'] and 'mail' not in changed and 'legal_name' not in changed
    current=api.get(endpoint).json()
    assert current['mail']==target['mail'] and current['legal_name']==target['legal_name']
    run_cli(base_url,tmp_path,'person','validity','begin-from',target['name'],'2030-01-01T03:00:00+03:00',token=session['token'])
    assert api.get(endpoint).json()['valid_from'].startswith('2030-01-01T00:00:00')
    run_cli(base_url,tmp_path,'person','validity','expire-at',target['name'],'epoch',token=session['token'])
    run_cli(base_url,tmp_path,'person','validity','begin-from',target['name'],'any',token=session['token'])
    assert api.get(endpoint).json()['expires_at'] is None
    run_cli(base_url,tmp_path,'person','validity','expire-at',target['name'],'2030-01-01T00:00:00',token=session['token'],expected=1)
    current=api.get(endpoint).json()
    assert anonymous.patch(endpoint+'?revision='+str(current['revision']),data={'display_name':'Forbidden'}).status==403
    grant(api,target,'idm_people_admins')
    assert anonymous.patch(endpoint+'?revision='+str(current['revision']),data={'expires_at':'2020-01-01T00:00:00Z'}).status==403


def test_metadata_patch_revisions_unknown_fields_and_identity_history(api,person,token,base_url,tmp_path):
    path='/api/v1/persons/'+person['uuid']
    for value in ({}, {'uuid':str(uuid4())}, {'entry_managed_by':str(uuid4())}, {'revision':20}, {'mail':None}, {'name':None}, []):
        assert api.patch(path+'?revision=1',data=value).status==400
        assert api.get(path).json()['revision']==1
    assert api.patch(path+'?revision=2',data={'display_name':'Future version'}).status==409
    renamed='renamed_'+uuid4().hex
    changed=run_cli(base_url,tmp_path,'person','update',person['name'],'--new-name',renamed,'--displayname','Changed display',token=token)
    assert changed['name_history']==[person['name']] and changed['legal_name']==person['legal_name'] and changed['mail']==person['mail']
    run_cli(base_url,tmp_path,'person','update',renamed,'--legalname','New legal name','--revision','1',token=token,expected=1)
    assert api.get(path).json()['legal_name']==person['legal_name']
    changed=run_cli(base_url,tmp_path,'person','update',renamed,'--clear-legalname','--clear-mail',token=token)
    assert changed['legal_name'] is None and changed['mail']==[]
    assert changed['display_name']=='Changed display'


def test_metadata_patch_self_field_policy_is_not_weakened(api,anonymous,person):
    account=enroll(api,anonymous,person);login(anonymous,account);login(anonymous,account,reauth=True)
    path='/api/v1/persons/'+person['uuid']
    changed=anonymous.patch(path+'?revision=1',data={'display_name':'My new display name'})
    assert changed.status==200 and changed.json()['mail']==person['mail']
    assert anonymous.patch(path+'?revision=2',data={'mail':['new@example.com']}).status==403
    assert anonymous.patch(path+'?revision=2',data={'expires_at':'2020-01-01T00:00:00Z'}).status==403
    grant(api,person,'idm_people_self_mail_write')
    changed=anonymous.patch(path+'?revision=2',data={'mail':['new@example.com']})
    assert changed.status==200 and changed.json()['legal_name']==person['legal_name']


def test_metadata_patch_delegated_group_preserves_private_mail_policy_and_owner(api,anonymous,owner,base_url,tmp_path,token):
    group=create_group(api,description='Old description',mail=['private-group@example.com'],entry_managed_by=owner['person']['uuid'])
    path='/api/v1/groups/'+group['uuid']
    policy=api.put(path+'/policy?revision=1',data={'auth_expiry':3600});assert policy.status==200
    assert 'mail' not in anonymous.get(path).json()
    # Use direct PATCH for the delegated operator; it must not need hidden mail.
    changed=anonymous.patch(path+'?revision=2',data={'description':'Changed description'})
    assert changed.status==200,changed.text()
    current=api.get(path).json()
    assert current['mail']==group['mail'] and current['policy']['auth_expiry']==3600 and current['entry_managed_by']==group['entry_managed_by']
    assert anonymous.patch(path+'?revision=3',data={'entry_managed_by':None}).status==400
    assert anonymous.patch(path+'?revision=3',data={'policy':None}).status==400
    changed=run_cli(base_url,tmp_path,'group','update',group['name'],'--description','CLI description',token=token)
    assert changed['policy']==current['policy'] and changed['mail']==group['mail']
    assert run_cli(base_url,tmp_path,'group','manager','show',group['name'],token=token)['entry_managed_by']==group['entry_managed_by']
    changed=run_cli(base_url,tmp_path,'group','manager','set',group['name'],'clear',token=token)
    assert changed['entry_managed_by'] is None
    assert anonymous.patch(path+'?revision='+str(changed['revision']),data={'description':'Former manager'}).status==403


def test_metadata_patch_service_owner_preserves_omitted_fields(api,anonymous,owner,base_url,tmp_path,token):
    machine=service(api,owner,mail=['private-machine@example.com'],expires_at='2035-01-01T00:00:00Z')
    path='/api/v1/service-accounts/'+machine['uuid']
    changed=anonymous.patch(path+'?revision=1',data={'display_name':'Owner change'})
    assert changed.status==200,changed.text()
    current=api.get(path).json()
    assert current['mail']==machine['mail'] and current['expires_at']==machine['expires_at'] and current['entry_managed_by']==machine['entry_managed_by']
    assert anonymous.patch(path+'?revision=2',data={'entry_managed_by':str(uuid4())}).status==400
    changed=run_cli(base_url,tmp_path,'service-account','validity','expire-at',machine['name'],'clear',token=token)
    assert changed['expires_at'] is None and changed['display_name']=='Owner change'
    owners=create_group(api)
    changed=run_cli(base_url,tmp_path,'service-account','manager','set',machine['name'],owners['name'],token=token)
    assert changed['entry_managed_by']==owners['uuid']
    assert anonymous.patch(path+'?revision='+str(changed['revision']),data={'display_name':'Former owner'}).status==403
    run_cli(base_url,tmp_path,'service-account','manager','set',machine['name'],'clear',token=token,expected=1)


def test_metadata_patch_source_owned_fields_keep_database_authority(api,sync):
    source,worker,_=sync;entry=user();identity=entry['data']['externalId']
    assert send(worker,[entry]).status==200
    path='/api/v1/persons/'+identity
    assert api.patch(path+'?revision=1',data={'display_name':'Local denied'}).status==403
    assert api.get(path).json()['revision']==1
    settings(api,source,['display_name'])
    changed=api.patch(path+'?revision=1',data={'display_name':'Local yielded'})
    assert changed.status==200,changed.text()
    assert api.patch(path+'?revision=2',data={'name':'other_'+uuid4().hex}).status==403
    assert api.get(path).json()['display_name']=='Local yielded'


def test_metadata_patch_read_and_write_both_bind_the_original_revision(api,db,person,base_url,token):
    from concurrent.futures import ThreadPoolExecutor
    import time
    from dgp_client import ApiError, Client
    path='/api/v1/persons/'+person['uuid']
    def change(revision):
        client=Client(base_url,'/run/dgp/ca.crt',token,timeout=10)
        try:
            client.request('PATCH',path+'?revision='+str(revision),{'display_name':'Concurrent edit'})
            return 200
        except ApiError as error: return error.status
    with ThreadPoolExecutor(max_workers=1) as pool:
        with db.transaction():
            db.execute('SELECT pg_advisory_xact_lock(42674021)')
            # Future versions must fail at the read, before the blocked writer.
            assert pool.submit(change,2).result(timeout=3)==409
        with db.transaction():
            db.execute('SELECT pg_advisory_xact_lock(42674021)')
            pending=pool.submit(change,1)
            deadline=time.monotonic()+3
            while time.monotonic()<deadline:
                db.execute('SELECT pg_stat_clear_snapshot()')
                waiting=db.execute("SELECT count(*) FROM pg_stat_activity WHERE pid<>pg_backend_pid() AND wait_event_type='Lock' AND query LIKE '%%pg_advisory_xact_lock%%'").fetchone()[0]
                if waiting: break
                time.sleep(.02)
            assert waiting
            # Model another committed metadata change while PATCH waits to write.
            db.execute('UPDATE person SET legal_name=%s,revision=revision+1 WHERE id=%s',('Concurrent private name',person['uuid']))
        assert pending.result(timeout=5)==409
    current=api.get(path).json()
    assert current['revision']==2 and current['legal_name']=='Concurrent private name'
    assert current['display_name']==person['display_name'] and current['mail']==person['mail']


def test_metadata_patch_cli_self_rename_keeps_cached_reauthentication_working(api,anonymous,person,base_url,tmp_path):
    account=enroll(api,anonymous,person);grant(api,person,'idm_people_self_name_write')
    run_cli(base_url,tmp_path,'login',name=person['name'],password=account['password'],code=account['codes'].pop())
    run_cli(base_url,tmp_path,'reauth',password=account['password'],code=account['codes'].pop())
    renamed='self_'+uuid4().hex
    result=run_cli(base_url,tmp_path,'person','update',person['name'],'--new-name',renamed)
    assert result['name']==renamed
    assert run_cli(base_url,tmp_path,'session','list')[0]['name']==renamed
    assert run_cli(base_url,tmp_path,'reauth',password=account['password'],code=account['codes'].pop())['writable']
