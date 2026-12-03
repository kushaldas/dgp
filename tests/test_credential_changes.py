"""Staged patches preserve live proof state and revoke password-bound sessions."""
from uuid import uuid4
from playwright.sync_api import expect
from test_auth import enroll, login, update, invitation, otp
from test_device_enrollment import invite, redeem, device_client
from test_sync import sync, user, send, settings


def start(client, person):
    result=client.post('/api/v1/persons/'+person['uuid']+'/credential-updates')
    assert result.status==201,result.text()
    return result.json()['token']


def patch(client, edit, endpoint, credential, **values):
    response=update(client,edit,endpoint,method='put',data={'credential':credential,**values})
    assert response.status==200,response.text()
    return response.json()


def test_credential_rename_preserves_consumed_codes(api,anonymous,person,playwright,base_url,db):
    account=enroll(api,anonymous,person);login(anonymous,account);login(anonymous,account,reauth=True)
    edit=start(anonymous,person)
    patch(anonymous,edit,'/label',account['credential'],label='My authenticator')
    consumed=account['codes'].pop()
    with device_client(playwright,base_url) as other:
        login(other,account,code=consumed)
        assert update(anonymous,edit,'/commit').status==200
        assert other.get('/api/v1/auth/session').status==200
    assert anonymous.get('/api/v1/auth/session').status==200
    assert api.get('/api/v1/persons/'+person['uuid']+'/credentials').json()[0]['label']=='My authenticator'
    with device_client(playwright,base_url) as other:
        assert other.post('/api/v1/auth/start',data={'name':person['name']}).status==200
        assert other.post('/api/v1/auth/totp',data={'code':consumed}).status==200
        assert other.post('/api/v1/auth/password',data={'password':account['password']}).status==401
    assert db.execute('SELECT count(*) FROM auth_event WHERE person_id=%s AND event=%s',(person['uuid'],'credential.updated')).fetchone()[0]==1


def test_credential_recovery_codes_commit_cancel_revoke(api,anonymous,person,playwright,base_url):
    account=enroll(api,anonymous,person);login(anonymous,account);login(anonymous,account,reauth=True)
    edit=start(anonymous,person)
    response=update(anonymous,edit,'/recovery-codes',data={'credential':account['credential']})
    assert response.status==200;cancelled=response.json()['recovery_codes']
    assert len(cancelled)==10 and len(set(cancelled))==10
    state=update(anonymous,edit,method='get');assert cancelled[0] not in state.text()
    assert update(anonymous,edit,method='delete').status==204
    with device_client(playwright,base_url) as other:login(other,account)
    edit=start(anonymous,person)
    response=update(anonymous,edit,'/recovery-codes',data={'credential':account['credential']})
    codes=response.json()['recovery_codes']
    assert update(anonymous,edit,'/commit').status==200
    with device_client(playwright,base_url) as other:login(other,account,code=codes.pop())
    edit=start(anonymous,person)
    assert update(anonymous,edit,'/recovery-codes',method='delete',data={'credential':account['credential']}).status==200
    assert update(anonymous,edit,'/commit').status==200
    with device_client(playwright,base_url) as other:
        assert other.post('/api/v1/auth/start',data={'name':person['name']}).status==200
        assert other.post('/api/v1/auth/totp',data={'code':codes.pop()}).status==200
        assert other.post('/api/v1/auth/password',data={'password':account['password']}).status==401


def test_credential_password_preserves_totp_and_revokes_sessions(api,anonymous,person,playwright,base_url,db):
    account=enroll(api,anonymous,person);login(anonymous,account);login(anonymous,account,reauth=True)
    before=db.execute('SELECT created_at,last_totp_step FROM credential WHERE id=%s',(account['credential'],)).fetchone()
    edit=start(anonymous,person)
    replacement='Violet-river-chestnut-orbit-'+uuid4().hex
    patch(anonymous,edit,'/password',account['credential'],password=replacement)
    with device_client(playwright,base_url) as other:
        # A code consumed after staging must remain consumed after password commit.
        consumed=account['codes'].pop();login(other,account,code=consumed)
        response=update(anonymous,edit,'/commit')
        assert response.status==200,response.text()
        assert response.json()['reauth_required']
        assert other.get('/api/v1/auth/session').status==401
    assert anonymous.get('/api/v1/auth/session').status==401
    created,step,changed=db.execute('SELECT created_at,last_totp_step,password_changed_at FROM credential WHERE id=%s',(account['credential'],)).fetchone()
    assert created==before[0] and step==before[1] and changed>created
    account['password']=replacement
    with device_client(playwright,base_url) as other:login(other,account,code=otp(account['secret'],1))
    with device_client(playwright,base_url) as other:
        assert other.post('/api/v1/auth/start',data={'name':person['name']}).status==200
        assert other.post('/api/v1/auth/totp',data={'code':consumed}).status==200
        assert other.post('/api/v1/auth/password',data={'password':account['password']}).status==401


def test_credential_changes_enforce_scope_and_add_only(api,anonymous,person,playwright,base_url):
    account=enroll(api,anonymous,person);login(anonymous,account);login(anonymous,account,reauth=True)
    link=invite(anonymous)
    with device_client(playwright,base_url) as other:
        edit=redeem(other,link)
        for endpoint,method,values in [('/label','put',{'label':'Forbidden'}),('/password','put',{'password':'Violet-river-chestnut-orbit-'+uuid4().hex}),('/recovery-codes','post',{})]:
            assert update(other,edit,endpoint,method=method,data={'credential':account['credential'],**values}).status==403
    edit=start(anonymous,person)
    assert update(anonymous,edit,'/label',method='put',data={'credential':str(uuid4()),'label':'Wrong account'}).status==404
    assert update(anonymous,edit,'/password',method='put',data={'credential':account['credential'],'password':'password'}).status==400


def test_credential_changes_recheck_source_at_commit(api,anonymous,sync):
    source,client,_=sync;entry=user();id=entry['data']['externalId']
    assert send(client,[entry]).status==200;settings(api,source,['primary_password'])
    person=api.get('/api/v1/persons/'+id).json()
    account=enroll(api,anonymous,person);login(anonymous,account);login(anonymous,account,reauth=True)
    edit=start(anonymous,person)
    patch(anonymous,edit,'/label',account['credential'],label='Source controlled')
    settings(api,source,[])
    assert update(anonymous,edit,'/commit').status==403
    assert api.get('/api/v1/persons/'+id+'/credentials').json()[0]['label']=='Test authenticator'


def test_credential_password_policy_rollback_and_ldap_time(api,anonymous,person,db):
    from test_groups import create_group,replace_members
    from test_ldap import ldap,Connection,BASE
    from test_unix import posix
    account=enroll(api,anonymous,person);login(anonymous,account);login(anonymous,account,reauth=True)
    posix(api,person)
    policy=create_group(api)
    response=api.put('/api/v1/groups/'+policy['uuid']+'/policy?revision=1',data={'allow_primary_cred_fallback':True});assert response.status==200
    policy=response.json()
    assert replace_members(api,policy,[person['uuid']]).status==200
    connection=Connection()
    try:
        assert connection.bind(person['name'],account['password'])==0
        edit=start(anonymous,person)
        replacement='Violet-river-chestnut-orbit-'+uuid4().hex
        patch(anonymous,edit,'/password',account['credential'],password=replacement)
        patch(anonymous,edit,'/label',account['credential'],label='Retained authenticator')
        stronger=create_group(api)
        response=api.put('/api/v1/groups/'+stronger['uuid']+'/policy?revision=1',data={'password_minimum_length':128});assert response.status==200
        stronger=response.json()
        assert replace_members(api,stronger,[person['uuid']]).status==200
        assert update(anonymous,edit,'/commit').status==400
        assert api.get('/api/v1/persons/'+person['uuid']+'/credentials').json()[0]['label']=='Test authenticator'
        current=api.get('/api/v1/groups/'+stronger['uuid']).json()
        assert replace_members(api,current,[]).status==200
        assert update(anonymous,edit,'/commit').status==200
        assert connection.compare('name='+person['name']+','+BASE,'name',person['name'])==49
        changed=db.execute('SELECT password_changed_at FROM credential WHERE id=%s',(account['credential'],)).fetchone()[0]
        result=ldap('ldapsearch','-LLL','-b',BASE,'(name='+person['name']+')','pwdChangedTime')
        assert 'pwdchangedtime: '+changed.strftime('%Y%m%d%H%M%SZ') in result
        assert connection.bind(person['name'],replacement)==0
    finally:connection.close()


def test_credential_change_browser_staging_and_signout(api,anonymous,person,browser,base_url):
    account=enroll(api,anonymous,person);login(anonymous,account);login(anonymous,account,reauth=True)
    context=browser.new_context(storage_state=anonymous.storage_state());page=context.new_page()
    page.goto(base_url+'/ui');page.get_by_role('button',name='Credentials',exact=True).click()
    page.get_by_role('button',name='Manage credentials',exact=True).click()
    page.get_by_label('Replacement label',exact=True).fill('Renamed authenticator')
    page.get_by_role('button',name='Stage label',exact=True).click()
    expect(page.get_by_text('Label: Renamed authenticator',exact=True)).to_be_visible()
    assert api.get('/api/v1/persons/'+person['uuid']+'/credentials').json()[0]['label']=='Test authenticator'
    page.get_by_role('button',name='Generate recovery codes',exact=True).click()
    expect(page.locator('#recovery-codes')).to_be_visible()
    assert len(page.locator('#recovery-values').inner_text().splitlines())==10
    page.get_by_label('Replacement password',exact=True).fill('Amethyst-lantern-harbor-violin-'+uuid4().hex)
    page.get_by_role('button',name='Stage password',exact=True).click()
    expect(page.get_by_label('Replacement password',exact=True)).to_have_value('')
    expect(page.locator('#pending-list')).to_contain_text('Password replacement')
    page.get_by_role('button',name='Commit changes',exact=True).click()
    expect(page.get_by_role('heading',name='A place for your identities.',exact=True)).to_be_visible()
    expect(page.locator('#navigation')).to_be_hidden()
    assert page.locator('#recovery-values').inner_text()==''
    assert api.get('/api/v1/persons/'+person['uuid']+'/credentials').json()[0]['label']=='Renamed authenticator'
    context.close()


def test_credential_cli_commit_and_eof_cancel(api,anonymous,person,base_url,tmp_path):
    import os,subprocess,sys
    account=enroll(api,anonymous,person);logged=login(anonymous,account);login(anonymous,account,reauth=True)
    env=dict(os.environ,DGP_URL=base_url,DGP_CA='/run/dgp/ca.crt',DGP_API_TOKEN=logged['token'],DGP_SESSION_DIR=str(tmp_path))
    command=[sys.executable,'/tests/client/dgpctl.py','person','credential','update',person['uuid']]
    result=subprocess.run(command,env=env,input='label\n'+account['credential']+'\nCLI credential\ncommit\nyes\n',text=True,capture_output=True,timeout=30)
    assert result.returncode==0,result.stderr
    assert '"committed": true' in result.stdout
    result=subprocess.run(command,env=env,input='label\n'+account['credential']+'\nCancelled label\n',text=True,capture_output=True,timeout=30)
    assert result.returncode==0,result.stderr
    assert api.get('/api/v1/persons/'+person['uuid']+'/credentials').json()[0]['label']=='CLI credential'
