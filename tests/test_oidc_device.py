"""RFC 8628 grants require explicit live approval and retain source-session limits."""
import hashlib
import json
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlencode
from urllib.request import Request, urlopen
from urllib.error import HTTPError
import ssl

import pytest
from playwright.sync_api import expect
from test_oidc import oidc, create_client, basic, info, refresh, verify_id, replace_members, b64
from test_auth import login
from test_cli import run_cli

GRANT='urn:ietf:params:oauth:grant-type:device_code'

def configure(api,app,**changes):
    current=api.get('/api/v1/system/oauth2/'+app['name']).json()
    result=api.put('/api/v1/system/oauth2/'+app['name'],data={'revision':current['revision'],'config':dict(current['config'],**changes)})
    assert result.status==200,result.text()
    result=result.json();result['secret']=app['secret'];return result

def issue(client,app,scope='openid profile'):
    return client.post('/oauth2/device_authorization',form={'client_id':app['name'],'scope':scope},headers={} if app['config']['public'] else basic(app))

def poll(client,app,device):
    return client.post('/oauth2/token',form={'client_id':app['name'],'grant_type':GRANT,'device_code':device['device_code']},headers={} if app['config']['public'] else basic(app))

def ready(db,device):
    assert db.execute("UPDATE oauth_device SET next_poll=now()-interval '1 second' WHERE device_hash=%s",(b64(hashlib.sha256(device['device_code'].encode()).digest()),)).rowcount==1

def preview(client,device):
    result=client.post('/oauth2/device/preview',data={'user_code':device['user_code']})
    assert result.status==200,result.text();return result.json()

def decide(client,flow,approve=True):
    return client.post('/oauth2/device/decision',data={'flow':flow['flow'],'approve':approve})

def error(response,code):
    assert response.status==400,response.text();assert response.json()['error']==code,response.text()

@pytest.mark.parametrize('public',[False,True])
def test_oidc_device_tokens_refresh_live_session_and_scope_ceiling(api,anonymous,oidc,db,base_url,public):
    app,account,group=oidc
    if public:app=create_client(api,group,public=True)
    app=configure(api,app,device_flow=True,supplemental_scope_map={group['uuid']:['groups_name']})
    response=issue(anonymous,app);assert response.status==200,response.text();device=response.json()
    assert device['expires_in']==300 and device['interval']==5
    assert device['verification_uri']==base_url+'/ui/device'
    row=db.execute('SELECT device_hash,user_hash FROM oauth_device WHERE client_id=%s',(app['uuid'],)).fetchone()
    assert device['device_code'] not in row and device['user_code'].replace('-','') not in row
    flow=preview(anonymous,device);assert set(flow['scopes'])=={'openid','profile','groups_name'}
    assert decide(anonymous,flow).status==200
    error(decide(anonymous,flow),'invalid_grant')
    ready(db,device);response=poll(anonymous,app,device);assert response.status==200,response.text();tokens=response.json()
    assert verify_id(anonymous,app,tokens['id_token'],base_url)[1]['sub']==account['person']['uuid']
    assert info(anonymous,app,tokens['access_token']).status==200
    assert refresh(anonymous,app,tokens['refresh_token']).status==200
    error(poll(anonymous,app,device),'invalid_grant')
    assert anonymous.post('/api/v1/auth/logout').status==204
    assert info(anonymous,app,tokens['access_token']).status==401


def test_oidc_device_disabled_discovery_and_client_authentication(api,anonymous,oidc):
    app,_,group=oidc
    def metadata():return anonymous.get('/oauth2/openid/'+app['name']+'/.well-known/openid-configuration').json()
    assert 'device_authorization_endpoint' not in metadata() and GRANT not in metadata()['grant_types_supported']
    error(issue(anonymous,app),'unauthorized_client')
    app=configure(api,app,device_flow=True)
    assert GRANT in metadata()['grant_types_supported'] and metadata()['device_authorization_endpoint'].endswith('/oauth2/device_authorization')
    wrong=dict(app,secret='wrong-secret')
    assert issue(anonymous,wrong).status==401
    error(issue(anonymous,app,'ungranted'),'invalid_scope')
    device=issue(anonymous,app).json()
    other=configure(api,create_client(api,group),device_flow=True)
    error(poll(anonymous,other,device),'invalid_grant')
    app=configure(api,app,device_flow=False)
    error(poll(anonymous,app,device),'unauthorized_client')


def test_oidc_device_poll_backoff_denial_expiry_and_registration_change(api,anonymous,oidc,db):
    app,_,_=oidc;app=configure(api,app,device_flow=True)
    device=issue(anonymous,app).json()
    ready(db,device);error(poll(anonymous,app,device),'authorization_pending')
    error(poll(anonymous,app,device),'slow_down');error(poll(anonymous,app,device),'slow_down')
    assert db.execute('SELECT poll_interval FROM oauth_device WHERE client_id=%s',(app['uuid'],)).fetchone()[0]==15
    flow=preview(anonymous,device);assert decide(anonymous,flow,False).status==200
    error(poll(anonymous,app,device),'access_denied')
    device=issue(anonymous,app).json();flow=preview(anonymous,device)
    db.execute("UPDATE oauth_device SET expires_at=now()-interval '1 second' WHERE client_id=%s",(app['uuid'],))
    error(decide(anonymous,flow),'invalid_grant');error(poll(anonymous,app,device),'expired_token')
    device=issue(anonymous,app).json();flow=preview(anonymous,device)
    app=configure(api,app,display_name='Changed registration')
    error(decide(anonymous,flow),'invalid_grant');error(poll(anonymous,app,device),'invalid_grant')


def test_oidc_device_session_bound_decisions_and_live_membership(api,anonymous,oidc,db,playwright,base_url):
    app,account,group=oidc;app=configure(api,app,device_flow=True)
    device=issue(anonymous,app).json();flow=preview(anonymous,device)
    other=playwright.request.new_context(base_url=base_url)
    try:
        login(other,account)
        error(decide(other,flow),'invalid_grant')
        assert anonymous.post('/oauth2/device/decision',data={'flow':flow['flow'],'approve':True},headers={'Origin':'https://attacker.invalid'}).status==403
        assert api.post('/oauth2/device/preview',data={'user_code':device['user_code']}).status==400
        assert api.post('/oauth2/device/decision',data={'flow':flow['flow'],'approve':True}).status==400
        replace_members(api,group,[])
        error(decide(anonymous,flow),'invalid_grant')
        replace_members(api,group,[account['person']['uuid']])
        assert decide(anonymous,flow).status==200
        replace_members(api,group,[]);ready(db,device)
        error(poll(anonymous,app,device),'invalid_grant')
        assert db.execute('SELECT count(*) FROM oauth_grant WHERE client_id=%s',(app['uuid'],)).fetchone()[0]==0
    finally:other.dispose()


def test_oidc_device_approval_loses_revoked_source(api,anonymous,oidc,db):
    app,account,group=oidc;app=configure(api,app,device_flow=True)
    device=issue(anonymous,app).json();flow=preview(anonymous,device);assert decide(anonymous,flow).status==200
    assert anonymous.post('/api/v1/auth/logout').status==204
    ready(db,device);error(poll(anonymous,app,device),'invalid_grant')
    assert db.execute('SELECT count(*) FROM oauth_grant WHERE client_id=%s',(app['uuid'],)).fetchone()[0]==0


def test_oidc_device_limits_invalid_codes_and_client_issuance(api,anonymous,oidc,db):
    app,account,_=oidc;app=configure(api,app,device_flow=True)
    device=issue(anonymous,app).json()
    for _ in range(10):error(anonymous.post('/oauth2/device/preview',data={'user_code':'0000-0000'}),'invalid_grant')
    error(anonymous.post('/oauth2/device/preview',data={'user_code':device['user_code']}),'slow_down')
    bucket='review:person:'+account['person']['uuid']
    assert db.execute('SELECT requests FROM oauth_device_limit WHERE bucket=%s',(bucket,)).fetchone()[0]==11
    db.execute("UPDATE oauth_device_limit SET window_start=now()-interval '2 minutes' WHERE bucket=%s",(bucket,))
    assert preview(anonymous,device)['client_id']==app['name']
    db.execute("UPDATE oauth_device_limit SET requests=120 WHERE bucket=%s",('issue:client:'+app['uuid'],))
    error(issue(anonymous,app),'slow_down')
    assert db.execute('SELECT count(*) FROM oauth_device WHERE client_id=%s',(app['uuid'],)).fetchone()[0]==1


def test_oidc_device_parallel_poll_consumes_once(api,anonymous,oidc,db,base_url):
    app,_,_=oidc;app=configure(api,app,device_flow=True)
    device=issue(anonymous,app).json();assert decide(anonymous,preview(anonymous,device)).status==200
    ready(db,device)
    context=ssl.create_default_context(cafile='/run/dgp/ca.crt')
    def request(_):
        body=urlencode({'client_id':app['name'],'grant_type':GRANT,'device_code':device['device_code']}).encode()
        req=Request(base_url+'/oauth2/token',data=body,headers=basic(app))
        try:
            with urlopen(req,context=context,timeout=20) as response:return response.status,json.load(response)
        except HTTPError as e:return e.code,json.load(e)
    with ThreadPoolExecutor(max_workers=2) as pool:results=list(pool.map(request,range(2)))
    assert sorted(status for status,_ in results)==[200,400]
    assert next(value for status,value in results if status==400)['error']=='invalid_grant'
    assert db.execute('SELECT count(*) FROM oauth_grant WHERE client_id=%s',(app['uuid'],)).fetchone()[0]==1


@pytest.mark.parametrize('signed_in',[False,True])
def test_oidc_device_browser_requires_review_and_explicit_confirmation(api,anonymous,oidc,db,browser,base_url,signed_in):
    app,account,_=oidc;app=configure(api,app,device_flow=True)
    device=issue(anonymous,app).json()
    context=browser.new_context(storage_state=anonymous.storage_state() if signed_in else None);page=context.new_page()
    try:
        page.goto(device['verification_uri_complete'])
        if not signed_in:
            page.locator('#username').fill(account['person']['name']);page.locator('#login-submit').click()
            page.locator('#login-code').fill(account['codes'].pop());page.locator('#login-submit').click()
            page.locator('#login-password').fill(account['password']);page.locator('#login-submit').click()
        expect(page.get_by_label('Device code',exact=True)).to_have_value(device['user_code'])
        expect(page.locator('#oauth-device-account')).to_have_text('Signed in as '+account['person']['name'])
        expect(page.locator('#oauth-device-review')).to_be_hidden()
        assert db.execute('SELECT status FROM oauth_device WHERE client_id=%s',(app['uuid'],)).fetchone()[0]=='pending'
        page.get_by_role('button',name='Review request',exact=True).click()
        expect(page.locator('#oauth-device-confirm-code')).to_have_text(device['user_code'])
        expect(page.locator('#oauth-device-client')).to_contain_text(app['name'])
        assert db.execute('SELECT status FROM oauth_device WHERE client_id=%s',(app['uuid'],)).fetchone()[0]=='pending'
        page.get_by_role('button',name='Approve device',exact=True).click()
        expect(page.locator('#oauth-device-result')).to_have_text('Device approved. Continue on your device.')
        assert page.locator('body').evaluate('(e)=>getComputedStyle(e).backgroundColor')=='rgb(255, 255, 255)'
        ready(db,device);assert poll(anonymous,app,device).status==200
    finally:context.close()


def test_oidc_device_cli_switches_preserve_registration(api,anonymous,oidc,base_url,tmp_path,token):
    app,_,_=oidc
    for operation,enabled in [('device-flow-enable',True),('device-flow-disable',False)]:
        run_cli(base_url,tmp_path,'system','oauth2',operation,app['name'],token=token)
        current=api.get('/api/v1/system/oauth2/'+app['name']).json()
        assert current['config']['device_flow']==enabled and current['config']['scope_map']==app['config']['scope_map']


def test_oidc_device_policy_floor_changes_after_approval(api,anonymous,oidc,db):
    app,account,group=oidc;app=configure(api,app,device_flow=True)
    device=issue(anonymous,app).json();assert decide(anonymous,preview(anonymous,device)).status==200
    current=api.get('/api/v1/groups/'+group['uuid']).json()
    result=api.put('/api/v1/groups/'+group['uuid']+'/policy?revision='+str(current['revision']),data={'credential_type_minimum':'passkey'})
    assert result.status==200,result.text()
    ready(db,device);error(poll(anonymous,app,device),'invalid_grant')
    assert db.execute('SELECT count(*) FROM oauth_grant WHERE client_id=%s',(app['uuid'],)).fetchone()[0]==0


def test_oidc_device_competing_decisions_and_supplemental_membership_ceiling(api,anonymous,oidc,db,playwright,base_url):
    from test_groups import create_group
    app,account,group=oidc
    extra=create_group(api)
    app=configure(api,app,device_flow=True,supplemental_scope_map={extra['uuid']:['extra_claim']})
    device=issue(anonymous,app).json();flow=preview(anonymous,device)
    # A newly gained informational scope was not displayed; review again first.
    replace_members(api,extra,[account['person']['uuid']])
    error(decide(anonymous,flow),'invalid_grant')
    flow=preview(anonymous,device);assert 'extra_claim' in flow['scopes']
    other=playwright.request.new_context(base_url=base_url)
    try:
        login(other,account);rival=preview(other,device)
        assert decide(anonymous,flow,False).status==200
        error(decide(other,rival),'invalid_grant')
        error(poll(other,app,device),'access_denied')
    finally:other.dispose()
    # Gaining a scope after approval cannot expand the token's consent ceiling.
    replace_members(api,extra,[])
    device=issue(anonymous,app).json();assert decide(anonymous,preview(anonymous,device)).status==200
    replace_members(api,extra,[account['person']['uuid']]);ready(db,device)
    result=poll(anonymous,app,device);assert result.status==200,result.text()
    assert 'extra_claim' not in result.json()['scope'].split()


def test_oidc_device_poll_backoff_starts_after_waiting_for_directory_lock(api,anonymous,oidc,db,base_url):
    import time
    app,_,_=oidc;app=configure(api,app,device_flow=True)
    device=issue(anonymous,app).json();ready(db,device)
    context=ssl.create_default_context(cafile='/run/dgp/ca.crt')
    def request():
        body=urlencode({'client_id':app['name'],'grant_type':GRANT,'device_code':device['device_code']}).encode()
        req=Request(base_url+'/oauth2/token',data=body,headers=basic(app))
        try:
            with urlopen(req,context=context,timeout=20) as response:return json.load(response)
        except HTTPError as e:return json.load(e)
    with ThreadPoolExecutor(max_workers=1) as pool:
        with db.transaction():
            db.execute('SELECT pg_advisory_xact_lock(42674021)')
            future=pool.submit(request)
            deadline=time.monotonic()+5
            while not db.execute("SELECT EXISTS(SELECT 1 FROM pg_locks WHERE locktype='advisory' AND objid=42674021 AND NOT granted)").fetchone()[0]:
                assert time.monotonic()<deadline,'poll did not reach the directory lock'
                time.sleep(.02)
            # PostgreSQL now() is frozen at BEGIN. Poll deadlines must instead
            # start when the queued request actually executes under the lock.
            time.sleep(6)
        assert future.result(timeout=10)['error']=='authorization_pending'
    error(poll(anonymous,app,device),'slow_down')
