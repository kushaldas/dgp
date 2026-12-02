"""A second-device capability adds credentials without inheriting account administration."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import datetime as dt
from uuid import uuid4
import pytest
from playwright.sync_api import expect
from test_auth import enroll, login, otp, update
from test_sync import sync, user, send, settings
from test_cli import run_cli


@contextmanager
def device_client(playwright, base_url):
    client = playwright.request.new_context(base_url=base_url)
    try:
        yield client
    finally:
        client.dispose()


def invite(client):
    result=client.post('/api/v1/self/device-invitations')
    assert result.status==201,result.text()
    return result.json()


def redeem(client, invitation):
    response=client.post('/api/v1/credential-updates',data={'reset_token':invitation['token']})
    assert response.status==201,response.text()
    return response.json()['token']


def stage_mfa(client, edit):
    password='Cobalt-marigold-triangle-orbit-'+uuid4().hex
    response=update(client,edit,'/mfa/start',data={'label':'New device','password':password})
    assert response.status==200,response.text()
    response=update(client,edit,'/mfa/finish',data={'code':otp(response.json()['secret'])})
    assert response.status==200,response.text()
    return response.json()['uuid']


def test_device_addition_only_and_single_commit(api,anonymous,person,playwright,base_url,db,tmp_path):
    account=enroll(api,anonymous,person)
    logged=login(anonymous,account)
    assert anonymous.post('/api/v1/self/device-invitations').status==403
    assert api.post('/api/v1/self/device-invitations').status==403
    login(anonymous,account,reauth=True)
    link=run_cli(base_url,tmp_path,'self','enroll-device',token=logged['token'])
    assert link['addition_only'] and 'qr_svg' not in link
    expires=dt.datetime.fromisoformat(link['expires_at'])
    assert 0 < (expires-dt.datetime.now(dt.timezone.utc)).total_seconds() <= 900
    assert db.execute('SELECT count(*) FROM credential_reset WHERE token_hash=%s',(link['token'],)).fetchone()[0]==0
    with device_client(playwright, base_url) as device:
        edit=redeem(device,link)
        status=update(device,edit,method='get').json()
        assert status['person']==person['uuid'] and status['addition_only']
        assert status['existing']==[] and status['ssh_existing']==[] and not status['posix']
        assert update(device,edit,'/commit').status==400
        assert update(device,edit,'/remove',data={'credential':account['credential']}).status==403
        assert update(device,edit,'/unix-password',method='put',data={'password':None}).status==403
        assert update(device,edit,'/ssh',method='put',data={'label':'old-key','public_key':None}).status==403
        new=stage_mfa(device,edit)
        # The invitation deliberately outlives the original ten-minute write window.
        db.execute("UPDATE user_session SET elevated_at=now()-interval '11 minutes' WHERE id=%s",(logged['session'],))
        from dgp_client import Client, ApiError
        def commit(_):
            try:
                Client(base_url,'/run/dgp/ca.crt').request('POST','/api/v1/credential-updates/current/commit',edit_token=edit)
                return 200
            except ApiError as error:return error.status
        with ThreadPoolExecutor(max_workers=2) as pool:
            assert sorted(pool.map(commit,range(2)))==[200,401]
        assert device.post('/api/v1/credential-updates',data={'reset_token':link['token']}).status==401
    assert {item['uuid'] for item in api.get('/api/v1/persons/'+person['uuid']+'/credentials').json()}=={account['credential'],new}
    assert anonymous.get('/api/v1/auth/session').status==200


def test_device_replacement_expiry_and_issuer_revocation(api,anonymous,person,playwright,base_url,db):
    account=enroll(api,anonymous,person);login(anonymous,account);login(anonymous,account,reauth=True)
    with device_client(playwright, base_url) as device:
        first=invite(anonymous);edit=redeem(device,first)
        second=invite(anonymous)
        assert update(device,edit,method='get').status==401
        assert device.post('/api/v1/credential-updates',data={'reset_token':first['token']}).status==401
        db.execute("UPDATE credential_reset SET expires_at=now()-interval '1 second' WHERE person_id=%s AND actor LIKE 'device:%%'",(person['uuid'],))
        assert device.post('/api/v1/credential-updates',data={'reset_token':second['token']}).status==401
        third=invite(anonymous);edit=redeem(device,third)
        assert anonymous.post('/api/v1/auth/logout').status==204
        assert update(device,edit,method='get').status==401
        assert device.post('/api/v1/credential-updates',data={'reset_token':third['token']}).status==401


def test_device_invitation_respects_source_authority(api,anonymous,sync):
    source,client,_=sync;entry=user();id=entry['data']['externalId']
    assert send(client,[entry]).status==200
    settings(api,source,['primary_password'])
    person=api.get('/api/v1/persons/'+id).json()
    account=enroll(api,anonymous,person);login(anonymous,account);login(anonymous,account,reauth=True)
    settings(api,source,[])
    assert anonymous.post('/api/v1/self/device-invitations').status==403
    settings(api,source,['passkeys'])
    invitation=invite(anonymous);edit=redeem(anonymous,invitation)
    state=update(anonymous,edit,method='get').json()
    assert state['allowed_fields']==['passkeys']
    stage_mfa(anonymous,edit)
    assert update(anonymous,edit,'/commit').status==403
    assert len(api.get('/api/v1/persons/'+id+'/credentials').json())==1


@pytest.mark.only_browser("chromium")
def test_device_qr_portal_and_real_passkey(api,anonymous,person,browser,base_url):
    account=enroll(api,anonymous,person);login(anonymous,account);login(anonymous,account,reauth=True)
    owner=browser.new_context(storage_state=anonymous.storage_state())
    page=owner.new_page();page.goto(base_url+'/ui')
    page.get_by_role('button',name='Credentials',exact=True).click()
    page.get_by_role('button',name='Enroll another device',exact=True).click()
    expect(page.locator('#device-invitation')).to_be_visible()
    expect(page.locator('#device-qr')).to_have_js_property('complete',True)
    assert page.locator('#device-qr').evaluate('(img)=>img.naturalWidth')>=256
    link=page.locator('#device-link').get_attribute('href')
    assert '#token=' in link
    device=browser.new_context();new_page=device.new_page()
    cdp=device.new_cdp_session(new_page);cdp.send('WebAuthn.enable')
    cdp.send('WebAuthn.addVirtualAuthenticator',{'options':{'protocol':'ctap2','transport':'internal','hasResidentKey':True,'hasUserVerification':True,'isUserVerified':True,'automaticPresenceSimulation':True}})
    new_page.goto(link)
    expect(new_page.get_by_role('heading',name='Manage your credentials',exact=True)).to_be_visible()
    assert '#token=' not in new_page.url
    expect(new_page.locator('#ssh-section')).to_be_hidden()
    expect(new_page.locator('#unix-password-section')).to_be_hidden()
    assert new_page.locator('#existing-credentials').inner_text()==''
    new_page.get_by_label('Passkey label',exact=True).fill('New device passkey')
    new_page.get_by_role('button',name='Enroll passkey',exact=True).click()
    expect(new_page.get_by_text('Add New device passkey',exact=True)).to_be_visible()
    new_page.get_by_role('button',name='Commit changes',exact=True).click()
    expect(new_page.get_by_role('heading',name='A place for your identities.',exact=True)).to_be_visible()
    credentials=api.get('/api/v1/persons/'+person['uuid']+'/credentials').json()
    key=next(item for item in credentials if item['label']=='New device passkey')
    assert len(credentials)==2
    new_page.locator('#username').fill(person['name'])
    new_page.locator('#login-submit').click()
    new_page.locator('#credential-select').select_option(key['uuid'])
    new_page.locator('#login-submit').click()
    expect(new_page.get_by_role('heading',name='Profile',exact=True)).to_be_visible()
    assert new_page.locator('body').evaluate('(e)=>getComputedStyle(e).backgroundColor')=='rgb(255, 255, 255)'
    page.get_by_role('button',name='Hide enrollment link',exact=True).click()
    expect(page.locator('#device-invitation')).to_be_hidden()
    assert page.locator('#device-qr').get_attribute('src') is None
    device.close();owner.close()
