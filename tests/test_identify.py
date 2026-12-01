"""Mutual proof is bounded to the chosen accounts and their live interactive sessions."""
from uuid import uuid4
import pytest
from playwright.sync_api import expect
from test_auth import enroll,login
from test_device_enrollment import device_client


@pytest.fixture
def participants(api,anonymous,person,person_data,playwright,base_url):
    first=enroll(api,anonymous,person);login(anonymous,first)
    target=api.post('/api/v1/persons',data=dict(person_data,name='verify_'+uuid4().hex)).json()
    with device_client(playwright,base_url) as other:
        second=enroll(api,other,target);login(other,second)
        yield first,second,other


def begin(client,person):
    response=client.post('/api/v1/self/identify',data={'person':person['uuid']})
    assert response.status==201,response.text()
    return response.json()


def test_identify_mutual_codes_no_elevation_or_login_authority(api,anonymous,participants,db):
    a,b,other=participants;flow=begin(anonymous,b['person']);path='/api/v1/self/identify/'+flow['uuid']
    assert len(flow['code'])==8 and flow['code'].isdigit()
    assert api.post('/api/v1/self/identify',data={'person':b['person']['uuid']}).status==403
    assert anonymous.post('/api/v1/self/identify',data={'person':a['person']['uuid']}).status==400
    row=db.execute('SELECT invitation_hash,expires_at-created_at FROM identity_verification WHERE id=%s',(flow['uuid'],)).fetchone()
    assert row[0]!=flow['code'] and row[1].total_seconds()==300
    response=other.post(path+'/accept',data={'code':flow['code']})
    assert response.status==200,response.text()
    proof=response.json();assert proof['person']['uuid']==a['person']['uuid']
    assert other.post(path+'/accept',data={'code':flow['code']}).status==403
    assert other.post(path+'/confirm',data={'code':proof['code']}).status==403
    assert anonymous.post('/api/v1/auth/totp',data={'code':proof['code']}).status==401
    response=anonymous.post(path+'/confirm',data={'code':proof['code']})
    assert response.status==200 and response.json()['confirmed']
    for client in (anonymous,other):
        status=client.get(path).json();assert status['confirmed'] and status['accepted']
        assert status['initiator']['uuid']==a['person']['uuid'] and status['recipient']['uuid']==b['person']['uuid']
        assert flow['code'] not in str(status) and proof['code'] not in str(status)
        assert not client.get('/api/v1/auth/session').json()['writable']
    assert anonymous.post(path+'/confirm',data={'code':proof['code']}).status==403


def test_identify_selected_account_and_original_session(anonymous,participants,api,person_data,playwright,base_url):
    a,b,other=participants;flow=begin(anonymous,b['person']);path='/api/v1/self/identify/'+flow['uuid']
    third=api.post('/api/v1/persons',data=dict(person_data,name='third_'+uuid4().hex)).json()
    with device_client(playwright,base_url) as stranger:
        third_account=enroll(api,stranger,third);login(stranger,third_account)
        assert stranger.get(path).status==403
        assert stranger.post(path+'/accept',data={'code':flow['code']}).status==403
    with device_client(playwright,base_url) as another:
        login(another,a)
        assert another.get(path).status==403
    response=other.post(path+'/accept',data={'code':flow['code']});assert response.status==200
    with device_client(playwright,base_url) as another:
        login(another,b)
        assert another.get(path).status==403
        assert another.delete(path).status==403


def test_identify_attempt_limit_expiry_and_logout(anonymous,participants,db):
    a,b,other=participants
    flow=begin(anonymous,b['person']);path='/api/v1/self/identify/'+flow['uuid']
    wrong='00000000' if flow['code']!='00000000' else '11111111'
    for _ in range(5):assert other.post(path+'/accept',data={'code':wrong}).status==401
    assert other.post(path+'/accept',data={'code':flow['code']}).status==404
    flow=begin(anonymous,b['person']);path='/api/v1/self/identify/'+flow['uuid']
    db.execute("UPDATE identity_verification SET expires_at=now()-interval '1 second' WHERE id=%s",(flow['uuid'],))
    assert other.post(path+'/accept',data={'code':flow['code']}).status==404
    flow=begin(anonymous,b['person']);path='/api/v1/self/identify/'+flow['uuid']
    response=other.post(path+'/accept',data={'code':flow['code']});assert response.status==200
    assert other.post('/api/v1/auth/logout').status==204
    assert anonymous.post(path+'/confirm',data={'code':response.json()['code']}).status==401
    login(other,b)
    flow=begin(anonymous,b['person']);path='/api/v1/self/identify/'+flow['uuid']
    assert anonymous.post('/api/v1/auth/logout').status==204
    assert other.post(path+'/accept',data={'code':flow['code']}).status==401


def test_identify_rate_limit_survives_cancellation(anonymous,participants):
    _,b,other=participants
    for _ in range(10):
        flow=begin(anonymous,b['person']);assert anonymous.delete('/api/v1/self/identify/'+flow['uuid']).status==204
    assert anonymous.post('/api/v1/self/identify',data={'person':b['person']['uuid']}).status==400


def test_identify_browser_two_accounts(anonymous,participants,browser,base_url):
    a,b,other=participants
    first=browser.new_context(storage_state=anonymous.storage_state());second=browser.new_context(storage_state=other.storage_state())
    left=first.new_page();right=second.new_page()
    for page in (left,right):
        page.goto(base_url+'/ui');page.get_by_role('button',name='Verify identity',exact=True).click()
    left.get_by_label("Other person's account name",exact=True).fill(b['person']['name'])
    left.get_by_role('button',name='Start verification',exact=True).click()
    expect(left.locator('#identify-result')).to_be_visible()
    id=left.locator('#identify-current').inner_text();code=left.locator('#identify-share').inner_text()
    right.get_by_label('Verification UUID',exact=True).fill(id)
    right.get_by_label('Code from the other person',exact=True).fill(code)
    right.get_by_role('button',name='Check their code',exact=True).click()
    expect(right.locator('#identify-result')).to_be_visible()
    expect(right.locator('#identify-peer')).to_contain_text(a['person']['uuid'])
    left.get_by_label('Their return code',exact=True).fill(right.locator('#identify-share').inner_text())
    left.get_by_role('button',name='Confirm both identities',exact=True).click()
    expect(left.get_by_text('Both identities are confirmed.',exact=True)).to_be_visible()
    right.get_by_role('button',name='Refresh verification',exact=True).click()
    expect(right.get_by_text('Both identities are confirmed.',exact=True)).to_be_visible()
    assert left.locator('#identify-share').inner_text()==right.locator('#identify-share').inner_text()==''
    left.get_by_role('button',name='Profile',exact=True).click()
    expect(left.locator('#identify-view')).to_be_hidden()
    first.close();second.close()


def test_identify_cli_private_confirmation(anonymous,participants,base_url,tmp_path):
    from test_cli import run_cli
    import os,subprocess,sys,json
    a,b,other=participants
    bearer=next(c['value'] for c in anonymous.storage_state()['cookies'] if c['name']=='__Host-dgp-session')
    flow=run_cli(base_url,tmp_path,'self','identify-user','start',b['person']['name'],token=bearer)
    response=other.post('/api/v1/self/identify/'+flow['uuid']+'/accept',data={'code':flow['code']});assert response.status==200
    code=response.json()['code']
    env=dict(os.environ,DGP_URL=base_url,DGP_CA='/run/dgp/ca.crt',DGP_API_TOKEN=bearer,DGP_SESSION_DIR=str(tmp_path),DGP_OUTPUT='json')
    result=subprocess.run([sys.executable,'/tests/client/dgpctl.py','self','identify-user','confirm',flow['uuid']],env=env,input=code+'\n',capture_output=True,text=True,timeout=30)
    assert result.returncode==0,result.stderr
    assert json.loads(result.stdout)['confirmed']
    assert code not in result.stdout


def test_identify_concurrent_accept_and_confirmation(anonymous,participants,base_url):
    from concurrent.futures import ThreadPoolExecutor
    from dgp_client import Client,ApiError
    _,b,other=participants;flow=begin(anonymous,b['person']);path='/api/v1/self/identify/'+flow['uuid']
    def bearer(context):
        return next(c['value'] for c in context.storage_state()['cookies'] if c['name']=='__Host-dgp-session')
    def concurrent(token,endpoint,code):
        def request(_):
            try:return 200,Client(base_url,'/run/dgp/ca.crt',token).request('POST',endpoint,{'code':code})
            except ApiError as error:return error.status,None
        with ThreadPoolExecutor(max_workers=2) as pool:return list(pool.map(request,range(2)))
    replies=concurrent(bearer(other),path+'/accept',flow['code'])
    assert sorted(status for status,_ in replies)==[200,403]
    proof=next(body for status,body in replies if status==200)
    replies=concurrent(bearer(anonymous),path+'/confirm',proof['code'])
    assert sorted(status for status,_ in replies)==[200,403]
    assert other.get(path).json()['confirmed']
