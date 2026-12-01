"""Password previews use live mandatory checks without retaining the supplied secret."""
import hashlib
from uuid import uuid4
from playwright.sync_api import expect
from test_auth import invitation, update, enroll, login
from test_groups import create_group, replace_members
from test_sync import sync, user, send, settings


def start(api, client, person):
    response=client.post('/api/v1/credential-updates',data={'reset_token':invitation(api,person)})
    assert response.status==201,response.text()
    return response.json()['token']


def preview(client,token,password,purpose='primary'):
    return update(client,token,'/password-feedback',data={'password':password,'purpose':purpose})


def test_password_feedback_strength_breach_floors_and_no_staging(api,anonymous,person,db):
    token=start(api,anonymous,person)
    weak=preview(anonymous,token,'passwordpasswordpassword');assert weak.status==200,weak.text()
    assert not weak.json()['valid'] and weak.json()['reason']=='predictable' and weak.json()['suggestions']
    secret='Topaz-otter-saffron-orbit-'+uuid4().hex
    good=preview(anonymous,token,secret).json()
    assert good['valid'] and good['score']>=3 and good['minimum_length']==10 and good['maximum_length']==128
    assert secret not in str(good)
    assert preview(anonymous,token,'short',purpose='unix').json()['minimum_length']==15
    db.execute('INSERT INTO breached_password(hash) VALUES(%s)',(hashlib.sha256(secret.encode()).hexdigest(),))
    exposed=preview(anonymous,token,secret).json();assert exposed['reason']=='exposed' and not exposed['valid']
    assert update(anonymous,token,'/mfa/start',data={'label':'Rejected','password':secret}).status==400
    group=create_group(api)
    response=api.put('/api/v1/groups/'+group['uuid']+'/policy?revision=1',data={'password_minimum_length':80});assert response.status==200
    assert replace_members(api,response.json(),[person['uuid']]).status==200
    assert preview(anonymous,token,secret).json()['minimum_length']==80
    assert preview(anonymous,token,'x'*129).json()['reason']=='length'
    state=update(anonymous,token,method='get').json();assert not state['unsaved'] and not state['pending']
    assert api.get('/api/v1/persons/'+person['uuid']+'/credentials').json()==[]
    assert db.execute('SELECT requests FROM password_feedback_limit WHERE person_id=%s',(person['uuid'],)).fetchone()[0]==6


def test_password_feedback_quota_survives_replacement_and_capability_expires(api,anonymous,person,db):
    reset=invitation(api,person)
    token=anonymous.post('/api/v1/credential-updates',data={'reset_token':reset}).json()['token']
    for _ in range(30): assert preview(anonymous,token,'short').status==200
    limited=preview(anonymous,token,'short');assert limited.status==429 and limited.headers['retry-after']=='60'
    replacement=anonymous.post('/api/v1/credential-updates',data={'reset_token':reset}).json()['token']
    assert preview(anonymous,replacement,'short').status==429
    assert preview(anonymous,token,'short').status==401
    db.execute("UPDATE password_feedback_limit SET window_start=now()-interval '61 seconds' WHERE person_id=%s",(person['uuid'],))
    assert preview(anonymous,replacement,'short').status==200
    assert update(anonymous,replacement,method='delete').status==204
    assert preview(anonymous,replacement,'short').status==401
    assert anonymous.post('/api/v1/credential-updates/current/password-feedback',data={'password':'short','purpose':'primary'}).status==401


def test_password_feedback_respects_source_fields(api,anonymous,sync):
    source,worker,_=sync;entry=user();assert send(worker,[entry]).status==200
    person=api.get('/api/v1/persons/'+entry['data']['externalId']).json()
    token=start(api,anonymous,person)
    assert preview(anonymous,token,'short').status==403
    settings(api,source,['primary_password'])
    assert preview(anonymous,token,'short').status==200
    assert preview(anonymous,token,'short','unix').status==403
    settings(api,source,[])
    assert preview(anonymous,token,'short').status==403


def test_password_feedback_browser_live_advice(api,person,page,base_url):
    page.goto(base_url+'/ui/reset#token='+invitation(api,person))
    password=page.get_by_label('New password',exact=True)
    password.fill('short')
    expect(page.locator('#new-password-feedback')).to_contain_text('between 10 and 128')
    password.fill('passwordpasswordpassword')
    expect(page.locator('#new-password-feedback')).not_to_be_empty()
    password.fill('Tundra-lantern-jigsaw-comet-'+uuid4().hex)
    expect(page.locator('#new-password-feedback')).to_have_text('This password meets the current requirements.')
    password.fill('')
    expect(page.locator('#new-password-feedback')).to_be_empty()
    assert api.get('/api/v1/persons/'+person['uuid']+'/credentials').json()==[]
    page.get_by_role('button',name='Cancel changes',exact=True).click()


def test_password_feedback_cli_private_prompt(api,anonymous,person,base_url,tmp_path):
    import os, subprocess, sys
    account=enroll(api,anonymous,person);logged=login(anonymous,account);login(anonymous,account,reauth=True)
    secret='Garnet-asteroid-marble-harbor-'+uuid4().hex
    env=dict(os.environ,DGP_URL=base_url,DGP_CA='/run/dgp/ca.crt',DGP_API_TOKEN=logged['token'],DGP_SESSION_DIR=str(tmp_path))
    command=[sys.executable,'/tests/client/dgpctl.py','person','credential','update',person['uuid']]
    result=subprocess.run(command,env=env,input='strength\nprimary\n'+secret+'\ncancel\n',text=True,capture_output=True,timeout=30)
    assert result.returncode==0,result.stderr
    assert '"valid": true' in result.stdout
    assert secret not in result.stdout+result.stderr
    assert len(api.get('/api/v1/persons/'+person['uuid']+'/credentials').json())==1


def test_password_feedback_browser_discards_late_response(api,person,page,base_url):
    pending=[]
    def delay(route):
        pending.append((route,route.fetch()))
    page.route('**/credential-updates/current/password-feedback',delay)
    page.goto(base_url+'/ui/reset#token='+invitation(api,person))
    password=page.get_by_label('New password',exact=True)
    password.fill('Tundra-lantern-jigsaw-comet-'+uuid4().hex)
    for _ in range(50):
        if len(pending)==1:break
        page.wait_for_timeout(100)
    assert len(pending)==1
    password.fill('short')
    for _ in range(50):
        if len(pending)==2:break
        page.wait_for_timeout(100)
    assert len(pending)==2
    pending[1][0].fulfill(response=pending[1][1])
    expect(page.locator('#new-password-feedback')).to_contain_text('between 10 and 128')
    pending[0][0].fulfill(response=pending[0][1])
    page.wait_for_timeout(200)
    expect(page.locator('#new-password-feedback')).to_contain_text('between 10 and 128')
