"""Explicit public selection cannot inherit cached or environment credentials."""
from uuid import uuid4
from test_auth import enroll
from test_cli import run_cli
from test_groups import create_group, replace_members


def test_anonymous_cli_reports_live_identity_without_a_session(api,anonymous,base_url,tmp_path,token):
    value=anonymous.get('/api/v1/public/session')
    assert value.status==200
    assert value.json()=={'uuid':api.get('/api/v1/system/anonymous').json()['uuid'],'name':'anonymous','authenticated':False,'writable':False}
    assert 'set-cookie' not in value.headers
    assert anonymous.get('/api/v1/public/session',headers={'Authorization':'Bearer invalid'}).status==401
    assert api.get('/api/v1/public/session').status==401
    # Public selection works even when the session path cannot be a directory.
    inaccessible=tmp_path/'not-a-directory';inaccessible.write_text('leave unchanged')
    assert run_cli(base_url,inaccessible,'self','whoami',name='anonymous',token=token)==value.json()
    assert run_cli(base_url,inaccessible,'login',name='anonymous',token='invalid')==value.json()
    assert inaccessible.read_text()=='leave unchanged'
    assert len(list(tmp_path.iterdir()))==1


def test_anonymous_cli_preserves_named_cache_and_filters_privileged_reads(api,anonymous,person,base_url,tmp_path,token):
    enrolled=enroll(api,anonymous,person)
    run_cli(base_url,tmp_path,'login',name=person['name'],password=enrolled['password'],code=enrolled['codes'].pop())
    files=list(tmp_path.glob('*.json'));assert len(files)==1
    before=files[0].read_bytes()
    # Both cache and environment hold usable credentials. Explicit anonymous wins.
    value=run_cli(base_url,tmp_path,'person','get',person['name'],name='anonymous',token=token)
    assert set(value)=={'uuid','name','display_name','memberof'}
    assert value['uuid']==person['uuid']
    assert 'legal_name' not in value and 'mail' not in value and 'name_history' not in value
    run_cli(base_url,tmp_path,'login',name='anonymous',token=token)
    assert files[0].read_bytes()==before
    assert run_cli(base_url,tmp_path,'self','whoami')['person']==person['uuid']
    # A missing named credential never triggers anonymous fallback.
    run_cli(base_url,tmp_path,'person','get',person['name'],name='missing_account',expected=1)
    run_cli(base_url,tmp_path,'person','get',person['name'],token='invalid',expected=1)


def test_anonymous_cli_search_members_raw_and_mutation_rejection(api,person,base_url,tmp_path,token):
    group=create_group(api,mail=['private@example.test'])
    assert replace_members(api,group,[person['uuid']]).status==200
    matches=run_cli(base_url,tmp_path,'person','search',person['name'],name='anonymous',token='invalid')
    assert [item['uuid'] for item in matches]==[person['uuid']]
    assert run_cli(base_url,tmp_path,'person','search','%',name='anonymous')==[]
    found=run_cli(base_url,tmp_path,'group','get',group['uuid'],name='anonymous')
    assert 'mail' not in found
    members=run_cli(base_url,tmp_path,'group','list-members',group['name'],name='anonymous')
    assert [item['uuid'] for item in members]==[person['uuid']]
    assert run_cli(base_url,tmp_path,'raw','GET','/api/v1/public/persons/'+person['uuid'],name='anonymous')['uuid']==person['uuid']
    for arguments in [
        ('person','create','denied_'+uuid4().hex,'Denied'),
        ('person','update',person['name'],'--displayname','Denied'),
        ('person','delete',person['name']),
        ('reauth',),('session','list'),('service-account','list'),
        ('raw','GET','/api/v1/persons'),('raw','POST','/api/v1/public/session'),
    ]:
        run_cli(base_url,tmp_path,*arguments,name='anonymous',token=token,expected=1)
    assert api.put('/api/v1/entries/'+person['uuid']+'/posix',data={'revision':0}).status==200
    unix=run_cli(base_url,tmp_path,'person','posix','show',person['name'],name='anonymous',token=token)
    assert unix['uuid']==person['uuid'] and unix['gidnumber']>0
    assert not {'mail','legal_name','name_history','material'}.intersection(unix)
    assert not list(tmp_path.iterdir())


def test_anonymous_cli_rechecks_disabled_and_future_validity(api,anonymous,person,base_url,tmp_path,token):
    old=api.get('/api/v1/system/anonymous').json()
    try:
        for validity in ({'expires_at':'2000-01-01T00:00:00Z'},{'valid_from':'2100-01-01T00:00:00Z'}):
            assert api.put('/api/v1/system/anonymous',data=validity).status==204
            assert anonymous.get('/api/v1/public/session').status==401
            for arguments in [('self','whoami'),('login',),('person','get',person['name']),('group','list')]:
                run_cli(base_url,tmp_path,*arguments,name='anonymous',token=token,expected=1)
        assert not list(tmp_path.iterdir())
    finally:
        assert api.put('/api/v1/system/anonymous',data={key:old[key] for key in ('valid_from','expires_at')}).status==204
    assert run_cli(base_url,tmp_path,'self','whoami',name='anonymous')['name']=='anonymous'
