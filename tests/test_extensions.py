"""Real custom schema and attribute authority on existing directory identities."""
from concurrent.futures import ThreadPoolExecutor
from uuid import uuid4
import json
import pytest
from test_auth import enroll, login, grant
from test_groups import create_group, replace_members
from test_cli import run_cli
from test_services import owner


def definition(api, kind, config, name=None):
    name = name or 'x_' + uuid4().hex
    # UUID hex can begin with a digit; names require a letter after the prefix.
    if name[2].isdigit(): name = 'x_f' + name[2:]
    path = '/api/v1/system/access-controls' if kind == 'profile' else '/api/v1/schema/' + ('classes' if kind == 'class' else 'attributes')
    response = api.post(path, data={'name':name,'config':config})
    assert response.status == 201, response.text()
    return response.json()


@pytest.fixture
def catalog(api):
    public = definition(api,'attribute',{'description':'Team display','syntax':'string','max_length':80})
    private = definition(api,'attribute',{'description':'Internal cost code','syntax':'integer'})
    cls = definition(api,'class',{'description':'Employee metadata','base':'person','attributes':[public['name'],private['name']],'required':[public['name']]})
    yield public, private, cls
    # Definitions remain for dependency/restart verification; each test owns unique names.


def extension(api, person, catalog):
    public, private, cls = catalog
    path = '/api/v1/entries/' + person['uuid'] + '/extensions'
    response = api.patch(path, data={'revision':0,'classes':[cls['name']],'attributes':{public['name']:'Alpha',private['name']:42}})
    assert response.status == 200, response.text()
    return path, response.json()


def profile(api, receiver, catalog, **target):
    public, private, cls = catalog
    return definition(api,'profile',{'description':'Scoped metadata support','receiver':receiver['uuid'],'target':{'kind':'person',**target},'read':[public['name']],'write':[public['name']]})


def test_extensions_schema_values_revisions_and_dependency_guards(api, person, catalog):
    public, private, cls = catalog
    path, current = extension(api,person,catalog)
    assert current['revision'] == 1 and current['attributes'][private['name']] == 42
    assert api.patch(path,data={'revision':0,'attributes':{public['name']:'Stale'}}).status == 409
    for value in [True, '42', 1.5, {}, [], 2**64]:
        assert api.patch(path,data={'revision':1,'attributes':{private['name']:value}}).status == 400
    assert api.patch(path,data={'revision':1,'attributes':{public['name']:None}}).status == 400
    assert api.patch(path,data={'revision':1,'classes':[]}).status == 400
    assert api.patch(path,data={'revision':1,'attributes':{'system_admins':True}}).status == 403
    base = '/api/v1/schema/attributes/' + public['name']
    assert api.put(base,data={'revision':1,'config':dict(public['config'],max_length=4)}).status == 400
    assert api.get(base).json()['revision'] == 1
    assert api.delete(base,params={'revision':1}).status == 400
    assert api.delete('/api/v1/schema/classes/' + cls['name'],params={'revision':1}).status == 400
    assert api.patch(path,data={'revision':1,'attributes':{public['name']:'Beta'}}).json()['attributes'][private['name']] == 42
    assert api.patch(path,data={'revision':2,'classes':[],'attributes':{public['name']:None,private['name']:None}}).status == 200
    assert api.delete('/api/v1/schema/classes/' + cls['name'],params={'revision':1}).status == 204
    assert api.delete(base,params={'revision':1}).status == 204
    assert api.post('/api/v1/schema/attributes',data={'name':public['name'],'config':public['config']}).status == 409


def test_extensions_live_field_projection_and_target_membership(api, anonymous, person, catalog):
    account=enroll(api,anonymous,person);login(anonymous,account)
    target=api.post('/api/v1/persons',data={'name':'ext_'+uuid4().hex,'display_name':'Target'}).json()
    path,current=extension(api,target,catalog)
    assert anonymous.get(path).status == 403
    receiver=create_group(api);target_group=create_group(api)
    assert replace_members(api,receiver,[person['uuid']]).status == 200
    assert replace_members(api,target_group,[target['uuid']]).status == 200
    rule=profile(api,receiver,catalog,memberof=target_group['uuid'])
    public,private,cls=catalog
    projected=anonymous.get(path).json()
    assert projected['attributes']=={public['name']:'Alpha'}
    assert anonymous.patch(path,data={'revision':1,'attributes':{public['name']:'Beta'}}).status == 403
    login(anonymous,account,reauth=True)
    assert anonymous.patch(path,data={'revision':1,'attributes':{private['name']:7}}).status == 403
    response=anonymous.patch(path,data={'revision':1,'attributes':{public['name']:'Beta'}})
    assert response.status == 200 and response.json()['attributes']=={public['name']:'Beta'}
    assert api.get(path).json()['attributes'][private['name']] == 42
    assert anonymous.patch(path,data={'revision':2,'classes':[],'attributes':{public['name']:None}}).status == 403
    target_group=api.get('/api/v1/groups/'+target_group['uuid']).json()
    assert replace_members(api,target_group,[]).status == 200
    assert anonymous.get(path).status == 403
    assert anonymous.patch(path,data={'revision':2,'attributes':{public['name']:'Gone'}}).status == 403
    # Attribute read authority never expands the ordinary person PII projection.
    assert 'legal_name' not in anonymous.get('/api/v1/persons/'+target['uuid']).json()


def test_extensions_class_removal_does_not_reveal_hidden_values(api, anonymous, person, catalog):
    public, private, cls = catalog
    account = enroll(api, anonymous, person); login(anonymous, account); login(anonymous, account, reauth=True)
    receiver = create_group(api)
    assert replace_members(api, receiver, [person['uuid']]).status == 200
    definition(api, 'profile', {'description': 'Class support', 'receiver': receiver['uuid'], 'target': {'kind': 'person'},
                                'read': [public['name']], 'write': [public['name']], 'assign_classes': True})
    hidden = api.post('/api/v1/persons', data={'name': 'ext_' + uuid4().hex, 'display_name': 'Hidden value'}).json()
    absent = api.post('/api/v1/persons', data={'name': 'ext_' + uuid4().hex, 'display_name': 'No value'}).json()
    extension(api, hidden, catalog)
    path = '/api/v1/entries/' + absent['uuid'] + '/extensions'
    assert api.patch(path, data={'revision': 0, 'classes': [cls['name']], 'attributes': {public['name']: 'Alpha'}}).status == 200
    # The same response whether or not an unreadable value is stored.
    for target in (hidden, absent):
        path = '/api/v1/entries/' + target['uuid'] + '/extensions'
        assert anonymous.patch(path, data={'revision': 1, 'classes': [], 'attributes': {public['name']: None}}).status == 403
        assert api.get(path).json()['revision'] == 1


def test_extensions_schema_and_profile_admin_separation(api,anonymous,person,catalog):
    account=enroll(api,anonymous,person);login(anonymous,account)
    grant(api,person,'idm_schema_admins')
    config={'description':'Schema role test','syntax':'boolean'}
    body={'name':'x_bool_'+uuid4().hex,'config':config}
    assert anonymous.post('/api/v1/schema/attributes',data=body).status == 403
    login(anonymous,account,reauth=True)
    assert anonymous.post('/api/v1/schema/attributes',data=body).status == 201
    assert anonymous.get('/api/v1/system/access-controls').status == 403
    target=api.post('/api/v1/persons',data={'name':'ext_'+uuid4().hex,'display_name':'Target'}).json()
    path,_=extension(api,target,catalog)
    assert anonymous.get(path).status == 403
    for name in ['name','person','system_admins','x_1bad','x_BAD']:
        assert anonymous.post('/api/v1/schema/attributes',data={'name':name,'config':config}).status == 400
    receiver=create_group(api)
    grant(api,person,'idm_access_control_admins')
    rule=profile(anonymous,receiver,catalog,entries=[target['uuid']])
    assert anonymous.get('/api/v1/system/access-controls/'+rule['name']).status == 200
    assert anonymous.get(path).status == 403


def test_extensions_protected_target_and_source_guards(api,anonymous,person,catalog,playwright,base_url,db):
    from test_sync import new_source,user,send,settings
    account=enroll(api,anonymous,person);login(anonymous,account);login(anonymous,account,reauth=True)
    receiver=create_group(api);assert replace_members(api,receiver,[person['uuid']]).status == 200
    profile(api,receiver,catalog)
    target=api.post('/api/v1/persons',data={'name':'ext_'+uuid4().hex,'display_name':'Target'}).json()
    path,_=extension(api,target,catalog)
    assert anonymous.get(path).status == 200
    grant(api,target,'system_admins')
    assert anonymous.get(path).status == 403
    source,client,_=new_source(api,playwright,base_url)
    try:
        record=user(); assert send(client,[record]).status == 200
        imported={'uuid':record['data']['externalId']}
        public,private,cls=catalog
        endpoint='/api/v1/entries/'+imported['uuid']+'/extensions'
        payload={'revision':0,'classes':[cls['name']],'attributes':{public['name']:'Imported'}}
        assert api.patch(endpoint,data=payload).status == 403
        settings(api,source,['custom_attributes'])
        assert api.patch(endpoint,data=payload).status == 200
        settings(api,source,[])
        assert api.patch(endpoint,data={'revision':1,'attributes':{public['name']:'No'}}).status == 403
        with pytest.raises(Exception) as rejected:
            db.execute('UPDATE entry_extension SET attributes=%s WHERE entry_id=%s',(json.dumps({public['name']:'No'}),imported['uuid']))
        assert rejected.value.sqlstate == 'DG001'
    finally:client.dispose()


def test_extensions_service_token_ceiling_and_live_profile_removal(api, anonymous, owner, person, catalog, playwright, base_url):
    from test_services import service, token
    machine=service(api,owner)
    early=token(anonymous,machine,readwrite=True)
    receiver=create_group(api)
    assert replace_members(api,receiver,[machine['uuid']]).status == 200
    current=token(anonymous,machine,readwrite=True)
    readonly=token(anonymous,machine)
    target=api.post('/api/v1/persons',data={'name':'ext_'+uuid4().hex,'display_name':'Target'}).json()
    path,_=extension(api,target,catalog)
    rule=profile(api,receiver,catalog,entries=[target['uuid']])
    clients=[playwright.request.new_context(base_url=base_url,extra_http_headers={'Authorization':'Bearer '+value['token']}) for value in (early,current,readonly)]
    try:
        public=catalog[0]['name']
        assert clients[0].get(path).status == 403
        assert clients[1].get(path).json()['attributes']=={public:'Alpha'}
        assert clients[2].get(path).status == 200
        assert clients[2].patch(path,data={'revision':1,'attributes':{public:'No'}}).status == 403
        assert clients[1].patch(path,data={'revision':1,'attributes':{public:'Machine'}}).status == 200
        assert api.delete('/api/v1/system/access-controls/'+rule['name'],params={'revision':1}).status == 204
        assert clients[1].get(path).status == 403
        assert clients[1].patch(path,data={'revision':2,'attributes':{public:'No'}}).status == 403
    finally:
        for client in clients:client.dispose()


def test_extensions_class_types_multivalues_and_recycled_schema_guards(api,person):
    flag=definition(api,'attribute',{'description':'Typed flag','syntax':'boolean'})
    references=definition(api,'attribute',{'description':'Typed reference values','syntax':'uuid','multivalue':True,'max_items':2})
    cls=definition(api,'class',{'description':'Typed values','base':'person','attributes':[flag['name'],references['name']]})
    path='/api/v1/entries/'+person['uuid']+'/extensions'
    values={flag['name']:True,references['name']:[person['uuid']]}
    assert api.patch(path,data={'revision':0,'classes':[cls['name']],'attributes':values}).status == 200
    for invalid in [[], ['not-a-uuid'],[person['uuid'],person['uuid']],[str(uuid4()) for _ in range(3)]]:
        assert api.patch(path,data={'revision':1,'attributes':{references['name']:invalid}}).status == 400
    group=create_group(api)
    assert api.patch('/api/v1/entries/'+group['uuid']+'/extensions',data={'revision':0,'classes':[cls['name']]}).status == 400
    assert api.delete('/api/v1/persons/'+person['uuid'],params={'revision':person['revision']}).status == 200
    assert api.get(path).status == 404
    assert api.put('/api/v1/schema/attributes/'+flag['name'],data={'revision':1,'config':dict(flag['config'],syntax='integer')}).status == 400
    current=api.get('/api/v1/recycle-bin/'+person['uuid']).json()
    assert api.post('/api/v1/recycle-bin/'+person['uuid']+'/revive',params={'revision':current['revision']}).status == 200
    assert api.get(path).json()['attributes']==values


def test_extensions_concurrent_patches_have_one_revision_winner(api,person,catalog,base_url,token):
    import ssl
    import urllib.error
    import urllib.request
    path,_=extension(api,person,catalog)
    public=catalog[0]['name']
    def patch(value):
        request=urllib.request.Request(base_url+path,method='PATCH',data=json.dumps({'revision':1,'attributes':{public:value}}).encode(),headers={'Authorization':'Bearer '+token,'Content-Type':'application/json'})
        try:
            with urllib.request.urlopen(request,context=ssl.create_default_context(cafile='/run/dgp/ca.crt'),timeout=15) as result:return result.status
        except urllib.error.HTTPError as error:return error.code
    with ThreadPoolExecutor(max_workers=2) as workers:
        statuses=list(workers.map(patch,['One','Two']))
    assert sorted(statuses)==[200,409]
    current=api.get(path).json()
    assert current['revision']==2 and current['attributes'][public] in ['One','Two']


def test_extensions_cli_configuration_and_schema_discovery(api,person,base_url,token,tmp_path):
    def command(*args):return run_cli(base_url,tmp_path,*args,token=token)
    def config(name,value):
        path=tmp_path/name;path.write_text(json.dumps(value));return str(path)
    attribute='x_cli_'+uuid4().hex;cls='x_class_'+uuid4().hex
    definition={'description':'CLI attribute','syntax':'string','max_length':40}
    created=command('schema','attribute','create',attribute,config('attribute.json',definition))
    assert created['revision']==1
    class_config={'description':'CLI class','base':'person','attributes':[attribute]}
    command('schema','class','create',cls,config('class.json',class_config))
    assert command('schema','class','get',cls)['config']==class_config
    assert any(value['name']==cls for value in command('schema','class','list'))
    assert any(value['attribute']==attribute for value in command('schema','attribute','search',attribute))
    document=api.get('/api/v1/schema').json()
    assert document[cls]['properties'][attribute]['maxLength']==40
    patch=config('patch.json',{'classes':[cls],'attributes':{attribute:'From CLI'}})
    changed=command('person','extensions','patch',person['name'],patch,'--revision','0')
    assert changed['revision']==1
    assert command('person','extensions','show',person['name'])['attributes']=={attribute:'From CLI'}
    receiver=create_group(api)
    rule_name='x_profile_'+uuid4().hex
    rule={'description':'CLI rule','receiver':receiver['uuid'],'target':{'kind':'person'},'read':[attribute]}
    command('system','access-control','create',rule_name,config('profile.json',rule))
    assert command('system','access-control','get',rule_name)['config']==rule
    assert any(value['name']==rule_name for value in command('system','access-control','list'))
    command('system','access-control','delete',rule_name,'--revision','1')
    command('schema','attribute','update',attribute,config('update.json',dict(definition,max_length=80)),'--revision','1')
    assert command('schema','attribute','get',attribute)['revision']==2


def test_extensions_existing_manager_delegation_and_high_group_boundary(api,anonymous,owner,person):
    from test_services import service
    field=definition(api,'attribute',{'description':'Delegated field','syntax':'string'})
    group_class=definition(api,'class',{'description':'Group extension','base':'group','attributes':[field['name']]})
    service_class=definition(api,'class',{'description':'Service extension','base':'service','attributes':[field['name']]})
    group=create_group(api,entry_managed_by=person['uuid']);machine=service(api,owner)
    for entry,cls in [(group,group_class),(machine,service_class)]:
        path='/api/v1/entries/'+entry['uuid']+'/extensions'
        response=anonymous.patch(path,data={'revision':0,'classes':[cls['name']],'attributes':{field['name']:'Managed'}})
        assert response.status == 200,response.text()
        assert anonymous.get(path).json()['attributes']=={field['name']:'Managed'}
    grant(api,group,'idm_high_privilege')
    path='/api/v1/entries/'+group['uuid']+'/extensions'
    assert anonymous.get(path).status == 403
    grant(api,person,'idm_group_admins')
    assert anonymous.patch(path,data={'revision':1,'attributes':{field['name']:'Denied'}}).status == 403
    grant(api,person,'idm_access_control_admins')
    assert anonymous.patch(path,data={'revision':1,'attributes':{field['name']:'Authorized'}}).status == 200


def test_extensions_write_only_values_and_stable_receiver_identity(api,anonymous,person,catalog):
    account=enroll(api,anonymous,person);login(anonymous,account);login(anonymous,account,reauth=True)
    receiver=create_group(api);assert replace_members(api,receiver,[person['uuid']]).status == 200
    target=api.post('/api/v1/persons',data={'name':'ext_'+uuid4().hex,'display_name':'Target'}).json()
    path,_=extension(api,target,catalog)
    public,private,_=catalog
    rule=definition(api,'profile',{'description':'Write without disclosure','receiver':receiver['uuid'],'target':{'kind':'person','entries':[target['uuid']]},'write':[private['name']]})
    assert anonymous.get(path).json()['attributes']=={}
    response=anonymous.patch(path,data={'revision':1,'attributes':{private['name']:1234567}})
    assert response.status == 200 and response.json()['attributes']=={}
    assert '1234567' not in response.text()
    assert api.get(path).json()['attributes'][private['name']] == 1234567
    original=receiver['name']
    receiver=api.get('/api/v1/groups/'+receiver['uuid']).json()
    renamed=api.patch('/api/v1/groups/'+receiver['uuid'],params={'revision':receiver['revision']},data={'name':'renamed_'+uuid4().hex})
    assert renamed.status == 200
    assert anonymous.get(path).status == 200
    assert api.delete('/api/v1/groups/'+receiver['uuid'],params={'revision':renamed.json()['revision']}).status == 200
    replacement=create_group(api,name=original)
    assert replace_members(api,replacement,[person['uuid']]).status == 200
    assert anonymous.get(path).status == 403
    assert anonymous.patch(path,data={'revision':2,'attributes':{private['name']:99}}).status == 403
