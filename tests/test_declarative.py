"""Local assertion files reconcile atomically without carrying credential material."""
import json
from pathlib import Path
from uuid import uuid4
import pytest
from test_sync import sync, user, send, settings, person_input


@pytest.fixture
def declarations():
    root=Path('/data/migrations.d')
    written=[]
    def write(name,document):
        path=root/name
        path.write_text(document if isinstance(document,str) else json.dumps(document))
        written.append(path)
        return path
    yield write
    for path in written:path.unlink(missing_ok=True)


def reload(api,expected=200):
    response=api.post('/api/v1/system/entries/reload')
    assert response.status==expected,response.text()
    return response.json()


def test_declarative_order_references_services_oauth_and_hashes(api,declarations):
    person,group,service,client=[str(uuid4()) for _ in range(4)]
    suffix=uuid4().hex[:12]
    person_name='decl_person_'+suffix; group_name='decl_group_'+suffix
    first=declarations('10-'+suffix+'.hjson',f'''{{
      // Account definitions precede group assertions.
      id: {uuid4()}
      assertions: [{{
        state: present
        id: {person}
        class: ["person", "account"]
        name: {person_name}
        displayname: Declared Person
        mail: ["declared@example.test"]
      }}]
    }}''')
    declarations('20-'+suffix+'.json',{'id':str(uuid4()),'assertions':[
        {'state':'present','id':group,'class':['group'],'name':group_name,'member':[person_name]},
        {'state':'present','id':service,'class':['service_account','account'],'name':'decl_service_'+suffix,'displayname':'Declared Service','entry_managed_by':person_name},
        {'state':'present','id':client,'class':['oauth2'],'name':'decl_client_'+suffix,'config':{'display_name':'Declared Client','redirect_uris':['https://application.example.test/callback'],'scope_map':{group_name:['openid']}}},
    ]})
    assert reload(api)['applied']==2
    assert api.get('/api/v1/groups/'+group+'/members').json()['items'][0]['uuid']==person
    app=api.get('/api/v1/system/oauth2/decl_client_'+suffix).json()
    assert app['uuid']==client and app['config']['scope_map']=={group:['openid']}
    assert api.get('/api/v1/service-accounts/'+service).json()['entry_managed_by']==person
    p,data=person_input(api,person,display_name='Manual change')
    assert api.put(f'/api/v1/persons/{person}?revision={p["revision"]}',data=data).status==200
    assert reload(api)['applied']==0
    assert api.get('/api/v1/persons/'+person).json()['display_name']=='Manual change'
    first.write_text(first.read_text()+'\n// Changed content is reconciled once.\n')
    assert reload(api)['applied']==1
    assert api.get('/api/v1/persons/'+person).json()['display_name']=='Declared Person'
    assert reload(api)['applied']==0


def test_declarative_null_absent_and_rollback(api,declarations,db):
    person=str(uuid4());migration=str(uuid4());suffix=uuid4().hex[:12]
    value={'id':migration,'assertions':[{'state':'present','id':person,'class':['person','account'],'name':'decl_'+suffix,'displayname':'Initial','mail':['initial@example.test']}]}
    path=declarations('50-'+suffix+'.json',value)
    assert reload(api)['applied']==1
    value['assertions']=[{'state':'present','id':person,'mail':None}]
    path.write_text(json.dumps(value));reload(api)
    p=api.get('/api/v1/persons/'+person).json()
    assert p['display_name']=='Initial' and p['mail']==[]
    before=db.execute('SELECT digest FROM entry_migration WHERE id=%s',(migration,)).fetchone()[0]
    invalid=str(uuid4())
    value['assertions']=[{'state':'present','id':person,'displayname':'Should roll back'},
        {'state':'present','id':invalid,'class':['person'],'name':'invalid_'+suffix,'displayname':'Invalid','password_hash':'must-not-be-asserted'}]
    path.write_text(json.dumps(value));reload(api,400)
    assert api.get('/api/v1/persons/'+person).json()['display_name']=='Initial'
    assert api.get('/api/v1/persons/'+invalid).status==404
    assert db.execute('SELECT digest FROM entry_migration WHERE id=%s',(migration,)).fetchone()[0]==before
    value['assertions']=[{'state':'absent','id':person}]
    path.write_text(json.dumps(value));reload(api)
    assert api.get('/api/v1/persons/'+person).status==404
    assert api.get('/api/v1/recycle-bin/'+person).status==200


def test_declarative_duplicate_ids_cycles_and_protected_entries(api,declarations):
    suffix=uuid4().hex[:12];migration=str(uuid4());entry=str(uuid4())
    first=declarations('10-'+suffix+'.json',{'id':migration,'assertions':[{'state':'present','id':entry,'class':['person'],'name':'decl_'+suffix,'displayname':'No partial apply'}]})
    second=declarations('20-'+suffix+'.json',{'id':migration,'assertions':[]})
    reload(api,400)
    assert api.get('/api/v1/persons/'+entry).status==404
    second.unlink()
    a,b=str(uuid4()),str(uuid4())
    first.write_text(json.dumps({'id':migration,'assertions':[
        {'state':'present','id':a,'class':['group'],'name':'decl_a_'+suffix,'member':['decl_b_'+suffix]},
        {'state':'present','id':b,'class':['group'],'name':'decl_b_'+suffix,'member':['decl_a_'+suffix]},
    ]}))
    reload(api,400);assert api.get('/api/v1/groups/'+a).status==404
    from test_auth import builtin
    first.write_text(json.dumps({'id':migration,'assertions':[{'state':'absent','id':builtin(api,'system_admins')['uuid']}]}))
    reload(api,403)
    first.unlink()
    declarations('invalid-name.json',{'id':migration,'assertions':[{'state':'absent','id':builtin(api,'system_admins')['uuid']}]})
    assert reload(api)['applied']==0


def test_declarative_respects_source_authority(api,declarations,sync):
    source,client,_=sync;entry=user();id=entry['data']['externalId']
    assert send(client,[entry]).status==200
    declarations('80-'+uuid4().hex+'.json',{'id':str(uuid4()),'assertions':[{'state':'present','id':id,'displayname':'Local configuration'}]})
    reload(api,403)
    assert api.get('/api/v1/persons/'+id).json()['display_name']=='Imported person'
    settings(api,source,['display_name'])
    assert reload(api)['applied']==1
    assert api.get('/api/v1/persons/'+id).json()['display_name']=='Local configuration'


def test_declarative_rejects_oauth_credentials_and_required_null(api, declarations):
    client = str(uuid4()); suffix = uuid4().hex[:12]
    value = {'id': str(uuid4()), 'assertions': [{
        'state': 'present', 'id': client, 'class': ['oauth2'],
        'name': 'declarative_client_' + suffix,
        'config': {'display_name': 'Declared', 'public': True, 'device_flow': True},
    }]}
    path = declarations('40-' + suffix + '.json', value)
    reload(api)
    assert api.get('/api/v1/system/oauth2/declarative_client_' + suffix).json()['config']['device_flow'] is True
    value['assertions'] = [{'state': 'present', 'id': client, 'config': {'device_flow': None}}]
    path.write_text(json.dumps(value)); reload(api)
    assert api.get('/api/v1/system/oauth2/declarative_client_' + suffix).json()['config']['device_flow'] is False
    value['assertions'] = [{'state': 'present', 'id': client, 'name': None}]
    path.write_text(json.dumps(value)); reload(api, 400)
    value['assertions'] = [{'state': 'present', 'id': client, 'config': {'secret': None}}]
    path.write_text(json.dumps(value)); reload(api, 400)
    value['assertions'] = [{'state': 'present', 'id': client, 'config': {'public': False}}]
    path.write_text(json.dumps(value)); reload(api, 400)
    assert api.get('/api/v1/system/oauth2/declarative_client_' + suffix).json()['config']['public'] is True


def test_declarative_reload_requires_elevated_platform_authority(api, declarations, anonymous, person, base_url, token, tmp_path):
    from test_auth import enroll, login, grant
    from test_cli import run_cli
    account = enroll(api, anonymous, person)
    grant(api, person, 'system_admins')
    login(anonymous, account)
    assert anonymous.post('/api/v1/system/entries/reload').status == 403
    login(anonymous, account, reauth=True)
    assert anonymous.post('/api/v1/system/entries/reload').status == 200
    assert run_cli(base_url, tmp_path, 'system', 'entries', 'reload', token=token)['applied'] == 0


def test_declarative_final_graph_and_concurrent_hash(api, declarations, base_url, token):
    from concurrent.futures import ThreadPoolExecutor
    from dgp_client import Client
    a, b = str(uuid4()), str(uuid4()); suffix = uuid4().hex[:12]
    value = {'id': str(uuid4()), 'assertions': [
        {'state': 'present', 'id': a, 'class': ['group'], 'name': 'declarative_a_' + suffix, 'member': [b]},
        {'state': 'present', 'id': b, 'class': ['group'], 'name': 'declarative_b_' + suffix},
    ]}
    path = declarations('60-' + suffix + '.json', value)
    def apply(_):
        return Client(base_url, '/run/dgp/ca.crt', token).request('POST', '/api/v1/system/entries/reload')['applied']
    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(apply, range(2))) == [0, 1]
    # The first replacement would temporarily form a cycle unless old edges are removed as a batch.
    value['assertions'] = [
        {'state': 'present', 'id': b, 'member': [a], 'entry_managed_by': a, 'policy': {'auth_expiry': 900}},
        {'state': 'present', 'id': a, 'member': None},
    ]
    path.write_text(json.dumps(value)); assert reload(api)['applied'] == 1
    assert api.get('/api/v1/groups/' + b + '/members').json()['items'][0]['uuid'] == a
    assert api.get('/api/v1/groups/' + a + '/members').json()['items'] == []
    assert api.get('/api/v1/groups/' + b).json()['entry_managed_by'] == a


def test_declarative_file_bounds_and_symlinks(api, declarations):
    path = declarations('70-' + uuid4().hex + '.json', ' ' * (2 * 1024 * 1024 + 1))
    reload(api, 400)
    path.unlink()
    path.symlink_to('/run/dgp/ca.crt')
    reload(api, 400)
