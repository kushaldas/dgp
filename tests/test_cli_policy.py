"""Structured CLI policy operations use the existing live HTTPS authority and revisions."""
from uuid import uuid4
from test_cli import run_cli
from test_auth import enroll, login, grant
from test_groups import create_group, replace_members


def test_cli_policy_setters_preserve_other_fields_and_reset(api,person,base_url,token,tmp_path):
    group=create_group(api)
    def command(operation,*values,expected=0):
        return run_cli(base_url,tmp_path,'group','account-policy',operation,group['name'],*values,token=token,expected=expected)
    assert command('show')['policy'] is None
    assert command('enable')['policy'] is not None
    assert command('auth-expiry','3600')['policy']['auth_expiry']==3600
    assert command('privilege-expiry','120')['policy']['auth_expiry']==3600
    assert command('password-minimum-length','24')['policy']['privilege_expiry']==120
    assert command('allow-primary-cred-fallback','true')['policy']['allow_primary_cred_fallback']
    assert command('limit-search-max-results','75')['policy']['limit_search_max_results']==75
    assert command('limit-search-max-filter-test','150')['policy']['limit_search_max_filter_test']==150
    assert command('credential-type-minimum','passkey')['policy']['credential_type_minimum']=='passkey'
    assert command('webauthn-attestation-ca-list','first','second')['policy']['webauthn_attestation_ca_list']==['first','second']
    current=api.get('/api/v1/groups/'+group['uuid']).json()
    assert replace_members(api,current,[person['uuid']]).status==200
    effective=api.get('/api/v1/entries/'+person['uuid']+'/policy').json()
    assert effective['auth_expiry']==3600 and effective['password_minimum_length']==24
    assert command('reset-auth-expiry')['policy']['auth_expiry'] is None
    assert command('show')['policy']['password_minimum_length']==24
    command('privilege-expiry','3601',expected=1)
    assert command('show')['policy']['privilege_expiry']==120
    assert command('webauthn-attestation-ca-list')['policy']['webauthn_attestation_ca_list']==[]
    assert command('reset-webauthn-attestation-ca-list')['policy']['webauthn_attestation_ca_list'] is None
    assert command('disable')['policy'] is None


def test_cli_policy_requires_role_and_live_write_window(api,anonymous,person,base_url,tmp_path):
    group=create_group(api);account=enroll(api,anonymous,person);session=login(anonymous,account)
    grant(api,person,'idm_account_policy_admins')
    run_cli(base_url,tmp_path,'group','account-policy','auth-expiry',group['name'],'600',token=session['token'],expected=1)
    login(anonymous,account,reauth=True)
    result=run_cli(base_url,tmp_path,'group','account-policy','auth-expiry',group['name'],'600',token=session['token'])
    assert result['policy']['auth_expiry']==600
    # Policy authority does not imply domain configuration authority.
    run_cli(base_url,tmp_path,'system','domain','set-displayname','Not allowed',token=session['token'],expected=1)


def test_cli_domain_branding_and_explicit_denied_name_replacement(api,base_url,token,tmp_path):
    def command(*args):return run_cli(base_url,tmp_path,'system',*args,token=token)
    original=command('domain','show');names=command('denied-names','list')['names']
    try:
        command('domain','set-displayname','CLI test directory')
        command('domain','set-allow-easter-eggs','false')
        current=command('domain','show')
        assert current['display_name']=='CLI test directory' and not current['allow_easter_eggs']
        assert current['hmac_name_feature']==original['hmac_name_feature']
        image=tmp_path/'mark.svg';image.write_text('<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24"><rect width="24" height="24" fill="blue"/></svg>')
        command('domain','set-image',str(image));assert command('domain','show')['has_image']
        command('domain','remove-image');assert not command('domain','show')['has_image']
        blocked='blocked_'+uuid4().hex;command('denied-names','set',blocked)
        assert command('denied-names','list')['names']==[blocked]
        assert api.post('/api/v1/persons',data={'name':blocked,'display_name':'Blocked'}).status==400
        command('denied-names','set');assert command('denied-names','list')['names']==[]
    finally:
        current=api.get('/api/v1/system/domain').json()
        assert api.put('/api/v1/system/domain',data={**{key:original[key] for key in ('display_name','allow_easter_eggs','hmac_name_feature')},'revision':current['revision']}).status==200
        assert api.put('/api/v1/system/denied-names',data={'names':names}).status==204


def test_cli_schema_catalog_and_download_alias(base_url,token,tmp_path):
    classes=run_cli(base_url,tmp_path,'schema','class','list',token=token)
    assert {'PersonInput','GroupInput','ServiceInput','Policy'} <= {entry['name'] for entry in classes}
    person=run_cli(base_url,tmp_path,'schema','class','get','PersonInput',token=token)
    assert person['schema']['properties']['mail']['type']=='array'
    fields=run_cli(base_url,tmp_path,'schema','attribute','search','mail',token=token)
    assert fields and all(field['attribute']=='mail' for field in fields)
    assert run_cli(base_url,tmp_path,'schema','attribute','search','MAIL',token=token)==fields
    assert run_cli(base_url,tmp_path,'schema','attribute','search','ails',token=token)==[]
    run_cli(base_url,tmp_path,'schema','class','get','Missing',token=token,expected=1)
    assert run_cli(base_url,tmp_path,'system','api','download-schema',token=token)['openapi']=='3.1.0'
