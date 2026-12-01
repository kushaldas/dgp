"""Experimental screens retain existing role checks and optimistic revisions."""
from uuid import uuid4
from playwright.sync_api import expect
from test_auth import enroll,login,grant
from test_groups import create_group,replace_members


def context(browser,client,base_url):
    result=browser.new_context(storage_state=client.storage_state());page=result.new_page();page.goto(base_url+'/ui/admin');return result,page


def test_admin_flag_and_readonly(api,anonymous,person,browser,base_url):
    account=enroll(api,anonymous,person);login(anonymous,account)
    browser_context,page=context(browser,anonymous,base_url)
    expect(page.get_by_role('heading',name='Profile',exact=True)).to_be_visible()
    expect(page.locator('#admin-nav')).to_be_hidden();browser_context.close()
    grant(api,person,'idm_ui_enable_experimental_features')
    browser_context,page=context(browser,anonymous,base_url)
    expect(page.get_by_role('heading',name='Administration',exact=True)).to_be_visible()
    expect(page.get_by_role('button',name='Create entry',exact=True)).to_be_disabled()
    assert page.locator('#admin-kind option[value=oauth2]').is_disabled()
    browser_context.close()


def test_admin_person_crud_preserves_unexposed_fields(api,anonymous,person,browser,base_url,person_data):
    account=enroll(api,anonymous,person)
    for role in ['idm_ui_enable_experimental_features','idm_people_admins']:grant(api,person,role)
    login(anonymous,account);login(anonymous,account,reauth=True)
    browser_context,page=context(browser,anonymous,base_url)
    page.get_by_role('button',name='Create entry',exact=True).click()
    name='ui_'+uuid4().hex;page.locator('#admin-details').get_by_label('Entry name',exact=True).fill(name);page.locator('#admin-details').get_by_label('Display name',exact=True).fill('UI Person')
    page.locator('#admin-details').get_by_label('Legal name',exact=True).fill('Private Name');page.locator('#admin-details').get_by_label('Entry email addresses',exact=True).fill('one@example.org\ntwo@example.org')
    page.get_by_role('button',name='Save entry',exact=True).click();expect(page.get_by_role('status')).to_have_text('Entry saved.')
    record=api.get('/api/v1/persons',params={'q':name}).json()['items'][0]
    assert record['legal_name']=='Private Name' and record['mail']==['one@example.org','two@example.org']
    page.locator('#admin-details').get_by_label('Display name',exact=True).fill('Updated Person');page.get_by_role('button',name='Save entry',exact=True).click()
    expect(page.locator('#admin-identity')).to_contain_text('Revision 2')
    record=api.get('/api/v1/persons/'+record['uuid']).json();assert record['display_name']=='Updated Person' and record['mail'][0]=='one@example.org'
    # A separate writer advances the revision; the form must not silently overwrite it.
    assert api.put('/api/v1/persons/'+record['uuid']+'?revision=2',data={k:record[k] for k in ['name','display_name','legal_name','mail','valid_from','expires_at']}).status==200
    page.locator('#admin-details').get_by_label('Display name',exact=True).fill('Stale edit');page.get_by_role('button',name='Save entry',exact=True).click();expect(page.get_by_role('alert')).to_be_visible()
    assert api.get('/api/v1/persons/'+record['uuid']).json()['display_name']=='Updated Person'
    # Open a fresh snapshot through the list before confirming deletion.
    page.get_by_role('button',name='Reload entry',exact=True).click()
    page.locator('#admin-details').get_by_label('Type the entry name to delete it',exact=True).fill(name);page.get_by_role('button',name='Delete entry',exact=True).click()
    expect(page.get_by_role('status')).to_have_text('Entry deleted.')
    assert api.get('/api/v1/persons/'+record['uuid']).status==404
    page.get_by_role('button',name='Credentials',exact=True).click();page.get_by_role('button',name='Manage credentials',exact=True).click()
    page.get_by_label('Replacement label',exact=True).fill('Unsaved label');page.get_by_role('button',name='Stage label',exact=True).click()
    expect(page.locator('#pending-list')).to_contain_text('Unsaved label')
    page.get_by_role('button',name='Administration',exact=True).click();expect(page.get_by_role('alert')).to_contain_text('Commit or cancel')
    expect(page.get_by_role('heading',name='Manage your credentials',exact=True)).to_be_visible()
    page.get_by_role('button',name='Cancel changes',exact=True).click()
    browser_context.close()


def test_admin_group_preserves_policy_and_delegation(api,anonymous,person,browser,base_url):
    account=enroll(api,anonymous,person)
    for role in ['idm_ui_enable_experimental_features','idm_group_admins']:grant(api,person,role)
    login(anonymous,account);login(anonymous,account,reauth=True)
    browser_context,page=context(browser,anonymous,base_url);page.get_by_label('Administrative section',exact=True).select_option('groups')
    page.get_by_role('button',name='Create entry',exact=True).click();form=page.locator('#admin-details')
    name='ui_group_'+uuid4().hex;form.get_by_label('Entry name',exact=True).fill(name);form.get_by_label('Description',exact=True).fill('Group description')
    page.get_by_role('button',name='Save entry',exact=True).click();expect(page.get_by_role('status')).to_have_text('Entry saved.')
    id=page.locator('#admin-identity').inner_text().split(' ')[0]
    response=api.put('/api/v1/groups/'+id+'/policy?revision=1',data={'password_minimum_length':18});assert response.status==200
    response=api.put('/api/v1/groups/'+id+'/manager?revision=2',data={'entry_managed_by':person['uuid']});assert response.status==200
    page.get_by_role('button',name='Reload entry',exact=True).click();expect(page.locator('#admin-identity')).to_contain_text('Revision 3')
    form.get_by_label('Description',exact=True).fill('Updated group');page.get_by_role('button',name='Save entry',exact=True).click();expect(page.locator('#admin-identity')).to_contain_text('Revision 4')
    result=api.get('/api/v1/groups/'+id).json();assert result['policy']['password_minimum_length']==18 and result['entry_managed_by']==person['uuid']
    form.get_by_label('Type the entry name to delete it',exact=True).fill(name);page.get_by_role('button',name='Delete entry',exact=True).click();expect(page.get_by_role('status')).to_have_text('Entry deleted.')
    browser_context.close()


def test_admin_oauth_preserves_scope_claims_and_flags(api,anonymous,person,browser,base_url):
    account=enroll(api,anonymous,person)
    for role in ['idm_ui_enable_experimental_features','idm_oauth2_admins']:grant(api,person,role)
    login(anonymous,account);login(anonymous,account,reauth=True)
    browser_context,page=context(browser,anonymous,base_url);page.get_by_label('Administrative section',exact=True).select_option('oauth2')
    page.get_by_role('button',name='Create entry',exact=True).click();form=page.locator('#admin-details')
    name='ui_app_'+uuid4().hex;form.get_by_label('Entry name',exact=True).fill(name);form.get_by_label('Display name',exact=True).fill('UI Application')
    form.get_by_label('Public client',exact=True).check();form.get_by_label('Redirect URLs',exact=True).fill('https://client.example.org/callback')
    page.get_by_role('button',name='Save entry',exact=True).click();expect(page.get_by_role('status')).to_have_text('Entry saved.')
    group=create_group(api);result=api.get('/api/v1/system/oauth2/'+name).json();config=result['config']
    config['scope_map']={group['uuid']:['openid','profile']};config['claim_map']={'team':{'join':'array','groups':{group['uuid']:['research']}}};config['refresh_expiry']=9876
    assert api.put('/api/v1/system/oauth2/'+name,data={'revision':result['revision'],'config':config}).status==200
    page.get_by_role('button',name='Reload entry',exact=True).click();expect(page.locator('#admin-identity')).to_contain_text('Revision 2')
    form.get_by_label('Display name',exact=True).fill('Updated application');page.get_by_role('button',name='Save entry',exact=True).click();expect(page.locator('#admin-identity')).to_contain_text('Revision 3')
    final=api.get('/api/v1/system/oauth2/'+name).json()['config'];assert final==dict(config,display_name='Updated application')
    form.get_by_label('Type the entry name to delete it',exact=True).fill(name);page.get_by_role('button',name='Delete entry',exact=True).click();expect(page.get_by_role('status')).to_have_text('Entry deleted.')
    assert api.get('/api/v1/system/oauth2/'+name).status==404
    browser_context.close()
