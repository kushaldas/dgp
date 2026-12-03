"""Local group grafts and SPN presentation use real NSS and canonical cached identities."""
import os
from pathlib import Path
import re
import subprocess
from uuid import uuid4
from urllib.parse import urlsplit
import pytest
from test_unix import host, PASSWORD
from test_groups import replace_members
from dgp_client import ApiError
from dgp_unix import Provider


def files(provider,tmp_path,passwd='',groups=''):
    account=tmp_path/'passwd';account.write_text(passwd)
    group=tmp_path/'group';group.write_text(groups)
    provider.config.update(passwd_path=str(account),group_path=str(group))
    return account,group


def test_unix_maps_real_nss_memberships_and_revocation(api,person,host,tmp_path):
    provider,config,group=host
    _,local=files(provider,tmp_path,groups='labaccess:x:43001:localmember\n')
    provider.group_maps=[{'local':'labaccess','with':group['uuid']}]
    path=Path('/etc/nsswitch.conf');original=path.read_text()
    try:
        path.write_text(re.sub(r'^(passwd|group):.*$',r'\1: dgp files',original,flags=re.MULTILINE))
        output=subprocess.run(['getent','group','labaccess'],capture_output=True,text=True,check=True).stdout
        assert output.startswith('labaccess:x:43001:') and person['name'] in output and 'localmember' in output
        ids=subprocess.run(['id','-G',person['name']],capture_output=True,text=True,check=True).stdout.split()
        assert '43001' in ids
        # Grafts are OS roles, not extra groups authorized to establish a login.
        original_allowed=config['provider']['pam_allowed_login_groups']
        config['provider']['pam_allowed_login_groups']=['labaccess']
        assert not provider.allowed(provider.lookup('accounts',person['name']))
        config['provider']['pam_allowed_login_groups']=original_allowed
        current=api.get('/api/v1/groups/'+group['uuid']).json()
        assert replace_members(api,current,[]).status==200
        assert provider.lookup('groups','labaccess')['members']==['localmember']
        assert '43001' not in subprocess.run(['id','-G',person['name']],capture_output=True,text=True,check=True).stdout.split()
        # A local edit takes effect without restarting the daemon.
        local.write_text('labaccess:x:43002:anotherlocal\n')
        assert provider.lookup('groups','labaccess')['gidnumber']==43002
        assert provider.lookup('groups','labaccess')['members']==['anotherlocal']
    finally:path.write_text(original)


def test_unix_maps_spn_lookup_password_offline_and_home_stability(api,person,host,tmp_path,monkeypatch,base_url):
    suffix = '@' + urlsplit(base_url).hostname
    provider,config,group=host
    files(provider,tmp_path,groups='labaccess:x:43003:\n')
    config.update(uid_attr_map='spn',gid_attr_map='spn')
    provider.group_maps=[{'local':'labaccess','with':group['name']+suffix}]
    name=person['name']+suffix
    value=provider.lookup('accounts',name)
    assert value['name']==name and value['home'].endswith(person['uuid'])
    assert any(g['name']==group['name']+suffix for g in value['groups'])
    assert provider.lookup('groups',group['name']+suffix)['members']==[name]
    assert provider.lookup('groups','labaccess')['members']==[name]
    assert provider.authenticate(name,PASSWORD)
    with pytest.raises(ApiError):provider.lookup('accounts',person['name']+'@other.example')
    assert not provider.authenticate(person['name']+'@other.example',PASSWORD)
    def offline(*args,**kwargs):raise ApiError('offline')
    monkeypatch.setattr(provider.client,'request',offline)
    assert provider.authenticate(name,PASSWORD)
    assert provider.lookup('groups','labaccess')['members']==[name]
    # Cache contains canonical names: presentation can change without rewriting identities.
    raw=provider.cache.get('accounts:'+person['uuid'],300)
    assert raw['name']==person['name'] and 'directory_groups' not in raw
    config['uid_attr_map']='name'
    assert provider.lookup('accounts',person['name'])['uuid']==person['uuid']
    assert provider.lookup('accounts',person['name'])['home']==value['home']
    # Name lookups never accept another spelling, UUID or number of the account.
    for alias in (name, person['uuid']):
        with pytest.raises(ApiError):provider.lookup('accounts',alias)
    with pytest.raises(ApiError):provider.lookup('accounts',str(value['gidnumber']),by='name')


def test_unix_maps_local_collisions_never_gain_remote_membership(api,person,host,tmp_path,monkeypatch):
    provider,config,group=host
    assert provider.authenticate(person['name'],PASSWORD)
    remote=provider.lookup('accounts',person['name'])
    accounts,_=files(provider,tmp_path,passwd=f"{person['name']}:x:43004:43004:Local:/home/local:/bin/sh\n",groups='labaccess:x:43005:\n')
    provider.group_maps=[{'local':'labaccess','with':group['uuid']}]
    assert provider.lookup('accounts',person['name'])['local']
    assert provider.lookup('groups','labaccess')['members']==[]
    with pytest.raises(ApiError):provider.lookup('accounts',person['uuid'])
    assert not provider.authenticate(person['name'],PASSWORD)
    # A numeric-ID collision is equally authoritative, including while offline.
    accounts.write_text(f"otherlocal:x:{remote['gidnumber']}:{remote['gidnumber']}:Local:/home/local:/bin/sh\n")
    def offline(*args,**kwargs):raise ApiError('offline')
    monkeypatch.setattr(provider.client,'request',offline)
    assert not provider.authenticate(person['name'],PASSWORD)
    with pytest.raises(ApiError):provider.lookup('accounts',person['uuid'])


def test_unix_maps_validate_configuration(base_url,tmp_path):
    base={'uri':base_url,'ca_path':'/run/dgp/ca.crt'}
    for index,change in enumerate([
        {'uid_attr_map':'uuid'}, {'gid_attr_map':'invalid'},
        {'provider':{'map_group':[{'local':'wheel','with':'team@other.example'}]}},
        {'provider':{'map_group':[{'local':'bad\nname','with':'team'}]}},
        {'provider':{'map_group':[{'local':'wheel','with':'team','unknown':True}]}},
    ]):
        with pytest.raises(ApiError):Provider({**base,'cache_path':str(tmp_path/str(index)),**change})


def test_unix_maps_direct_ssh_uses_same_origin_spn(api,person,base_url,tmp_path):
    import sys
    from test_unix import public_key
    key=public_key()
    assert api.put('/api/v1/entries/'+person['uuid']+'/ssh/spn',data={'public_key':key}).status==200
    config=tmp_path/'unixd.toml';config.write_text(f'uri="{base_url}"\nca_path="/run/dgp/ca.crt"\n')
    command=[sys.executable,'-c','from dgp_unix import authorized_keys_main; raise SystemExit(authorized_keys_main())','--config',str(config),'--direct']
    env=dict(os.environ,PYTHONPATH='/tests/client')
    result=subprocess.run(command+[person['name']+'@'+urlsplit(base_url).hostname],env=env,capture_output=True,text=True,timeout=10)
    assert result.returncode==0 and result.stdout.strip()==key,result.stderr
    result=subprocess.run(command+[person['name']+'@other.example'],env=env,capture_output=True,text=True,timeout=10)
    assert result.returncode==1 and not result.stdout
