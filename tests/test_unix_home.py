"""Privileged home tasks use real Unix sockets, PAM sessions and root-owned paths."""
import os
from pathlib import Path
import shutil
import subprocess
import threading
from uuid import uuid4
from urllib.parse import urlsplit
import pytest
from dgp_client import ApiError
from dgp_unix import Server, Handler, request_socket
from dgp_unix_home import Homes, layout, publish_home
from test_unix import host, PASSWORD
from test_groups import replace_members


@pytest.fixture
def home_root():
    root = Path('/opt/dgp-home-' + uuid4().hex)
    root.mkdir(mode=0o755)
    try: yield root
    finally: shutil.rmtree(root)


@pytest.fixture
def home_tasks(host, home_root):
    provider, config, group = host
    skel = home_root / 'skel'; skel.mkdir()
    (skel / '.welcome').write_text('Directory home\n')
    (skel / '.config').mkdir()
    (skel / '.config' / 'app.conf').write_text('first login\n')
    config.update(socket_path='/tmp/dgp-unixd.sock', tasks_socket_path=str(home_root / 'tasks.sock'),
                  tasks_state_path=str(home_root / 'state'), home_prefix=str(home_root / 'homes'),
                  skel_path=str(skel), home_alias='name')
    with Server(config['tasks_socket_path'], Handler) as server:
        server.provider = Homes(config)
        os.chmod(config['tasks_socket_path'], 0o600)
        thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
        try: yield provider, config, group, server.provider
        finally: server.shutdown(); thread.join(timeout=5)


def test_unix_home_real_pam_session_skeleton_alias_and_rename(api, person, person_data, home_tasks):
    provider, config, group, homes = home_tasks
    pam = Path('/etc/pam.d/dgp-home-test')
    pam.write_text('auth required pam_dgp.so\naccount required pam_dgp.so\nsession required pam_dgp.so\n')
    def session():
        return subprocess.run(['pamtester', 'dgp-home-test', person['name'], 'authenticate', 'acct_mgmt', 'open_session'],
                              input=PASSWORD+'\n', text=True, capture_output=True, timeout=15)
    try:
        response = session(); assert response.returncode == 0, response.stdout + response.stderr
        account = provider.lookup('accounts', person['name'])
        stable = Path(config['home_prefix']) / person['uuid']; alias = Path(account['home'])
        assert alias.is_symlink() and alias.resolve() == stable
        assert stable.stat().st_uid == account['gidnumber'] and stable.stat().st_mode & 0o777 == 0o700
        assert (alias / '.welcome').read_text() == 'Directory home\n'
        assert (stable / '.config' / 'app.conf').stat().st_uid == account['gidnumber']
        (stable / '.welcome').write_text('user customization')
        response = session(); assert response.returncode == 0, response.stderr
        assert (stable / '.welcome').read_text() == 'user customization'
        renamed = 'home_' + uuid4().hex
        assert api.put('/api/v1/persons/'+person['uuid']+'?revision=1', data={**person_data, 'name': renamed}).status == 200
        assert request_socket(config['tasks_socket_path'], {'command':'prepare','name':renamed}) is True
        assert not os.path.lexists(alias)
        assert (Path(config['home_prefix']) / renamed).resolve() == stable
        current = api.get('/api/v1/groups/'+group['uuid']).json()
        assert replace_members(api, current, []).status == 200
        with pytest.raises(ApiError): request_socket(config['tasks_socket_path'], {'command':'prepare','name':renamed})
    finally: pam.unlink()


def test_unix_home_rejects_conflicts_and_untrusted_paths(person, home_tasks, home_root):
    provider, config, _, homes = home_tasks
    account = provider.lookup('accounts', person['name'])
    outside = home_root / 'outside'; outside.mkdir(); (outside / 'keep').write_text('unchanged')
    parent = Path(config['home_prefix']); parent.mkdir()
    stable = parent / person['uuid']; stable.symlink_to(outside, target_is_directory=True)
    with pytest.raises(ApiError): homes.prepare(account)
    assert (outside / 'keep').read_text() == 'unchanged' and stable.is_symlink()
    stable.unlink(); stable.mkdir()
    with pytest.raises(ApiError): homes.prepare(account)
    stable.rmdir()
    alias = parent / person['name']; alias.symlink_to(outside, target_is_directory=True)
    with pytest.raises(ApiError): homes.prepare(account)
    assert alias.resolve() == outside and (outside / 'keep').read_text() == 'unchanged'
    with pytest.raises(ApiError): Homes({**config, 'home_prefix': '/tmp/untrusted-homes'}).prepare(account)
    with pytest.raises(ApiError): Homes({**config, 'home_prefix': '/opt/../etc'}).prepare(account)
    with pytest.raises(ApiError): homes.prepare({**account, 'uuid':'../../etc'})
    with pytest.raises(ApiError): homes.dispatch({'command':'prepare','name':person['name']}, 65534)
    with pytest.raises(ApiError): provider.dispatch({'command':'session-account','name':person['name']}, 65534)


def test_unix_home_skeleton_links_are_preserved_and_special_files_rejected(person, home_tasks, home_root):
    provider, config, _, homes = home_tasks
    skel = Path(config['skel_path'])
    (skel / 'link').symlink_to('/etc/shadow')
    os.mkfifo(skel / 'bad')
    account = provider.lookup('accounts', person['name'])
    with pytest.raises(ApiError): homes.prepare(account)
    assert not (Path(config['home_prefix']) / person['uuid']).exists()
    (skel / 'bad').unlink()
    assert homes.prepare(account)
    link = Path(account['home']) / 'link'
    assert link.is_symlink() and os.readlink(link) == '/etc/shadow'
    assert link.lstat().st_uid == account['gidnumber'] and Path('/etc/shadow').stat().st_uid == 0


def test_unix_home_session_requires_tasks_daemon(person, host):
    provider, config, _ = host
    config['tasks_socket_path'] = '/run/dgp/no-such-tasks.sock'
    with pytest.raises(OSError): provider.dispatch({'command':'open-session','name':person['name']}, 0)


def test_unix_home_none_alias_spn_and_no_skeleton(person, home_tasks, base_url):
    provider, config, _, homes = home_tasks
    config.update(home_alias='none', use_etc_skel=False)
    account = provider.lookup('accounts', person['name'])
    assert account['home'].endswith(person['uuid']) and homes.prepare(account)
    assert list(Path(account['home']).iterdir()) == []
    config['home_alias'] = 'spn'
    account = provider.lookup('accounts', person['name'])
    assert account['home'].endswith(person['name']+'@'+urlsplit(base_url).hostname) and homes.prepare(account)
    assert Path(account['home']).is_symlink()


def test_unix_home_publication_never_replaces_a_concurrent_entry(home_root):
    (home_root/'stage').mkdir(); (home_root/'target').mkdir()
    descriptor = os.open(home_root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        with pytest.raises(ApiError): publish_home(descriptor, 'stage', 'target')
        assert (home_root/'stage').is_dir() and (home_root/'target').is_dir()
        (home_root/'target').rmdir()
        publish_home(descriptor, 'stage', 'target')
        assert (home_root/'target').is_dir() and not (home_root/'stage').exists()
    finally: os.close(descriptor)


def test_unix_home_separate_tasks_process_and_status(person, host, home_root):
    import json
    import sys
    import time
    provider, config, _ = host
    config.update(socket_path='/tmp/dgp-unixd.sock', tasks_socket_path=str(home_root/'tasks.sock'),
                  tasks_state_path=str(home_root/'state'), home_prefix=str(home_root/'homes'), use_etc_skel=False)
    path = home_root/'unixd.toml'
    path.write_text('\n'.join(key+' = '+json.dumps(value) for key,value in config.items() if not isinstance(value,dict))+'\n')
    path.chmod(0o600)
    command=[sys.executable,'-c','from dgp_unix_home import main; main()','--config',str(path)]
    env={**os.environ,'PYTHONPATH':'/tests/client'}
    process=subprocess.Popen(command,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    try:
        for _ in range(100):
            assert process.poll() is None
            if Path(config['tasks_socket_path']).exists(): break
            time.sleep(.02)
        assert request_socket(config['tasks_socket_path'],{'command':'prepare','name':person['name']})
        assert (Path(config['home_prefix'])/person['uuid']).is_dir()
        status=subprocess.run([sys.executable,'-c','from dgp_unix import main; raise SystemExit(main())',
                               '--config',str(path),'status'],env=env,capture_output=True,text=True,timeout=10)
        assert status.returncode==0 and 'Privileged tasks: online' in status.stdout,status.stderr
        # An actual unprivileged process cannot connect to the tasks socket.
        denied=subprocess.run([sys.executable,'-c',
            'import os,socket,sys; os.setuid(65534); s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1])',
            config['tasks_socket_path']],capture_output=True,text=True,timeout=10)
        assert denied.returncode!=0 and 'PermissionError' in denied.stderr
    finally:
        process.terminate(); process.wait(timeout=5)
