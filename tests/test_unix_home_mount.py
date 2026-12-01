"""Real bind mounts run only in the separate capability-enabled test container."""
import os
from pathlib import Path
import subprocess
import pytest
from dgp_client import ApiError
from dgp_unix import request_socket
from test_unix_home import home_root, home_tasks
from test_unix import host


def is_mount(path):
    # Path.is_mount compares device/inode with the parent and misses bind mounts
    # within the same filesystem. mountpoint reads the actual mount topology.
    return subprocess.run(['mountpoint', '-q', '--', str(path)], check=False).returncode == 0


def test_unix_home_real_bind_mount_is_visible_and_idempotent(person, home_tasks, home_root):
    provider, config, _, homes = home_tasks
    config.update(home_strategy='bind', home_mount_prefix=str(home_root/'visible'), home_alias='name')
    account = provider.lookup('accounts', person['name'])
    visible = Path(account['home']); backing = Path(config['home_prefix']) / person['uuid']
    try:
        assert request_socket(config['tasks_socket_path'], {'command':'prepare','name':person['name']})
        assert is_mount(visible) and visible.stat().st_ino == backing.stat().st_ino
        assert (visible/'.welcome').read_text() == 'Directory home\n'
        (visible/'user-file').write_text('same backing storage')
        assert (backing/'user-file').read_text() == 'same backing storage'
        assert homes.prepare(account)
        assert visible.stat().st_uid == account['gidnumber']
    finally:
        if is_mount(visible): subprocess.run(['umount','--',str(visible)],check=True)


def test_unix_home_bind_refuses_symlink_and_nonempty_target(person, home_tasks, home_root):
    provider, config, _, homes = home_tasks
    config.update(home_strategy='bind', home_mount_prefix=str(home_root/'visible'), home_alias='name')
    account = provider.lookup('accounts', person['name'])
    visible = Path(account['home']); visible.parent.mkdir(); visible.mkdir()
    (visible/'keep').write_text('local data')
    with pytest.raises(ApiError): homes.prepare(account)
    assert (visible/'keep').read_text() == 'local data' and not is_mount(visible)
    (visible/'keep').unlink(); visible.rmdir()
    visible.symlink_to(config['home_prefix'],target_is_directory=True)
    with pytest.raises(ApiError): homes.prepare(account)
    assert visible.is_symlink()
