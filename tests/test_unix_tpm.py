"""Real TPM2 sealing, cache recovery and offline login in isolated swtpm processes."""

from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time

import pytest
from dgp_client import ApiError
from dgp_unix import Cache, Provider
from test_unix import host, PASSWORD


@pytest.fixture
def tpms():
    """Two independent TPM seeds; no host TPM device or external transport is used."""
    with tempfile.TemporaryDirectory(prefix='dgp-tpms-') as directory:
        root = Path(directory)
        processes = []
        def start(index):
            state = root / str(index)
            state.mkdir(exist_ok=True)
            process = subprocess.Popen(['swtpm', 'socket', '--tpm2', '--tpmstate', 'dir=' + str(state),
                '--server', 'type=unixio,path=' + str(state / 'tpm'),
                '--ctrl', 'type=unixio,path=' + str(state / 'tpm.ctrl'),
                '--flags', 'not-need-init,startup-clear'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            for _ in range(100):
                if (state / 'tpm').exists():
                    break
                assert process.poll() is None
                time.sleep(.02)
            return process
        for index in range(2):
            processes.append(start(index))
        def restart(index):
            processes[index].terminate()
            processes[index].wait(timeout=5)
            processes[index] = start(index)
        try:
            yield ['swtpm:path=' + str(root / str(i) / 'tpm') for i in range(2)], restart
        finally:
            for process in processes:
                process.terminate()
                process.wait(timeout=5)


def handles(tcti, category):
    return subprocess.run(['tpm2_getcap', '-T', tcti, category], capture_output=True, check=True, timeout=10).stdout


def test_unix_tpm_cache_is_bound_to_original_hardware_and_survives_restart(tpms, tmp_path):
    transports, restart = tpms
    config = {'hsm_type': 'tpm', 'tpm_tcti_name': transports[0]}
    root = tmp_path / 'cache'
    cache = Cache(root, 'https://directory.example', config)
    assert cache.backend == 'tpm' and not (root / 'key').exists()
    cache.put('account', {'private': 'cached secret account'})
    cache.db.close()
    sealed = (root / 'sealed-key').read_bytes()
    assert b'cached secret account' not in (root / 'cache.sqlite').read_bytes()
    # Copy both database and sealed key onto an independent TPM: neither a new
    # software key nor a replacement sealed key may be created after rejection.
    copy = tmp_path / 'copy'
    shutil.copytree(root, copy)
    with pytest.raises(ApiError):
        Cache(copy, 'https://directory.example', {**config, 'tpm_tcti_name': transports[1]})
    assert (copy / 'sealed-key').read_bytes() == sealed and not (copy / 'key').exists()
    restart(0)
    for _ in range(4):
        reopened = Cache(root, 'https://directory.example', config)
        assert reopened.get('account', 300) == {'private': 'cached secret account'}
        reopened.db.close()
    for transport in transports:
        assert not handles(transport, 'handles-transient')
        assert not handles(transport, 'handles-loaded-session')
    # The origin remains authenticated cache metadata even on the correct TPM.
    reopened = Cache(root, 'https://other.example', config)
    assert reopened.get('account', 300) is None
    reopened.db.close()


def test_unix_tpm_pin_backend_and_corruption_fail_closed(tpms, tmp_path):
    transports, _ = tpms
    pin = tmp_path / 'pin'; pin.write_bytes(b'correct horse battery staple\n'); pin.chmod(0o600)
    config = {'hsm_type': 'tpm_if_possible', 'tpm_tcti_name': transports[0], 'hsm_pin_path': str(pin)}
    root = tmp_path / 'cache'
    cache = Cache(root, 'https://directory.example', config)
    assert cache.backend == 'tpm'
    cache.db.close()
    original = (root / 'sealed-key').read_bytes()
    pin.write_bytes(b'wrong pin')
    with pytest.raises(ApiError): Cache(root, 'https://directory.example', config)
    pin.write_bytes(b'correct horse battery staple\n')
    for change in ({'hsm_type': 'soft'}, {'hsm_pin_path': None},
                   {'tpm_tcti_name': 'swtpm:path=/tmp/no-dgp-tpm-here'},
                   {'tpm_helper_path': '/no-such-dgp-helper'}):
        with pytest.raises(ApiError): Cache(root, 'https://directory.example', {**config, **change})
        assert (root / 'sealed-key').read_bytes() == original and not (root / 'key').exists()
    pin.chmod(0o644)
    with pytest.raises(ApiError): Cache(root, 'https://directory.example', config)
    pin.chmod(0o600)
    (root / 'sealed-key').write_bytes(original[:-1] + bytes([original[-1] ^ 1]))
    with pytest.raises(ApiError): Cache(root, 'https://directory.example', config)
    (root / 'sealed-key').write_bytes(original)
    cache = Cache(root, 'https://directory.example', config)
    cache.db.close()
    assert not handles(transports[0], 'handles-transient')
    assert not handles(transports[0], 'handles-loaded-session')


def test_unix_tpm_does_not_flush_other_applications(tpms, tmp_path):
    transports, _ = tpms
    transport = transports[0]
    subprocess.run(['tpm2_createprimary', '-T', transport, '-C', 'o', '-c', str(tmp_path / 'other.ctx')],
                   capture_output=True, timeout=20, check=True)
    before = handles(transport, 'handles-transient')
    assert before
    config = {'hsm_type': 'tpm', 'tpm_tcti_name': transport}
    for _ in range(3):
        cache = Cache(tmp_path / 'cache', 'https://directory.example', config)
        cache.db.close()
        assert handles(transport, 'handles-transient') == before
        assert not handles(transport, 'handles-loaded-session')


def test_unix_tpm_real_offline_login_after_daemon_restart(api, person, host, tpms, tmp_path, monkeypatch):
    _, config, _ = host
    transports, restart = tpms
    config = {**config, 'cache_path': str(tmp_path / 'tpm-cache'), 'hsm_type': 'tpm', 'tpm_tcti_name': transports[0]}
    provider = Provider(config)
    assert provider.authenticate(person['name'], PASSWORD)
    assert provider.dispatch({'command': 'status'}, 0)['cache_backend'] == 'tpm'
    provider.cache.db.close()
    restart(0)
    provider = Provider(config)
    def offline(*args, **kwargs): raise ApiError('offline')
    monkeypatch.setattr(provider.client, 'request', offline)
    assert provider.authenticate(person['name'], PASSWORD)
    assert not provider.authenticate(person['name'], 'wrong password')
    provider.cache.db.close()


def test_unix_software_cache_upgrade_missing_keys_and_concurrent_creation(tmp_path):
    root = tmp_path / 'cache'
    def open_cache(_):
        cache = Cache(root, 'https://directory.example', {'hsm_type': 'soft'})
        cache.put('entry-' + str(_), {'n': _})
        cache.db.close()
    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(open_cache, range(4)))
    key = (root / 'key').read_bytes()
    cache = Cache(root, 'https://directory.example')
    assert cache.backend == 'soft' and all(cache.get('entry-' + str(i), 300) == {'n': i} for i in range(4))
    cache.db.close()
    with pytest.raises(ApiError): Cache(root, 'https://directory.example', {'hsm_type': 'tpm'})
    assert (root / 'key').read_bytes() == key
    (root / 'key').unlink()
    with pytest.raises(ApiError): Cache(root, 'https://directory.example')
    assert not (root / 'key').exists()
    source = tmp_path / 'other-key'; source.write_bytes(key); source.chmod(0o600)
    (root / 'key').symlink_to(source)
    with pytest.raises(ApiError): Cache(root, 'https://directory.example')
    with pytest.raises(ApiError): Cache(tmp_path / 'invalid', 'https://directory.example', {'hsm_type': 'invalid'})


def test_unix_tpm_new_cache_never_falls_back_after_explicit_transport_failure(tmp_path):
    root = tmp_path / 'cache'
    with pytest.raises(ApiError):
        Cache(root, 'https://directory.example', {'tpm_tcti_name': 'swtpm:path=/tmp/no-dgp-tpm-here'})
    assert not (root / 'key').exists() and not (root / 'sealed-key').exists() and not (root / 'cache.sqlite').exists()
