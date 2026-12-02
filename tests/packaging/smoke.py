"""Exercise installed files and OS dependencies without any build tools or uv."""

import ctypes
from importlib.metadata import metadata
import json
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import time

import cryptography
from dgp_client import ApiError, Client
from dgp_unix import Cache, Provider, request_socket


def main():
    assert sys.executable == '/usr/bin/python3' and sys.version_info >= (3, 12)
    assert any(Path(cryptography.__file__).is_relative_to(root) for root in ('/usr/lib', '/usr/lib64'))
    assert int(cryptography.__version__.split('.')[0]) >= 41
    assert metadata('dgp-client')['Requires-Python'] == '>=3.12'
    for tool in ('dgpctl', 'dgp-unixd', 'dgp-unixd-tasks', 'dgp-authorized-keys', 'dgp-mail-sender'):
        path = Path('/usr/bin') / tool
        assert path.read_text().splitlines()[0] == '#!/usr/bin/python3'
        subprocess.run([str(path), '--help'], check=True, stdout=subprocess.DEVNULL)
    try:
        Client('http://localhost')
    except ApiError:
        pass
    else:
        raise AssertionError('The installed client accepted plaintext HTTP')
    assert Path('/etc/dgp/unixd.toml').stat().st_mode & 0o777 == 0o640
    assert 'tpm_helper_path = "/usr/libexec/dgp-tpm"' in Path('/etc/dgp/unixd.toml').read_text()
    assert Path('/usr/sbin/restorecon').is_file(), 'SELinux home labeling helper is missing'
    nss = list(Path('/usr/lib').glob('*/libnss_dgp.so.2')) + list(Path('/usr/lib64').glob('libnss_dgp.so.2'))
    assert len(nss) == 1, nss
    assert ctypes.CDLL(str(nss[0]))._nss_dgp_getpwnam_r
    assert ctypes.CDLL(str(nss[0].parent / 'security/pam_dgp.so')).pam_sm_authenticate
    # The TCTI device backend is loaded at runtime, so ELF dependency scanning
    # alone cannot discover it. A physical-TPM installation must include it.
    ctypes.CDLL('libtss2-tcti-device.so.0')
    linked = subprocess.run(['ldd', '/usr/libexec/dgp-tpm'], check=True, capture_output=True, text=True)
    assert 'not found' not in linked.stdout
    subprocess.run(['/usr/libexec/dgp-tpm'], capture_output=True, check=False)
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        cache = Cache(root / 'cache', 'https://directory.example', {'hsm_type': 'soft'})
        cache.put('sample', {'name': 'Alice'})
        assert cache.get('sample', 60) == {'name': 'Alice'}
        other = Cache(root / 'cache', 'https://other.example', {'hsm_type': 'soft'})
        assert other.get('sample', 60) is None
        with cache.db:
            cache.db.execute('UPDATE cache SET value=zeroblob(length(value))')
        assert cache.get('sample', 60) is None
        assert len(Provider.verifier('test password', b'0123456789abcdef')) == 64
        config = root / 'unixd.toml'
        config.write_text(f'''uri = "https://127.0.0.1:9"
cache_path = "{root}/daemon-cache"
hsm_type = "soft"
tasks_state_path = "{root}/tasks"
request_timeout = 1
''')
        processes = []
        try:
            for name, socket in [('dgp-unixd-tasks', 'unixd-tasks.sock'), ('dgp-unixd', 'unixd.sock')]:
                unit = Path('/usr/lib/systemd/system') / (name + '.service')
                start = next(line.removeprefix('ExecStart=') for line in unit.read_text().splitlines() if line.startswith('ExecStart='))
                args = shlex.split(start.replace('/etc/dgp/unixd.toml', str(config)))
                processes.append(subprocess.Popen(args))
                for _ in range(100):
                    assert processes[-1].poll() is None, name
                    try:
                        request_socket('/run/dgp/' + socket, {'command': 'status'})
                        break
                    except (OSError, ApiError):
                        time.sleep(0.05)
                else:
                    raise AssertionError(name + ' did not create its socket')
            state = request_socket('/run/dgp/unixd.sock', {'command': 'status'})
            assert state == {'local': 'online', 'provider': 'offline', 'cache_backend': 'soft', 'tasks': 'online'}
            # Load the package's real NSS module via libc using its default socket.
            entry = subprocess.run(['getent', '-s', 'dgp', 'passwd', 'root'], check=True, capture_output=True, text=True)
            assert entry.stdout.startswith('root:x:0:0:')
        finally:
            for process in reversed(processes):
                process.terminate()
                process.wait(timeout=10)
            for socket in ('unixd.sock', 'unixd-tasks.sock'):
                Path('/run/dgp', socket).unlink(missing_ok=True)
    print(json.dumps({'python': sys.version.split()[0], 'cryptography': cryptography.__version__,
                      'checks': 'entrypoints, AES-GCM tamper/origin binding, scrypt, native loaders, daemon and NSS'}))


if __name__ == '__main__':
    main()
