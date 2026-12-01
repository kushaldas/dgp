"""Run inside dgp-mds with networking disabled and a private writable /tmp."""
import json
from pathlib import Path
import subprocess
import sys


def run(*args, expected=0):
    result = subprocess.run([sys.executable, '/usr/local/bin/dgp-mds', *args], text=True, capture_output=True, timeout=90)
    assert result.returncode == expected, result.stderr
    if expected:
        assert not result.stdout
    return result


result = run('query', '--bundled', 'desc cnt yubikey')
roots = json.loads(result.stdout)
assert roots['cas'] and all(ca['aaguids'] for ca in roots['cas'].values())
assert 'bundled' in result.stderr
run('query', '--bundled', 'desc eq nonexistent-dgp-model-8ce9390986', expected=1)
Path('/tmp/broken.jwt').write_text('invalid signed data')
run('query', '--path', '/tmp/broken.jwt', 'status gte valid', expected=1)
parts = Path('/usr/share/dgp/mds.blob.jwt').read_text().split('.')
parts[2] = ('A' if parts[2][0] != 'A' else 'B') + parts[2][1:]
Path('/tmp/tampered.jwt').write_text('.'.join(parts))
run('query', '--path', '/tmp/tampered.jwt', 'status gte valid', expected=1)
Path('/tmp/oversized.jwt').write_bytes(b'x' * (16 * 1024 * 1024 + 1))
run('query', '--path', '/tmp/oversized.jwt', 'status gte valid', expected=1)
# An unavailable live feed must not destroy the last cached metadata file.
Path('/tmp/cache.jwt').write_text('preserve the prior snapshot')
run('fetch', '--path', '/tmp/cache.jwt', expected=1)
assert Path('/tmp/cache.jwt').read_text() == 'preserve the prior snapshot'
print('Verified bundled query, empty query, malformed feed, signature tampering, size limit and failed-fetch preservation.')
