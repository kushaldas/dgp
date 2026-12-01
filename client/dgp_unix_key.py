"""Private software or TPM-bound cache keys, selected once and never downgraded.

Only root-owned daemon configuration selects the TPM transport and helper. The
helper receives PIN-derived authorization and keys on a private pipe, uses a
salted encrypted TPM session, and returns a bounded sealed blob or 32-byte key.
"""

import fcntl
import hashlib
import os
from pathlib import Path
import stat
import subprocess
import tempfile

from dgp_client import ApiError

MAGIC = b'DGPTPM1\0'


def private_read(path, limit):
    """Reject symlinks, special files, foreign owners and broadly readable secrets."""
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(descriptor, 'rb') as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
                raise ApiError('Cache keys and TPM PIN files must be private and locally owned.')
            data = stream.read(limit + 1)
    except OSError as error:
        raise ApiError('Cannot read private cache key or TPM PIN file.') from error
    if len(data) > limit:
        raise ApiError('Private cache key or TPM PIN file exceeds its size limit.')
    return data


def private_write(path, data):
    """Publish a fully flushed key atomically while the initialization lock is held."""
    descriptor, temporary = tempfile.mkstemp(prefix='.key-', dir=path.parent)
    try:
        with os.fdopen(descriptor, 'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_DIRECTORY | os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.lexists(temporary):
            os.unlink(temporary)


def tpm_key(config, operation, value):
    """No shell, argv secrets, TPM-wide flushing, persistent handles or key files."""
    helper = config.get('tpm_helper_path', '/usr/local/libexec/dgp-tpm')
    tcti = config.get('tpm_tcti_name', 'device:/dev/tpmrm0')
    if not isinstance(helper, str) or not os.path.isabs(helper) or not isinstance(tcti, str) or not tcti or len(tcti) > 1024:
        raise ApiError('TPM helper must be an absolute path and TCTI must be a bounded interface name.')
    pin = b''
    if config.get('hsm_pin_path'):
        raw = private_read(config['hsm_pin_path'], 66).rstrip(b'\r\n')
        if not 1 <= len(raw) <= 64:
            raise ApiError('TPM PIN must contain 1 to 64 bytes, excluding its final newline.')
        pin = hashlib.sha256(raw).digest()
    try:
        process = subprocess.run([helper, operation, tcti], input=bytes([len(pin)]) + pin + value,
                                 capture_output=True, timeout=30, check=False,
                                 env={**os.environ, 'TSS2_LOG': 'all+NONE'})
    except (OSError, subprocess.TimeoutExpired) as error:
        raise ApiError('TPM cache key is unavailable; no software fallback or key replacement was performed.') from error
    if process.returncode or not 1 <= len(process.stdout) <= 4096:
        raise ApiError('TPM cache key operation failed; verify the TPM, PIN and owner hierarchy configuration.')
    if operation == 'unseal' and len(process.stdout) != 32:
        raise ApiError('TPM returned an invalid cache key.')
    return process.stdout


def cache_key(root, config):
    """Serialize creation; existing backend, missing keys and TPM errors fail closed."""
    mode = config.get('hsm_type', 'tpm_if_possible')
    if mode not in ('soft', 'tpm', 'tpm_if_possible'):
        raise ApiError('hsm_type must be soft, tpm or tpm_if_possible.')
    lock_path = root / 'key.lock'
    try:
        descriptor = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    except OSError as error:
        raise ApiError('Cannot lock cache key initialization.') from error
    with os.fdopen(descriptor, 'r+b') as lock:
        info = os.fstat(lock.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise ApiError('Cache key lock must be private and locally owned.')
        fcntl.flock(lock, fcntl.LOCK_EX)
        software, sealed = root / 'key', root / 'sealed-key'
        has_soft, has_tpm = os.path.lexists(software), os.path.lexists(sealed)
        if has_soft and has_tpm:
            raise ApiError('Conflicting cache key backends; do not replace either key automatically.')
        if has_tpm:
            if mode == 'soft':
                raise ApiError('A TPM cache cannot be opened in software mode; reset the cache explicitly to switch.')
            blob = private_read(sealed, 4096 + len(MAGIC))
            if not blob.startswith(MAGIC) or len(blob) <= len(MAGIC):
                raise ApiError('Invalid sealed cache key.')
            return tpm_key(config, 'unseal', blob[len(MAGIC):]), 'tpm'
        if has_soft:
            if mode == 'tpm':
                raise ApiError('A software cache cannot be opened in TPM mode; reset the cache explicitly to switch.')
            key = private_read(software, 32)
            if len(key) != 32:
                raise ApiError('Invalid software cache key.')
            return key, 'soft'
        if os.path.lexists(root / 'cache.sqlite'):
            raise ApiError('Existing cache has no key; restore it or explicitly reset the cache.')
        # Auto selection is only for a new cache. Explicit transports are tried
        # even without a local device; failures never silently select software.
        use_tpm = mode == 'tpm' or (mode == 'tpm_if_possible' and
                  (config.get('tpm_tcti_name') or Path('/dev/tpmrm0').exists()))
        key = os.urandom(32)
        if use_tpm:
            blob = tpm_key(config, 'seal', key)
            # Verify recovery before publishing anything durable.
            if tpm_key(config, 'unseal', blob) != key:
                raise ApiError('TPM cache key did not round-trip.')
            private_write(sealed, MAGIC + blob)
            return key, 'tpm'
        if config.get('hsm_pin_path'):
            raise ApiError('A TPM PIN is configured but no TPM backend is selected.')
        private_write(software, key)
        return key, 'soft'
