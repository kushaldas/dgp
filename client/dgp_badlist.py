"""Bounded local breach-list preparation; plaintext never reaches the directory.

Validate the complete input into a private temporary digest spool before any
network operation. Uploads are append-only, idempotent batches; a network failure
can leave earlier batches committed and reports that fact explicitly.
"""

import hashlib
import os
from pathlib import Path
import re
import sys
import tempfile

from dgp_client import ApiError


def prepare(source, pre_hashed=False):
    """Return a private rewindable digest spool and counts, without logging input."""
    spool = tempfile.TemporaryFile(mode='w+t', encoding='ascii')
    stream = None
    lines, count, blank, total = 0, 0, 0, 0
    try:
        stream = sys.stdin.buffer if source == '-' else open(source, 'rb')
        while True:
            raw = stream.readline(1026)
            if not raw: break
            lines += 1; total += len(raw)
            if lines > 1000000 or total > 128 * 1024 * 1024 or len(raw) > 1024:
                raise ApiError('Breach input exceeds its line or size limit.')
            value = raw.removesuffix(b'\n').removesuffix(b'\r')
            if not value:
                blank += 1
                continue
            if pre_hashed:
                if not re.fullmatch(b'[0-9a-fA-F]{64}', value):
                    raise ApiError('Invalid SHA-256 digest on input line ' + str(lines) + '.')
                digest = value.decode('ascii').lower()
            else:
                try:
                    password = value.decode('utf-8')
                except UnicodeDecodeError:
                    raise ApiError('Invalid UTF-8 on input line ' + str(lines) + '.') from None
                if len(password) > 128:
                    raise ApiError('Password exceeds 128 characters on input line ' + str(lines) + '.')
                digest = hashlib.sha256(value).hexdigest()
            spool.write(digest + '\n')
            count += 1
        spool.flush(); spool.seek(0)
        return spool, {'digests': count, 'blank_lines': blank}
    except Exception:
        spool.close()
        raise
    finally:
        if stream is not None and stream is not sys.stdin.buffer: stream.close()


def save_prepared(spool, destination):
    """Publish a new private digest file; never overwrite another file or symlink."""
    target = Path(destination)
    descriptor, temporary = tempfile.mkstemp(prefix='.dgp-badlist-', dir=target.parent)
    try:
        with os.fdopen(descriptor, 'w', encoding='ascii') as output:
            for line in spool: output.write(line)
            output.flush(); os.fsync(output.fileno())
        # link is atomic and refuses an existing destination, including symlinks.
        os.link(temporary, target, follow_symlinks=False)
    finally:
        os.unlink(temporary)


def upload(client, spool):
    """Report acknowledged records, not newly inserted or globally unique rows."""
    batch, submitted, batches = [], 0, 0
    def send(values):
        try:
            client.request('POST', '/api/v1/system/breached-passwords', {'sha256': values})
        except ApiError as error:
            raise ApiError(f'Upload stopped after {submitted} acknowledged digests; earlier batches remain. {error}', error.status) from error
    for line in spool:
        batch.append(line.strip())
        if len(batch) == 128:
            send(batch); submitted += len(batch); batches += 1; batch = []
    if batch:
        send(batch); submitted += len(batch); batches += 1
    return {'submitted': submitted, 'batches': batches}
