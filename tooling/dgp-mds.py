"""Bounded FIDO metadata fetch/query with explicit verified bundled fallback."""
import argparse
import base64
import datetime
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import urllib.request

BUNDLE = Path('/usr/share/dgp/mds.blob.jwt')
MAX_SIZE = 16 * 1024 * 1024


def verified_query(path, expression):
    """The upstream parser verifies the signed feed and excludes compromised models."""
    result = subprocess.run(['fido-mds-tool', 'query', '--path', str(path), '--output-cert-roots', expression], capture_output=True, text=True, timeout=60)
    if result.returncode:
        raise ValueError('FIDO verifier failed')
    try:
        roots = json.loads(result.stdout)
    except ValueError:
        raise ValueError('Feed verification/query failed or matched no approved devices') from None
    if not isinstance(roots, dict) or not roots.get('cas'):
        raise ValueError('Query matched no approved devices')
    # This payload is read only after the upstream tool verifies its signature.
    encoded = path.read_text().split('.')[1]
    metadata = json.loads(base64.urlsafe_b64decode(encoded + '=' * (-len(encoded) % 4)))
    print(f"Verified FIDO feed {metadata['no']}; next update {metadata['nextUpdate']}", file=sys.stderr)
    return roots


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    fetch = commands.add_parser('fetch', help='Fetch and cryptographically validate the live FIDO feed')
    fetch.add_argument('--path', default='/tmp/mds.blob.jwt')
    query = commands.add_parser('query', help='Export approved CA/model JSON for system attestation create')
    query.add_argument('expression')
    source = query.add_mutually_exclusive_group()
    source.add_argument('--path', default='/tmp/mds.blob.jwt')
    source.add_argument('--bundled', action='store_true', help='Explicitly use the release snapshot when the live feed is unavailable')
    args = parser.parse_args()
    if args.command == 'query':
        path = BUNDLE if args.bundled else Path(args.path)
        if path.stat().st_size > MAX_SIZE:
            raise ValueError('Feed exceeds 16 MiB')
        if args.bundled:
            print('Using the bundled FIDO release snapshot; review metadata freshness before approving trust.', file=sys.stderr)
        print(json.dumps(verified_query(path, args.expression)))
        return
    destination = Path(args.path)
    # Never overwrite the previous verified copy with a failed fetch or parse.
    with urllib.request.urlopen('https://mds.fidoalliance.org/', timeout=30) as response:
        if not response.url.startswith('https://'):
            raise ValueError('Metadata transport must remain HTTPS')
        blob = response.read(MAX_SIZE + 1)
    if len(blob) > MAX_SIZE:
        raise ValueError('Feed exceeds 16 MiB')
    with tempfile.NamedTemporaryFile(dir=destination.parent, prefix='.dgp-mds-', delete=False) as temporary:
        candidate = Path(temporary.name)
        temporary.write(blob)
    try:
        verified_query(candidate, 'status gte valid')
        encoded = blob.decode().split('.')[1]
        metadata = json.loads(base64.urlsafe_b64decode(encoded + '=' * (-len(encoded) % 4)))
        if datetime.date.fromisoformat(metadata['nextUpdate']) < datetime.datetime.now(datetime.timezone.utc).date():
            raise ValueError('Live metadata is overdue for refresh; preserving the previous cache')
        candidate.replace(destination)
    finally:
        candidate.unlink(missing_ok=True)
    print('Verified metadata saved to ' + str(destination), file=sys.stderr)


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(str(error), file=sys.stderr)
        sys.exit(1)
