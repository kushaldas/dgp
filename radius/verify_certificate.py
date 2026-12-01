"""Check a FreeRADIUS-verified certificate against the current DGP key mapping.

This executable only accepts the private temporary certificate path produced by
FreeRADIUS. It never authenticates an HTTP user: the dedicated service API token
has permission to ask the network-authorization question. EAP identity is the
immutable account UUID. TLS chain verification remains FreeRADIUS's responsibility.
"""
import hashlib
import json
from pathlib import Path
import ssl
import subprocess
import sys
import urllib.request
from uuid import UUID


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Keep the service token on the configured HTTPS origin."""
    def redirect_request(self, *args, **kwargs):
        return None


def verify(settings, certificate, identity):
    """Return success only for a live mapping, account and allowed network group."""
    identity = str(UUID(identity))
    data = json.loads(Path(settings).read_text())
    public = subprocess.run(['openssl', 'x509', '-in', certificate, '-pubkey', '-noout'],
                            capture_output=True, check=True, timeout=3).stdout
    spki = subprocess.run(['openssl', 'pkey', '-pubin', '-outform', 'DER'], input=public,
                          capture_output=True, check=True, timeout=3).stdout
    fingerprint = hashlib.sha256(spki).hexdigest()
    endpoint = data['uri'] + '/api/v1/radius/certificates/' + fingerprint + '?identity=' + identity
    request = urllib.request.Request(endpoint, headers={'Authorization': 'Bearer ' + data['token']})
    opener = urllib.request.build_opener(NoRedirect(), urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=data['ca'])))
    with opener.open(request, timeout=4) as response:
        body = response.read(65537)
        if len(body)>65536 or json.loads(body)['uuid'] != identity:
            raise ValueError('Certificate identity mismatch')


if __name__ == '__main__':
    try:
        if len(sys.argv)!=4:
            raise ValueError('Expected settings, certificate and account UUID')
        verify(*sys.argv[1:])
    except Exception:
        # Never put bearer values, PEM data or HTTP response bodies in RADIUS logs.
        print('DGP certificate authorization denied', file=sys.stderr)
        raise SystemExit(1)
