"""Generate private FreeRADIUS configuration from validated operator-owned TOML."""
from pathlib import Path
import ipaddress
import json
import os
import re
import tomllib
from urllib.parse import urlsplit


def literal(value):
    """Reject interpolation syntax before writing a FreeRADIUS quoted literal."""
    if not isinstance(value, str) or not value.isascii() or any(c in value for c in ('\x00', '\n', '\r', '%', '$')):
        raise ValueError('Invalid configuration literal')
    return json.dumps(value, ensure_ascii=True)


def configure(config_path, root):
    data = tomllib.loads(Path(config_path).read_text())
    if set(data) - {'uri', 'token_file', 'ca', 'certificate', 'key', 'client_ca', 'client_crl_path', 'radius_clients'}:
        raise ValueError('Unknown RADIUS configuration key')
    if not 1 <= len(data.get('radius_clients', [])) <= 256:
        raise ValueError('Configure 1..256 RADIUS clients')
    uri = data['uri'].rstrip('/')
    origin = urlsplit(uri)
    if origin.scheme != 'https' or not origin.hostname or origin.username or origin.password or origin.path or origin.query or origin.fragment:
        raise ValueError('DGP URI must be an HTTPS origin')
    token_path = Path(data['token_file'])
    if token_path.is_symlink() or token_path.stat().st_mode & 0o077:
        raise ValueError('Service token file must be private (mode 0600 or 0400)')
    token = token_path.read_text().strip()
    if not re.fullmatch(r'svc_[A-Za-z0-9_.-]{40,128}', token):
        raise ValueError('Use a DGP service API token')
    root = Path(root)
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    for sub in ('mods-enabled', 'sites-enabled', 'log', 'run', 'certs'):
        (root/sub).mkdir(mode=0o700, exist_ok=True)
    clients = []
    for index, client in enumerate(data['radius_clients']):
        address = str(ipaddress.ip_network(client['ipaddr'], strict=False))
        secret = client['secret']
        if len(secret) < 32 or len(secret)>128:
            raise ValueError('RADIUS client secret must contain 32..128 characters')
        clients.append(f'client nas{index} {{\n ipaddr = {address}\n secret = {literal(secret)}\n require_message_authenticator = yes\n}}\n')
    if not clients:
        raise ValueError('Configure at least one RADIUS client')
    (root/'clients.conf').write_text(''.join(clients))
    (root/'dictionary').write_text('')
    return data, token


def write_runtime(data, token, root):
    """Use only the PAP, MSCHAP, EAP and verified HTTPS modules needed here."""
    root = Path(root)
    crl = '' if not data.get('client_crl_path') else 'ca_path = ' + literal(data['client_crl_path']) + '\n  check_crl = yes\n'
    verifier = str(Path(__file__).with_name('verify_certificate.py').resolve())
    if any(c in verifier + str(root) for c in (' ', '"', "'", '%', '$', '\\')):
        raise ValueError('Runtime and verifier paths must not contain quoting or interpolation characters')
    settings = root / 'certificate-verifier.json'
    settings.write_text(json.dumps({'uri':data['uri'].rstrip('/'),'ca':data['ca'],'token':token}))
    settings.chmod(0o600)
    (root/'certs').mkdir(mode=0o700, exist_ok=True)
    (root/'radiusd.conf').write_text(f'''
prefix = /usr
libdir = /usr/lib/freeradius
confdir = {literal(str(root))}
logdir = ${{confdir}}/log
run_dir = ${{confdir}}/run
pidfile = ${{run_dir}}/radius.pid
name = dgp-radius
max_request_time = 30
cleanup_delay = 5
max_requests = 1024
hostname_lookups = no
log {{
 destination = stdout
 colourise = no
 auth = yes
 auth_badpass = no
 auth_goodpass = no
}}
security {{
 max_attributes = 128
 reject_delay = 1
 status_server = no
}}
thread pool {{
 start_servers = 2
 max_servers = 8
 min_spare_servers = 1
 max_spare_servers = 4
}}
$INCLUDE clients.conf
modules {{
 $INCLUDE mods-enabled/
}}
instantiate {{ }}
$INCLUDE sites-enabled/
''')
    (root/'mods-enabled/pap').write_text('pap { normalise = yes }\n')
    (root/'mods-enabled/mschap').write_text('''mschap {
 use_mppe = yes
 require_encryption = yes
 require_strong = yes
}\n''')
    (root/'mods-enabled/always').write_text('''always reject { rcode = reject }\n''')
    (root/'mods-enabled/rest').write_text(f'''rest {{
 connect_uri = {literal(data['uri'].rstrip('/'))}
 connect_timeout = 4
 tls {{
  ca_info_file = {literal(data['ca'])}
  check_cert = yes
  check_cert_cn = yes
 }}
 authorize {{
  uri = "${{..connect_uri}}/api/v1/radius/accounts/%{{User-Name}}"
  method = get
  force_to = json
  tls = ${{..tls}}
  timeout = 4
 }}
 pool {{
  start = 1
  min = 1
  max = 8
  spare = 1
  uses = 0
  lifetime = 0
  idle_timeout = 60
 }}
}}\n''')
    (root/'mods-enabled/eap').write_text(f'''eap {{
 default_eap_type = peap
 timer_expire = 60
 ignore_unknown_eap_types = no
 max_sessions = 128
 tls-config tls-common {{
  private_key_file = {literal(data['key'])}
  certificate_file = {literal(data['certificate'])}
  ca_file = {literal(data['client_ca'])}
  {crl}tls_min_version = "1.2"
  tls_max_version = "1.3"
  cache {{ enable = no }}
  verify {{
   tmpdir = {literal(str(root/'certs'))}
   client = "/usr/bin/python3 {verifier} {settings} %{{TLS-Client-Cert-Filename}} %{{User-Name}}"
  }}
 }}
 tls {{
  tls = tls-common
  virtual_server = dgp-certificate
 }}
 peap {{
  tls = tls-common
  default_eap_type = mschapv2
  copy_request_to_tunnel = no
  use_tunneled_reply = yes
  virtual_server = dgp-inner
  require_client_cert = no
 }}
 mschapv2 {{ }}
}}\n''')
    certificate_rest = (root/'mods-enabled/rest').read_text().replace('rest {', 'rest rest_certificate {', 1).replace('/radius/accounts/', '/radius/identities/')
    (root/'mods-enabled/rest_certificate').write_text(certificate_rest)
    lookup = f'''update control {{
   &REST-HTTP-Header := {literal('Authorization: Bearer ' + token)}
  }}
  rest
  if (!(ok || updated)) {{
   reject
  }}
  if (!&control:Cleartext-Password) {{
   reject
  }}
'''
    (root/'sites-enabled/dgp').write_text('''server dgp {
 listen {
  type = auth
  ipaddr = *
  port = 1812
 }
 authorize {
  if (&EAP-Message) {
   eap { ok = return }
  } else {
''' + lookup + '''
   mschap
   pap
  }
 }
 authenticate {
  Auth-Type PAP {
   pap
  }
  Auth-Type MS-CHAP {
   mschap
  }
  eap
 }
}
server dgp-inner {
 authorize {
''' + lookup + '''
  mschap
  eap { ok = return }
  pap
 }
 authenticate {
  Auth-Type PAP {
   pap
  }
  Auth-Type MS-CHAP {
   mschap
  }
  eap
 }
}
# This virtual server runs after verified EAP-TLS and the live SPKI callback.
server dgp-certificate {
 authorize {
  update control {
   &REST-HTTP-Header := "AUTHORIZATION_PLACEHOLDER"
  }
  rest_certificate
  if (!(ok || updated)) {
   reject
  }
  if (&reply:Tunnel-Private-Group-Id) {
   update outer.reply {
    &Tunnel-Type := &reply:Tunnel-Type
    &Tunnel-Medium-Type := &reply:Tunnel-Medium-Type
    &Tunnel-Private-Group-Id := &reply:Tunnel-Private-Group-Id
   }
  }
  update control {
   &Auth-Type := Accept
  }
 }
}
'''.replace('"AUTHORIZATION_PLACEHOLDER"', literal('Authorization: Bearer ' + token)))


def main():
    """Generate private configuration and replace this process with FreeRADIUS."""
    import sys
    os.umask(0o077)
    path = sys.argv[1] if len(sys.argv)>1 else '/data/radius.toml'
    root = '/tmp/dgp-radius'
    data, token = configure(path, root)
    write_runtime(data, token, root)
    os.execvp('freeradius', ['freeradius', '-f', '-l', 'stdout', '-d', root])


if __name__ == '__main__':
    main()
