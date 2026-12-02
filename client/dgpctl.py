#!/usr/bin/env python3
"""Command-line administration for the versioned DGP API; requires Python 3.12+."""

import argparse
import datetime as dt
import getpass
import hashlib
import json
import os
from pathlib import Path
import sys
import stat
import tempfile
import tomllib
from urllib.parse import quote
from uuid import UUID

from dgp_client import ApiError, Client
import dgp_badlist


def configuration(arguments):
    """Overlay system and user TOML configuration, then explicit flags/environment."""
    config = {}
    user_path = Path(os.environ.get('XDG_CONFIG_HOME', str(Path.home() / '.config'))) / 'dgp' / 'client.toml'
    for path in [Path(os.environ.get('DGP_SYSTEM_CONFIG', '/etc/dgp/client.toml')), Path(os.environ.get('DGP_CLIENT_CONFIG', user_path))]:
        if path.exists():
            with path.open('rb') as stream:
                config.update(tomllib.load(stream))
    selected = config.get(arguments.instance, {}) if arguments.instance else {}
    config.update(selected)
    uri = arguments.url or config.get('uri')
    if not uri:
        raise ApiError('Set --url, DGP_URL, or uri in client.toml.')
    ca = arguments.ca or config.get('ca_path')
    return uri, ca


def cache_path(arguments, uri):
    """Isolate accounts for every selected instance and exact HTTPS origin."""
    root = Path(os.environ.get('DGP_SESSION_DIR', str(Path(os.environ.get('XDG_STATE_HOME', str(Path.home() / '.local/state'))) / 'dgp')))
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    key = hashlib.sha256((uri.rstrip('/') + '\0' + (arguments.instance or '')).encode()).hexdigest()
    return root / (key + '.json')


def read_cache(path):
    """Refuse to read a session store made readable by another local account."""
    if not path.exists():
        return {'sessions': {}, 'default': None}
    if path.is_symlink() or path.stat().st_mode & 0o077:
        raise ApiError('The session file must be private (mode 0600).')
    return json.loads(path.read_text())


def save_cache(path, cache):
    """Atomically replace a private token file without temporary world-readable data."""
    fd, temporary = tempfile.mkstemp(prefix='.session-', dir=path.parent)
    try:
        with os.fdopen(fd, 'w') as stream:
            json.dump(cache, stream)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def emit(value, output):
    """JSON output is stable for scripts; text is deliberately straightforward."""
    if output == 'json':
        print(json.dumps(value, ensure_ascii=False))
    elif isinstance(value, list):
        for item in value:
            print(json.dumps(item, ensure_ascii=False) if isinstance(item, dict) else item)
    elif isinstance(value, dict):
        for key, item in value.items():
            print(f'{key}: {json.dumps(item, ensure_ascii=False)}')
    elif value is not None:
        print(value)


def resolve(client, collection, value):
    """CLI names are conveniences; all mutations address immutable UUIDs."""
    try:
        UUID(value)
        return client.request('GET', f'/api/v1/{collection}/{value}')
    except ValueError:
        for item in client.collection(f'/api/v1/{collection}'):
            if item['name'] == value.lower():
                return item
        raise ApiError('Entry not found.', 404) from None


def imported_hash(path):
    """Read one bounded encoded migration value without using argv or output for secrets."""
    source = sys.stdin if path == '-' else open(path, encoding='utf-8')
    try:
        try: encoded = source.read(4099).removesuffix('\n').removesuffix('\r')
        except UnicodeError: raise ApiError('Hash file must contain UTF-8 text.') from None
    finally:
        if source is not sys.stdin: source.close()
    if not encoded or len(encoded)>4096 or any(char in encoded for char in '\r\n\0'):
        raise ApiError('Hash file must contain one bounded encoded hash.')
    return encoded


def authenticate(client, name, reauth=False):
    """Preserve the server's TOTP-first order and original-credential requirement."""
    if not name:
        raise ApiError('Specify --name for authentication.')
    start = client.request('POST', '/api/v1/auth/start', {'name': name, 'reauth': reauth})
    if start['step'] == 'choose':
        selected = os.environ.get('DGP_CREDENTIAL')
        if not selected:
            for credential in start['credentials']:
                print(f"{credential['uuid']}  {credential['label']}  ({credential['kind']})", file=sys.stderr)
            selected = input('Credential UUID: ').strip()
        start = client.request('POST', '/api/v1/auth/start', {'name': name, 'reauth': reauth, 'credential': selected})
    if start['step'] not in ('totp','password'):
        raise ApiError('This credential requires a browser. Sign in through /ui.')
    if start['step'] == 'totp':
        code = os.environ.get('DGP_CODE') or getpass.getpass('Authenticator or recovery code: ')
        client.request('POST', '/api/v1/auth/totp', {'code': code})
    password = os.environ.get('DGP_PASSWORD') or getpass.getpass('Password: ')
    return client.request('POST', '/api/v1/auth/password', {'password': password})


def parser():
    """Global options have environment equivalents; structured commands share the API."""
    root = argparse.ArgumentParser(description='DGP directory client')
    root.add_argument('-H', '--url', default=os.environ.get('DGP_URL'))
    root.add_argument('-C', '--ca', default=os.environ.get('DGP_CA'))
    root.add_argument('-D', '--name', default=os.environ.get('DGP_NAME'))
    root.add_argument('-I', '--instance', default=os.environ.get('DGP_INSTANCE'))
    root.add_argument('-o', '--output', choices=['text', 'json'], default=os.environ.get('DGP_OUTPUT', 'text'))
    root.add_argument('--debug', action='store_true', default=os.environ.get('DGP_DEBUG', '').lower() in ('1','true','yes'), help='Print request metadata, with secrets omitted')
    sub = root.add_subparsers(dest='command', required=True)
    for name in ['login', 'reauth', 'logout']:
        sub.add_parser(name)
    session = sub.add_parser('session').add_subparsers(dest='action', required=True)
    for action in ['list', 'cleanup']:
        session.add_parser(action)
    catalog = sub.add_parser('schema').add_subparsers(dest='action', required=True)
    classes = catalog.add_parser('class').add_subparsers(dest='operation', required=True)
    classes.add_parser('list')
    classes.add_parser('get').add_argument('entry')
    attributes = catalog.add_parser('attribute').add_subparsers(dest='operation', required=True)
    attributes.add_parser('search').add_argument('prefix')
    attributes.add_parser('list').set_defaults(prefix='')
    attributes.add_parser('get').add_argument('entry')
    for commands in [classes, attributes]:
        for operation in ['create','update','delete']:
            command = commands.add_parser(operation); command.add_argument('entry')
            if operation != 'delete': command.add_argument('config_file')
            if operation != 'create': command.add_argument('--revision', type=int, required=True)
    self_commands = sub.add_parser('self').add_subparsers(dest='action', required=True)
    self_commands.add_parser('whoami')
    identify=self_commands.add_parser('identify-user').add_subparsers(dest='operation',required=True)
    identify.add_parser('start').add_argument('person')
    for operation in ['accept','confirm','status','cancel']:
        identify.add_parser(operation).add_argument('verification')
    self_commands.add_parser('use-reset-token', help='Enter an enrollment token privately and stage credentials')
    self_commands.add_parser('enroll-device', help='Create a private enrollment link valid for at most 15 minutes')
    passwords = self_commands.add_parser('application-password').add_subparsers(dest='operation', required=True)
    passwords.add_parser('list')
    generate = passwords.add_parser('generate'); generate.add_argument('application'); generate.add_argument('label')
    passwords.add_parser('revoke').add_argument('credential')
    for entity in ['person', 'group', 'service-account']:
        commands = sub.add_parser(entity).add_subparsers(dest='action', required=True)
        commands.add_parser('list')
        extensions = commands.add_parser('extensions').add_subparsers(dest='operation', required=True)
        extensions.add_parser('show').add_argument('entry')
        command = extensions.add_parser('patch'); command.add_argument('entry'); command.add_argument('config_file'); command.add_argument('--revision', type=int, required=True)
        for action in ['get', 'delete']:
            commands.add_parser(action).add_argument('entry')
        edit = commands.add_parser('update'); edit.add_argument('entry'); edit.add_argument('--revision', type=int)
        edit.add_argument('--new-name')
        if entity == 'group': edit.add_argument('--description')
        else: edit.add_argument('--displayname', '--display-name', dest='display_name')
        mail = edit.add_mutually_exclusive_group()
        mail.add_argument('--mail', action='append'); mail.add_argument('--clear-mail', action='store_true')
        if entity == 'person':
            legal = edit.add_mutually_exclusive_group()
            legal.add_argument('--legalname', '--legal-name', dest='legal_name')
            legal.add_argument('--clear-legalname', action='store_true')
        if entity != 'group':
            validity = commands.add_parser('validity').add_subparsers(dest='operation', required=True)
            validity.add_parser('show').add_argument('entry')
            for operation in ['begin-from', 'expire-at']:
                command = validity.add_parser(operation); command.add_argument('entry'); command.add_argument('value')
                command.add_argument('--revision', type=int)
        if entity != 'person':
            manager = commands.add_parser('manager').add_subparsers(dest='operation', required=True)
            manager.add_parser('show').add_argument('entry')
            command = manager.add_parser('set'); command.add_argument('entry'); command.add_argument('manager')
            command.add_argument('--revision', type=int)
        search = commands.add_parser('search'); search.add_argument('prefix')
        create = commands.add_parser('create'); create.add_argument('entry'); create.add_argument('display_name', **({'nargs':'?', 'default':''} if entity == 'group' else {}))
        if entity == 'service-account': create.add_argument('manager')
        if entity == 'group':
            mail_setter = commands.add_parser('set-mail'); mail_setter.add_argument('entry'); mail_setter.add_argument('addresses', nargs='*')
            policy = commands.add_parser('account-policy').add_subparsers(dest='operation', required=True)
            for operation in ['show', 'enable', 'disable']:
                policy.add_parser(operation).add_argument('entry')
            for field in ['auth-expiry','privilege-expiry','password-minimum-length','credential-type-minimum','webauthn-attestation-ca-list','limit-search-max-results','limit-search-max-filter-test','allow-primary-cred-fallback']:
                command = policy.add_parser(field); command.add_argument('entry')
                if field == 'webauthn-attestation-ca-list': command.add_argument('value', nargs='*', help='Approved trust profile names; no names denies all passkeys')
                elif field == 'credential-type-minimum': command.add_argument('value', choices=['any','mfa','passkey','attested_passkey'])
                elif field == 'allow-primary-cred-fallback': command.add_argument('value', choices=['true','false'])
                else: command.add_argument('value', type=int)
                policy.add_parser('reset-'+field).add_argument('entry')
            create.add_argument('--manager')
            for action in ['list-members', 'add-members', 'remove-members']:
                op = commands.add_parser(action); op.add_argument('entry')
                if action != 'list-members': op.add_argument('members', nargs='+')
        posix = commands.add_parser('posix').add_subparsers(dest='operation', required=True)
        for operation in ['show', 'set', 'reset-gidnumber']:
            op = posix.add_parser(operation); op.add_argument('entry')
            if operation == 'set':
                op.add_argument('--gidnumber', type=int); op.add_argument('--shell')
        if entity != 'group':
            certificates = commands.add_parser('certificate', help='Preview client certificate management').add_subparsers(dest='operation',required=True)
            for operation in ['status','create','delete']:
                command = certificates.add_parser(operation); command.add_argument('entry')
                if operation == 'create': command.add_argument('certificate_file'); command.add_argument('label')
                elif operation == 'delete': command.add_argument('certificate')
            ssh = commands.add_parser('ssh').add_subparsers(dest='operation', required=True)
            for operation in ['list-publickeys', 'add-publickey', 'delete-publickey']:
                op = ssh.add_parser(operation); op.add_argument('entry')
                if operation != 'list-publickeys': op.add_argument('label')
                if operation == 'add-publickey': op.add_argument('key_file', help='OpenSSH public key file')
            for operation in ['set-password', 'delete-password']:
                posix.add_parser(operation).add_argument('entry')
            imported = posix.add_parser('import-password'); imported.add_argument('entry'); imported.add_argument('hash_file', help='Encoded hash file, or - for stdin; never a command-line hash')
        if entity == 'person':
            sessions = commands.add_parser('session').add_subparsers(dest='operation', required=True)
            sessions.add_parser('status').add_argument('entry')
            destroy = sessions.add_parser('destroy'); destroy.add_argument('entry'); destroy.add_argument('session_id')
            credentials = commands.add_parser('credential').add_subparsers(dest='operation',required=True)
            for operation in ['status','update','softlock-reset']:
                credentials.add_parser(operation).add_argument('entry', **({'nargs':'?'} if operation == 'update' else {}))
            for operation in ['create-reset-token', 'send-reset-token']:
                command = credentials.add_parser(operation); command.add_argument('entry'); command.add_argument('--ttl', type=int, default=3600)
                if operation == 'send-reset-token': command.add_argument('--mail')
            credentials.add_parser('use-reset-token', help='Enter the token privately')
            federated = credentials.add_parser('enroll-federated'); federated.add_argument('entry'); federated.add_argument('provider'); federated.add_argument('label'); federated.add_argument('--subject-file')
            imported = credentials.add_parser('import-password'); imported.add_argument('entry'); imported.add_argument('hash_file', help='Encoded hash file, or - for stdin')
            radius = commands.add_parser('radius').add_subparsers(dest='operation', required=True)
            for operation in ['generate-secret','show-secret','delete-secret']:
                radius.add_parser(operation).add_argument('entry')
            emailed = commands.add_parser('send-reset-token'); emailed.add_argument('entry'); emailed.add_argument('--mail'); emailed.add_argument('--ttl',type=int,default=3600)
            reset = commands.add_parser('create-reset-token'); reset.add_argument('entry'); reset.add_argument('--ttl', type=int, default=3600)
        if entity == 'service-account':
            credentials = commands.add_parser('credential').add_subparsers(dest='operation', required=True)
            for operation in ['generate', 'status', 'delete']:
                command = credentials.add_parser(operation); command.add_argument('entry')
                if operation == 'generate': command.add_argument('--expires-at')
            tokens = commands.add_parser('api-token').add_subparsers(dest='operation', required=True)
            for operation in ['status', 'generate', 'destroy']:
                command = tokens.add_parser(operation); command.add_argument('entry')
                if operation == 'generate':
                    command.add_argument('label'); command.add_argument('--expires-at'); command.add_argument('--readwrite', action='store_true'); command.add_argument('--compact', action='store_true')
                if operation == 'destroy': command.add_argument('token')
            for action in ['token-list', 'token-generate', 'token-destroy']:
                op = commands.add_parser(action); op.add_argument('entry')
                if action == 'token-generate':
                    op.add_argument('label'); op.add_argument('--expires-at'); op.add_argument('--readwrite', action='store_true'); op.add_argument('--compact', action='store_true')
                if action == 'token-destroy': op.add_argument('token')
    raw = sub.add_parser('raw', help='Advanced direct JSON API request; mutations require normal server authorization')
    raw.add_argument('method', choices=['GET', 'POST', 'PUT', 'PATCH', 'DELETE']); raw.add_argument('path'); raw.add_argument('--data-file', help='JSON file, or - for stdin')
    graph = sub.add_parser('graph'); graph.add_argument('format', choices=['mermaid', 'graphviz']); graph.add_argument('classes', nargs='*', help='Optional group, person and service-account classes')
    schema = sub.add_parser('system').add_subparsers(dest='action', required=True)
    profiles = schema.add_parser('access-control').add_subparsers(dest='operation', required=True)
    profiles.add_parser('list')
    for operation in ['get','create','update','delete']:
        command = profiles.add_parser(operation); command.add_argument('entry')
        if operation in ['create','update']: command.add_argument('config_file')
        if operation in ['update','delete']: command.add_argument('--revision', type=int, required=True)
    features = schema.add_parser('feature').add_subparsers(dest='operation', required=True)
    features.add_parser('list')
    for operation in ['enable', 'disable']:
        features.add_parser(operation).add_argument('feature', choices=['hmac_name_feature', 'account_signup_feature', 'account_recovery_feature'])
    schema.add_parser('download-schema')
    schema.add_parser('api').add_subparsers(dest='operation', required=True).add_parser('download-schema')
    domain = schema.add_parser('domain').add_subparsers(dest='operation', required=True)
    for operation in ['show','remove-image']: domain.add_parser(operation)
    for operation in ['set-displayname','set-image']: domain.add_parser(operation).add_argument('value')
    for operation in ['set-allow-easter-eggs','set-hmac-name-feature','set-allow-account-recovery']:
        domain.add_parser(operation).add_argument('value', choices=['true','false'])
    for operation in ['set-ldap-basedn','set-ldap-allow-unix-password-bind','set-ldap-queryable-attrs']:
        domain.add_parser(operation).add_argument('value')
    badlist = schema.add_parser('badlist').add_subparsers(dest='operation', required=True)
    show = badlist.add_parser('show'); show.add_argument('--after'); show.add_argument('--limit', type=int, default=100)
    for operation in ['prepare', 'upload']:
        command = badlist.add_parser(operation); command.add_argument('input_file', help='UTF-8 lines, or - for stdin')
        command.add_argument('--pre-hashed', action='store_true', help='Input already contains SHA-256 hexadecimal digests')
        if operation == 'prepare': command.add_argument('output_file', help='Create a new private digest file; never overwrite')
        else: command.add_argument('--dry-run', action='store_true', help='Validate locally without server access or mutation')
    denied = schema.add_parser('denied-names').add_subparsers(dest='operation', required=True)
    denied.add_parser('list', aliases=['show'])
    for operation in ['append','remove']: denied.add_parser(operation).add_argument('names', nargs='+')
    denied.add_parser('set', help='Explicitly replace the entire configurable list').add_argument('names', nargs='*')
    attestation = schema.add_parser('attestation').add_subparsers(dest='operation', required=True)
    attestation.add_parser('list')
    for operation in ['get', 'create', 'update', 'delete']:
        command = attestation.add_parser(operation); command.add_argument('profile')
        if operation in ('create', 'update'): command.add_argument('trust_file', help='Canonical fido-mds-tool certificate-root JSON')
        if operation in ('update', 'delete'): command.add_argument('--revision', type=int, required=True, help='Revision originally inspected with get')
    schema.add_parser('entries').add_subparsers(dest='operation', required=True).add_parser('reload')
    sync = schema.add_parser('sync').add_subparsers(dest='operation', required=True)
    sync.add_parser('list')
    for operation in ['create', 'get', 'generate-token', 'destroy-token', 'set-yield-attributes', 'get-yield-attributes', 'set-credential-portal', 'get-credential-portal', 'force-refresh', 'finalise', 'terminate']:
        command = sync.add_parser(operation); command.add_argument('source')
        if operation == 'generate-token': command.add_argument('label')
        if operation == 'set-yield-attributes': command.add_argument('attributes', nargs='*')
        if operation == 'set-credential-portal': command.add_argument('portal', nargs='?')
        if operation in ('finalise', 'terminate'): command.add_argument('--confirm', help='Repeat the source name to confirm the irreversible operation')
    applications = schema.add_parser('application').add_subparsers(dest='operation', required=True)
    applications.add_parser('list')
    for operation in ['create', 'update', 'delete']:
        command = applications.add_parser(operation); command.add_argument('application')
        if operation != 'delete': command.add_argument('display_name'); command.add_argument('group')
    ldap = schema.add_parser('ldap').add_subparsers(dest='operation', required=True)
    ldap.add_parser('show')
    for operation in ['set-basedn', 'set-allow-password-bind', 'set-queryable-attrs']:
        ldap.add_parser(operation).add_argument('value')
    radius = schema.add_parser('radius').add_subparsers(dest='operation', required=True)
    radius.add_parser('show')
    radius.add_parser('configure').add_argument('data_file', help='JSON network policy file without credentials')
    mail = schema.add_parser('mail').add_subparsers(dest='operation',required=True)
    mail.add_parser('show')
    configure_mail = mail.add_parser('configure')
    configure_mail.add_argument('--enabled',action=argparse.BooleanOptionalAction,default=False)
    configure_mail.add_argument('--recovery',action=argparse.BooleanOptionalAction,default=False)
    configure_mail.add_argument('--signup',action=argparse.BooleanOptionalAction,default=False)
    queue = schema.add_parser('message-queue').add_subparsers(dest='operation',required=True)
    queue.add_parser('list')
    for operation in ['get','mark-as-sent','resend']:
        queue.add_parser(operation).add_argument('message')
    test_mail = queue.add_parser('send-test-message'); test_mail.add_argument('entry'); test_mail.add_argument('--mail')
    federation = schema.add_parser('federation').add_subparsers(dest='operation', required=True)
    federation.add_parser('list')
    for operation in ['get','create','update','delete']:
        command = federation.add_parser(operation); command.add_argument('provider')
        if operation in ('create','update'):
            command.add_argument('config_file', help='JSON provider config without a secret'); command.add_argument('--secret-file', help='Private UTF-8 client secret file')
        if operation in ('update','delete'): command.add_argument('--revision', type=int, required=True)
        if operation == 'update': command.add_argument('--rediscover', action='store_true')
    oauth = schema.add_parser('oauth2').add_subparsers(dest='operation', required=True)
    oauth.add_parser('list')
    for operation in ['create', 'create-public']:
        command = oauth.add_parser(operation); command.add_argument('client'); command.add_argument('display_name'); command.add_argument('landing_url')
    for operation in ['get', 'delete', 'show-basic-secret', 'reset-basic-secret', 'device-flow-enable', 'device-flow-disable', 'enable-pkce', 'warning-insecure-client-disable-pkce', 'enable-consent-prompt', 'disable-consent-prompt', 'enable-localhost-redirects', 'disable-localhost-redirects', 'prefer-short-username', 'prefer-spn-username', 'warning-enable-legacy-crypto', 'disable-legacy-crypto', 'remove-image', 'get-service-binding', 'remove-service-binding']:
        oauth.add_parser(operation).add_argument('client')
    for operation in ['set-displayname', 'set-landing-url', 'add-redirect-url', 'delete-redirect-url', 'revoke-cryptographic-key', 'set-image', 'set-service-binding']:
        command = oauth.add_parser(operation); command.add_argument('client'); command.add_argument('value')
    for operation in ['set-refresh-token-expiry', 'rotate-cryptographic-keys']:
        command = oauth.add_parser(operation); command.add_argument('client'); command.add_argument('value', nargs='?')
    for operation in ['update-scope-map', 'update-sup-scope-map', 'delete-scope-map', 'delete-sup-scope-map']:
        command = oauth.add_parser(operation); command.add_argument('client'); command.add_argument('group')
        if operation.startswith('update'): command.add_argument('scopes', nargs='+')
    for operation in ['update-claim-map', 'delete-claim-map', 'update-claim-map-join']:
        command = oauth.add_parser(operation); command.add_argument('client'); command.add_argument('claim')
        if operation == 'update-claim-map-join': command.add_argument('join', choices=['array', 'csv', 'ssv'])
        else:
            command.add_argument('group')
            if operation == 'update-claim-map': command.add_argument('values', nargs='+')
    return root


def feature_command(client, args):
    """Change one explicit feature through its original revision-checked writer."""
    domain_path, mail_path = '/api/v1/system/domain', '/api/v1/system/mail'
    if args.operation == 'list':
        domain = client.request('GET', domain_path)
        mail = client.request('GET', mail_path)
        return [{'name':'hmac_name_feature','enabled':domain['hmac_name_feature']},
                {'name':'account_signup_feature','enabled':mail['allow_signup']},
                {'name':'account_recovery_feature','enabled':mail['allow_account_recovery']}]
    if args.feature == 'hmac_name_feature':
        current = client.request('GET', domain_path)
        body = {key:current[key] for key in ('display_name','allow_easter_eggs','hmac_name_feature','revision')}
        body['hmac_name_feature'] = args.operation == 'enable'
        return client.request('PUT', domain_path, body)
    current = client.request('GET', mail_path)
    current['allow_signup' if args.feature == 'account_signup_feature' else 'allow_account_recovery'] = args.operation == 'enable'
    return client.request('PUT', mail_path, current)


def private_text(path, limit):
    """Read private bounded text without putting provider secrets in argv or diagnostics."""
    with open(path, 'rb') as stream:
        metadata = os.fstat(stream.fileno())
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_mode & 0o077:
            raise ApiError('Secret and subject files must be private regular files (mode 0600 or 0400).')
        value = stream.read(limit + 3)
    try: value = value.decode('utf-8').rstrip('\r\n')
    except UnicodeError: raise ApiError('Private text must be UTF-8.') from None
    if not value or len(value.encode('utf-8')) > limit: raise ApiError('Private text has an invalid length.')
    return value


def federation_command(client, args):
    """Trust configuration requires explicit revisions and keeps client secrets write-only."""
    base = '/api/v1/system/federation'
    if args.operation == 'list': return client.request('GET', base)
    endpoint = base + '/' + quote(args.provider, safe='')
    if args.operation == 'get': return client.request('GET', endpoint)
    if args.operation == 'delete': return client.request('DELETE', endpoint + '?revision=' + str(args.revision))
    with open(args.config_file, 'rb') as stream: raw = stream.read(16385)
    if len(raw) > 16384: raise ApiError('Provider configuration exceeds 16 KiB.')
    body = {'config':json.loads(raw)}
    if args.secret_file: body['secret'] = private_text(args.secret_file, 4096)
    if args.operation == 'create': body['name'] = args.provider
    else: body.update(revision=args.revision, rediscover=args.rediscover)
    return client.request('POST' if args.operation == 'create' else 'PUT', base if args.operation == 'create' else endpoint, body)


def sync_command(client, args):
    """Use live revisions and explicit names for irreversible source endings."""
    base = '/api/v1/system/sync'
    if args.operation == 'list': return client.request('GET', base)
    if args.operation == 'create': return client.request('POST', base, {'name':args.source})
    source = next((s for s in client.request('GET', base)['items'] if args.source in (s['name'],s['uuid'])), None)
    if source is None: raise ApiError('Sync source not found.', 404)
    endpoint = base + '/' + source['uuid']
    if args.operation == 'get': return source
    if args.operation == 'generate-token': return client.request('POST', endpoint+'/tokens', {'label':args.label})
    if args.operation == 'destroy-token': return client.request('DELETE', endpoint+'/tokens')
    if args.operation == 'force-refresh': return client.request('POST', endpoint+'/force-refresh')
    if args.operation in ('finalise', 'terminate'):
        confirmation = args.confirm
        if confirmation is None and sys.stdin.isatty():
            confirmation = input('This permanently ends synchronization. Type '+source['name']+' to confirm: ')
        if confirmation != source['name']: raise ApiError('Repeat the source name with --confirm to confirm this irreversible operation.')
        return client.request('POST', endpoint+'/'+args.operation, {'confirm':confirmation,'revision':source['revision']})
    if args.operation.startswith('get-'): return source[args.operation[4:].replace('-','_')]
    attributes = args.attributes if args.operation == 'set-yield-attributes' else source['yield_attributes']
    portal = args.portal if args.operation == 'set-credential-portal' else source['credential_portal']
    return client.request('PUT', endpoint, {'revision':source['revision'],'yield_attributes':attributes,'credential_portal':portal})


def oauth_command(client, args):
    """Use revision-checked application updates for all convenience commands."""
    base = '/api/v1/system/oauth2'
    operation = args.operation
    if operation == 'list': return client.request('GET', base)
    if not args.client or len(args.client) > 64 or any(c not in 'abcdefghijklmnopqrstuvwxyz0123456789_.-' for c in args.client):
        raise ApiError('Invalid client name.')
    endpoint = base + '/' + args.client
    if operation in ('create', 'create-public'):
        return client.request('POST', base, {'name': args.client, 'config': {'display_name': args.display_name, 'landing_url': args.landing_url, 'public': operation == 'create-public'}})
    if operation == 'get': return client.request('GET', endpoint)
    if operation == 'get-service-binding': return client.request('GET', endpoint + '/service-binding')
    if operation == 'remove-service-binding': return client.request('DELETE', endpoint + '/service-binding')
    if operation == 'set-service-binding': return client.request('POST', endpoint + '/service-binding', {'service_token': Path(args.value).read_text().strip()})
    if operation == 'set-image': return client.request('PUT', endpoint + '/image', Path(args.value).read_bytes())
    if operation == 'remove-image': return client.request('DELETE', endpoint + '/image')
    if operation == 'show-basic-secret': return client.request('GET', endpoint + '/secret')
    if operation == 'reset-basic-secret': return client.request('POST', endpoint + '/secret')
    if operation == 'rotate-cryptographic-keys': return client.request('POST', endpoint + '/keys', {'activate_at': args.value})
    if operation == 'revoke-cryptographic-key':
        if '/' in args.value or '?' in args.value or '#' in args.value: raise ApiError('Invalid key ID.')
        return client.request('DELETE', endpoint + '/keys/' + args.value)
    current = client.request('GET', endpoint)
    if operation == 'delete': return client.request('DELETE', endpoint + '?revision=' + str(current['revision']))
    config = current['config']
    switches = {'device-flow-enable': ('device_flow', True), 'device-flow-disable': ('device_flow', False), 'enable-pkce': ('pkce_required', True), 'warning-insecure-client-disable-pkce': ('pkce_required', False), 'enable-consent-prompt': ('consent_required', True), 'disable-consent-prompt': ('consent_required', False), 'enable-localhost-redirects': ('localhost_redirects', True), 'disable-localhost-redirects': ('localhost_redirects', False), 'prefer-short-username': ('short_username', True), 'prefer-spn-username': ('short_username', False), 'warning-enable-legacy-crypto': ('legacy_crypto', True), 'disable-legacy-crypto': ('legacy_crypto', False)}
    if operation in switches:
        key, value = switches[operation]; config[key] = value
    elif operation in ('set-displayname', 'set-landing-url'):
        config['display_name' if operation == 'set-displayname' else 'landing_url'] = args.value
    elif operation == 'set-refresh-token-expiry': config['refresh_expiry'] = int(args.value) if args.value else 43200
    elif operation in ('add-redirect-url', 'delete-redirect-url'):
        values = set(config['redirect_uris']); values.add(args.value) if operation.startswith('add') else values.discard(args.value); config['redirect_uris'] = sorted(values)
    elif 'scope-map' in operation:
        mapping = config['supplemental_scope_map' if 'sup-scope-map' in operation else 'scope_map']; group = resolve(client, 'groups', args.group)['uuid']
        if operation.startswith('delete'): mapping.pop(group, None)
        else: mapping[group] = args.scopes
    else:
        claim = config['claim_map'].setdefault(args.claim, {'join': 'array', 'groups': {}})
        if operation == 'update-claim-map-join': claim['join'] = args.join
        else:
            group = resolve(client, 'groups', args.group)['uuid']
            if operation == 'delete-claim-map': claim['groups'].pop(group, None)
            else: claim['groups'][group] = args.values
    return client.request('PUT', endpoint, {'revision': current['revision'], 'config': config})


def credential_editor(client, person=None):
    """Keep the edit capability in memory; an interrupted session never commits."""
    if person is None:
        secret=getpass.getpass('Enrollment token: ')
        edit=client.request('POST','/api/v1/credential-updates',{'reset_token':secret})['token']
    else:
        edit=client.request('POST','/api/v1/persons/'+person+'/credential-updates')['token']
    base='/api/v1/credential-updates/current'
    def request(method='GET',suffix='',data=None):
        return client.request(method,base+suffix,data,edit_token=edit)
    print('Changes are staged. Commands: status, strength, label, password, recovery, revoke-recovery, remove, mfa, unix-password, remove-unix-password, ssh, remove-ssh, commit, cancel.')
    try:
        while True:
            command=input('credential update> ').strip()
            try:
                if command in ('status','?','help'):emit(request(),'json')
                elif command=='strength':
                    purpose=input('Password purpose [primary/single_factor/unix]: ').strip()
                    if purpose not in ('primary','single_factor','unix'):raise ApiError('Use primary, single_factor or unix.')
                    emit(request('POST','/password-feedback',{'password':getpass.getpass('Password to check: '),'purpose':purpose}),'json')
                elif command in ('label','password','recovery','revoke-recovery','remove'):
                    credential=str(UUID(input('Credential UUID: ').strip()))
                    body={'credential':credential}
                    if command=='label':body['label']=input('New label: ')
                    elif command=='password':
                        body['password']=getpass.getpass('New password: ')
                        if body['password']!=getpass.getpass('Confirm password: '):raise ApiError('Passwords do not match.')
                    endpoint={'recovery':'recovery-codes','revoke-recovery':'recovery-codes'}.get(command,command)
                    method='PUT' if command in ('label','password') else 'DELETE' if command=='revoke-recovery' else 'POST'
                    emit(request(method,'/'+endpoint,body),'json')
                elif command=='mfa':
                    label=input('Authenticator label: ');password=getpass.getpass('New password: ')
                    if password!=getpass.getpass('Confirm password: '):raise ApiError('Passwords do not match.')
                    emit(request('POST','/mfa/start',{'label':label,'password':password}),'json')
                    emit(request('POST','/mfa/finish',{'code':getpass.getpass('Authenticator code: ')}),'json')
                elif command in ('unix-password','remove-unix-password'):
                    password=None
                    if command=='unix-password':
                        password=getpass.getpass('New machine password: ')
                        if password!=getpass.getpass('Confirm machine password: '):raise ApiError('Passwords do not match.')
                    emit(request('PUT','/unix-password',{'password':password}),'json')
                elif command in ('ssh','remove-ssh'):
                    label=input('SSH key label: ')
                    key=Path(input('Public key file: ')).read_text() if command=='ssh' else None
                    emit(request('PUT','/ssh',{'label':label,'public_key':key}),'json')
                elif command=='commit':
                    if input('Commit all changes? [yes/no] ').strip()=='yes':
                        result=request('POST','/commit');edit=None;emit(result,'json');return
                elif command=='cancel':return
                else:print('Unknown command. Use status to inspect staged changes.')
            except (ApiError,ValueError,OSError) as error:print(str(error),file=sys.stderr)
    except (EOFError,KeyboardInterrupt):
        print('\nChanges cancelled.')
    finally:
        if edit:
            try:request('DELETE')
            except ApiError:pass


def identify_command(client,args):
    """Codes prove the selected accounts only; never cache them with login sessions."""
    base='/api/v1/self/identify'
    if args.operation=='start':return client.request('POST',base,{'person':resolve(client,'persons',args.person)['uuid']})
    endpoint=base+'/'+str(UUID(args.verification))
    if args.operation=='status':return client.request('GET',endpoint)
    if args.operation=='cancel':return client.request('DELETE',endpoint)
    return client.request('POST',endpoint+'/'+args.operation,{'code':getpass.getpass('Verification code: ')})


def anonymous_command(client, args):
    """Use only the explicit public projection without reading a session cache."""
    if args.command == 'login' or (args.command == 'self' and args.action == 'whoami'):
        return client.request('GET', '/api/v1/public/session')
    if args.command in ('person', 'group', 'service-account') and args.action == 'posix' and args.operation == 'show':
        kind = 'groups' if args.command == 'group' else 'accounts'
        return client.request('GET', '/api/v1/unix/' + kind + '/' + quote(args.entry, safe=''))
    if args.command in ('person', 'group') and args.action in ('list', 'search', 'get', 'list-members'):
        base = '/api/v1/public/' + ('persons' if args.command == 'person' else 'groups')
        if args.action in ('list', 'search'):
            if args.action == 'search': base += '?q=' + quote(args.prefix, safe='')
            return list(client.collection(base))
        value = client.request('GET', base + '/' + quote(args.entry, safe=''))
        if args.action == 'get': return value
        if value.get('members_truncated'):
            raise ApiError('Public membership is truncated; use an authenticated account to list all members.')
        return value['members']
    if args.command == 'raw' and args.method == 'GET' and args.path.startswith('/api/v1/public/') and not args.data_file:
        return client.request('GET', args.path)
    raise ApiError('Anonymous selection supports login, self whoami, person/group reads, POSIX show, and raw public GET only.')


def bounded_json(path):
    """Bound administrative JSON before decoding or sending it to the directory."""
    with open(path,'rb') as stream: raw=stream.read(16385)
    if len(raw)>16384: raise ApiError('Configuration exceeds 16384 bytes.')
    try: return json.loads(raw)
    except (ValueError,UnicodeDecodeError) as error: raise ApiError('Configuration must contain valid JSON.') from error


def definition_command(client,args,base):
    """Preserve caller-observed revisions; never fetch a new revision before writing."""
    if args.operation == 'list': return client.request('GET',base)
    target=base+'/'+quote(args.entry,safe='')
    if args.operation == 'get': return client.request('GET',target)
    if args.operation == 'delete': return client.request('DELETE',target+'?revision='+str(args.revision))
    config=bounded_json(args.config_file)
    if args.operation == 'create': return client.request('POST',base,{'name':args.entry,'config':config})
    return client.request('PUT',target,{'revision':args.revision,'config':config})


def main(argv=None):
    """Execute a single operation; never print cached credentials in normal output."""
    # Global options are accepted before or after structured subcommands.
    arguments = list(sys.argv[1:] if argv is None else argv)
    global_options, command_options = [], []
    value_options = {'-H', '--url', '-C', '--ca', '-D', '--name', '-I', '--instance', '-o', '--output'}
    index = 0
    while index < len(arguments):
        argument = arguments[index]
        if argument in value_options:
            global_options.extend(arguments[index:index + 2]); index += 2
        elif argument == '--debug' or any(argument.startswith(option + '=') for option in value_options if option.startswith('--')):
            global_options.append(argument); index += 1
        else:
            command_options.append(argument); index += 1
    args = parser().parse_args(global_options + command_options)
    if args.command == 'system' and args.action == 'domain':
        ldap_aliases = {'set-ldap-basedn':'set-basedn', 'set-ldap-allow-unix-password-bind':'set-allow-password-bind', 'set-ldap-queryable-attrs':'set-queryable-attrs'}
        if args.operation in ldap_aliases:
            args.action, args.operation = 'ldap', ldap_aliases[args.operation]
        elif args.operation == 'set-allow-account-recovery':
            args.action, args.operation, args.feature = 'feature', 'enable' if args.value == 'true' else 'disable', 'account_recovery_feature'
    if args.command == 'service-account' and args.action == 'api-token':
        args.action = {'status':'token-list', 'generate':'token-generate', 'destroy':'token-destroy'}[args.operation]
    if args.command == 'person' and args.action == 'credential' and args.operation in ('create-reset-token','send-reset-token'):
        args.action = args.operation
    if args.command == 'person' and args.action == 'credential' and args.operation == 'use-reset-token':
        args.command, args.action = 'self', 'use-reset-token'

    if args.command == 'system' and args.action == 'badlist' and (args.operation == 'prepare' or getattr(args, 'dry_run', False)):
        spool, counts = dgp_badlist.prepare(args.input_file, args.pre_hashed)
        with spool:
            if args.operation == 'prepare':
                dgp_badlist.save_prepared(spool, args.output_file)
                counts['output_file'] = args.output_file
            else: counts['dry_run'] = True
        emit(counts, args.output); return
    uri, ca = configuration(args)
    if args.name and args.name.lower() == 'anonymous':
        # Explicit public selection must not inherit a privileged bearer, cookie
        # or cached default account, and needs no session-store permissions.
        result = anonymous_command(Client(uri, ca), args)
        emit(result, args.output); return
    path = cache_path(args, uri)
    cache = read_cache(path)
    name = args.name or cache.get('default')
    cached = cache['sessions'].get(name, {})
    token = os.environ.get('DGP_API_TOKEN') or cached.get('token')
    client = Client(uri, ca, token)
    if args.debug:
        print(f'DGP {args.command} at {uri} (credentials omitted)', file=sys.stderr)
    if args.command == 'login':
        client.token = None
        result = authenticate(client, name)
        cache['sessions'][name] = result
        cache['default'] = name
        save_cache(path, cache)
        emit({key: value for key, value in result.items() if key != 'token'}, args.output)
        return
    if args.command == 'reauth':
        emit(authenticate(client, name, reauth=True), args.output)
        return
    if args.command == 'logout':
        client.request('POST', '/api/v1/auth/logout')
        cache['sessions'].pop(name, None)
        if cache.get('default') == name: cache['default'] = None
        save_cache(path, cache)
        return
    if args.command == 'session':
        now = dt.datetime.now(dt.timezone.utc)
        if args.action == 'cleanup':
            cache['sessions'] = {key: value for key, value in cache['sessions'].items() if dt.datetime.fromisoformat(value['expires_at'].replace('Z', '+00:00')) > now}
            if cache.get('default') not in cache['sessions']: cache['default'] = None
            save_cache(path, cache)
        emit([{'name': key, **{k: v for k, v in value.items() if k != 'token'}} for key, value in cache['sessions'].items()], args.output)
        return
    if args.command == 'self':
        if args.action == 'identify-user':
            emit(identify_command(client,args),args.output); return
        if args.action == 'use-reset-token':
            credential_editor(client); return
        if args.action == 'whoami': result = client.request('GET', '/api/v1/auth/session')
        elif args.action == 'enroll-device':
            result = client.request('POST', '/api/v1/self/device-invitations'); result.pop('qr_svg', None)
        else:
            base = '/api/v1/self/application-passwords'
            if args.operation == 'list': result = client.request('GET', base)
            elif args.operation == 'generate': result = client.request('POST', base, {'application':args.application,'label':args.label})
            else: result = client.request('DELETE', base + '/' + str(UUID(args.credential)))
        emit(result, args.output); return
    if args.command == 'schema':
        endpoint = '/api/v1/schema/' + ('classes' if args.action == 'class' else 'attributes')
        if args.operation in ('create','update','delete') or (args.operation == 'get' and args.entry.startswith('x_')):
            emit(definition_command(client,args,endpoint),args.output);return
        definitions = client.request('GET', '/api/v1/schema')
        if args.action == 'class':
            if args.operation == 'list': result = [{'name':name, 'schema':value} for name,value in sorted(definitions.items())]
            else:
                if args.entry not in definitions: raise ApiError('Schema type not found.', 404)
                result = {'name':args.entry,'schema':definitions[args.entry]}
        else:
            if args.operation == 'get':
                result = [{'class':name,'attribute':attribute,'schema':value} for name,definition in sorted(definitions.items()) for attribute,value in sorted(definition.get('properties',{}).items()) if attribute == args.entry]
                if not result: raise ApiError('Schema attribute not found.',404)
            else:
                result = [{'class':name,'attribute':attribute,'schema':value} for name,definition in sorted(definitions.items()) for attribute,value in sorted(definition.get('properties',{}).items()) if attribute.casefold().startswith(args.prefix.casefold())]
                # Include unattached custom attributes as well as fields on classes.
                result += [{'class':None,'attribute':value['name'],'schema':value['config']} for value in client.request('GET',endpoint) if value['name'].casefold().startswith(args.prefix.casefold())]
        emit(result,args.output);return
    if args.command == 'system':
        if args.action == 'access-control': result = definition_command(client,args,'/api/v1/system/access-controls')
        elif args.action == 'feature': result = feature_command(client, args)
        elif args.action in ('download-schema','api'): result = client.request('GET','/openapi.json')
        elif args.action == 'badlist':
            if args.operation == 'show':
                query = '?limit=' + str(args.limit)
                if args.after is not None: query += '&after=' + quote(args.after, safe='')
                result = client.request('GET', '/api/v1/system/breached-passwords' + query)
            else:
                spool, counts = dgp_badlist.prepare(args.input_file, args.pre_hashed)
                with spool: result = {**counts, **dgp_badlist.upload(client, spool)}
        elif args.action == 'denied-names':
            if args.operation in ('list','show'): result = client.request('GET','/api/v1/system/denied-names')
            elif args.operation in ('append','remove'): result = client.request('PATCH','/api/v1/system/denied-names',{args.operation:args.names})
            else: result = client.request('PUT','/api/v1/system/denied-names',{'names':args.names})
        elif args.action == 'domain':
            base = '/api/v1/system/domain'
            if args.operation == 'show': result = client.request('GET',base)
            elif args.operation == 'set-image': result = client.request('PUT',base+'/image',Path(args.value).read_bytes())
            elif args.operation == 'remove-image': result = client.request('DELETE',base+'/image')
            else:
                current = client.request('GET',base)
                body = {key:current[key] for key in ('display_name','allow_easter_eggs','hmac_name_feature','revision')}
                field = {'set-displayname':'display_name','set-allow-easter-eggs':'allow_easter_eggs','set-hmac-name-feature':'hmac_name_feature'}[args.operation]
                body[field] = args.value if field == 'display_name' else args.value == 'true'
                result = client.request('PUT',base,body)
        elif args.action == 'attestation':
            base = '/api/v1/system/attestation'
            endpoint = base + '/' + quote(getattr(args, 'profile', ''), safe='')
            if args.operation == 'list': result = client.request('GET', base)
            elif args.operation == 'get': result = client.request('GET', endpoint)
            elif args.operation == 'delete': result = client.request('DELETE', endpoint + '?revision=' + str(args.revision))
            else:
                trust = json.loads(Path(args.trust_file).read_text())
                body = {'trust':trust, **({'name':args.profile} if args.operation == 'create' else {'revision':args.revision})}
                result = client.request('POST' if args.operation == 'create' else 'PUT', base if args.operation == 'create' else endpoint, body)
        elif args.action == 'entries': result = client.request('POST', '/api/v1/system/entries/reload')
        elif args.action == 'sync': result = sync_command(client, args)
        elif args.action == 'oauth2': result = oauth_command(client, args)
        elif args.action == 'federation': result = federation_command(client, args)
        elif args.action == 'radius':
            current = client.request('GET', '/api/v1/system/radius')
            result = current if args.operation == 'show' else client.request('PUT', '/api/v1/system/radius', {'revision':current['revision'],'config':json.loads(Path(args.data_file).read_text())})
        elif args.action == 'application':
            base = '/api/v1/system/application'
            if args.operation == 'list': result = client.request('GET', base)
            else:
                current = None if args.operation == 'create' else next((a for a in client.request('GET', base)['items'] if a['name'] == args.application), None)
                if args.operation != 'create' and current is None: raise ApiError('Application not found.', 404)
                endpoint = base + '/' + quote(args.application, safe='')
                if args.operation == 'delete': result = client.request('DELETE', endpoint + '?revision=' + str(current['revision']))
                else:
                    body = {'display_name':args.display_name,'allow_group':resolve(client,'groups',args.group)['uuid']}
                    if current: body['revision'] = current['revision']
                    else: body['name'] = args.application
                    result = client.request('PUT' if current else 'POST', endpoint if current else base, body)
        elif args.action == 'ldap':
            base = '/api/v1/system/ldap'; current = client.request('GET', base)
            if args.operation == 'show': result = current
            else:
                field = {'set-basedn':'basedn','set-allow-password-bind':'allow_password_bind','set-queryable-attrs':'queryable_attrs'}[args.operation]
                value = args.value
                if field == 'allow_password_bind':
                    if value not in ('true','false'): raise ApiError('Use true or false.')
                    value = value == 'true'
                elif field == 'queryable_attrs': value = int(value)
                elif value == 'default': value = None
                current[field] = value; result = client.request('PUT',base,current)
        elif args.action == 'mail':
            current = client.request('GET','/api/v1/system/mail')
            result = current if args.operation == 'show' else client.request('PUT','/api/v1/system/mail',{'revision':current['revision'],'enabled':args.enabled,'allow_account_recovery':args.recovery,'allow_signup':args.signup})
        else:
            base = '/api/v1/system/message-queue'
            if args.operation == 'list': result = list(client.collection(base))
            elif args.operation == 'send-test-message': result = client.request('POST',base+'/test',{'person':resolve(client,'persons',args.entry)['uuid'],'mail':args.mail})
            else:
                endpoint = base + '/' + str(UUID(args.message))
                result = client.request('GET',endpoint) if args.operation == 'get' else client.request('POST',endpoint+('/sent' if args.operation=='mark-as-sent' else '/resend'))
        emit(result,args.output); return
    if args.command == 'raw':
        data = None
        if args.data_file:
            data = json.loads(sys.stdin.read() if args.data_file == '-' else Path(args.data_file).read_text())
        if not args.path.startswith('/api/v1/'):
            raise ApiError('Raw paths must begin with /api/v1/.')
        emit(client.request(args.method, args.path, data), args.output); return
    if args.command == 'graph':
        selected = set(args.classes or ['group','person','service-account'])
        if selected - {'group','person','service-account'}: raise ApiError('Graph classes must be group, person or service-account.')
        entries, groups = [], []
        for kind, collection in [('group','groups'),('person','persons'),('service-account','service-accounts')]:
            if kind in selected:
                values = list(client.collection('/api/v1/' + collection))
                entries.extend(values)
                if kind == 'group': groups = values
        included = {entry['uuid'] for entry in entries}
        lines = ['graph TD' if args.format == 'mermaid' else 'digraph directory {']
        for entry in entries:
            node = 'n' + entry['uuid'].replace('-', '')
            lines.append(f'  {node}["{entry["name"]}"]' if args.format == 'mermaid' else f'  {node} [label="{entry["name"]}"];')
        for group in groups:
            if group['uuid'] not in included: continue
            node = 'n' + group['uuid'].replace('-', '')
            for member in client.collection(f'/api/v1/groups/{group["uuid"]}/members'):
                if member['uuid'] not in included: continue
                child = 'n' + member['uuid'].replace('-', '')
                lines.append(f'  {node} --> {child}' if args.format == 'mermaid' else f'  {node} -> {child};')
        if args.format == 'graphviz': lines.append('}')
        print('\n'.join(lines)); return
    collection = {'person': 'persons', 'group': 'groups', 'service-account': 'service-accounts'}[args.command]
    base = '/api/v1/' + collection
    if args.action in ('list', 'search'):
        items = list(client.collection(base))
        if args.action == 'search': items = [item for item in items if item['name'].startswith(args.prefix.lower())]
        emit(items, args.output); return
    if args.action == 'create':
        body = {'name': args.entry}
        if args.command == 'group':
            body['description'] = args.display_name
            if args.manager: body['entry_managed_by'] = resolve_any(client, args.manager)['uuid']
        else: body['display_name'] = args.display_name
        if args.command == 'service-account': body['entry_managed_by'] = resolve_any(client, args.manager)['uuid']
        emit(client.request('POST', base, body), args.output); return
    if args.action == 'posix' and args.operation == 'show':
        kind = 'groups' if args.command == 'group' else 'accounts'
        value = client.request('GET', '/api/v1/unix/' + kind + '/' + quote(args.entry, safe=''))
        emit(client.request('GET', '/api/v1/entries/' + value['uuid'] + '/posix'), args.output); return
    if args.command == 'person' and args.action == 'credential' and args.operation == 'update' and args.entry is None:
        current_session = client.request('GET', '/api/v1/auth/session')
        if not current_session.get('person') or not current_session.get('credential'):
            raise ApiError('Select a person explicitly or sign in with a person credential.')
        args.entry = current_session['person']
    item = resolve(client, collection, args.entry)
    target = base + '/' + item['uuid']
    if args.action == 'extensions':
        endpoint = '/api/v1/entries/' + item['uuid'] + '/extensions'
        if args.operation == 'show': result = client.request('GET',endpoint)
        else:
            body = bounded_json(args.config_file)
            if not isinstance(body,dict) or 'revision' in body: raise ApiError('Patch file must be an object without revision; supply --revision explicitly.')
            result = client.request('PATCH',endpoint,dict(body,revision=args.revision))
        emit(result,args.output);return
    if args.action == 'session':
        endpoint = target + '/sessions'
        result = client.request('GET', endpoint) if args.operation == 'status' else client.request('DELETE', endpoint + '/' + str(UUID(args.session_id)))
        emit(result, args.output); return
    if args.action == 'set-mail':
        emit(client.request('PATCH', target + '?revision=' + str(item['revision']), {'mail':args.addresses}), args.output); return
    if args.action == 'credential' and args.operation == 'enroll-federated':
        providers = client.request('GET', '/api/v1/federation/providers')
        provider = next((value for value in providers if args.provider in (value['name'],value['uuid'])), None)
        if provider is None: raise ApiError('Enabled provider not found.', 404)
        subject = private_text(args.subject_file, 255) if args.subject_file else getpass.getpass('Provider subject identifier: ')
        emit(client.request('POST', target + '/credentials/federated', {'provider':provider['uuid'],'subject':subject,'label':args.label}), args.output); return
    if args.action == 'credential' and args.operation == 'softlock-reset':
        emit(client.request('POST', target + '/softlock-reset'), args.output); return
    if args.action in ('update', 'validity', 'manager'):
        revision = getattr(args, 'revision', None)
        revision = item['revision'] if revision is None else revision
        if args.action == 'manager':
            if args.operation == 'show': result = {key:item[key] for key in ('uuid','name','revision','entry_managed_by')}
            else:
                owner = None if args.manager == 'clear' else resolve_any(client, args.manager)['uuid']
                if owner is None and args.command == 'service-account': raise ApiError('A service account requires a manager.')
                result = client.request('PUT', target + '/manager?revision=' + str(revision), {'entry_managed_by':owner})
        elif args.action == 'validity' and args.operation == 'show':
            result = {key:item[key] for key in ('uuid','name','revision','valid_from','expires_at')}
        else:
            if args.action == 'validity':
                field = 'valid_from' if args.operation == 'begin-from' else 'expires_at'
                value = args.value
                clear = ('any', 'clear') if field == 'valid_from' else ('clear', 'epoch')
                if value in clear: value = None
                else:
                    date = dt.datetime.now(dt.timezone.utc) if value == 'now' else dt.datetime.fromisoformat(value.replace('Z','+00:00'))
                    if date.tzinfo is None or date.utcoffset() is None: raise ApiError('Validity times require an explicit time zone.')
                    value = date.astimezone(dt.timezone.utc).isoformat()
                body = {field:value}
            else:
                body = {}
                for argument, field in [('new_name','name'),('display_name','display_name'),('legal_name','legal_name'),('description','description'),('mail','mail')]:
                    value = getattr(args, argument, None)
                    if value is not None: body[field] = value
                if args.clear_mail: body['mail'] = []
                if getattr(args, 'clear_legalname', False): body['legal_name'] = None
                if not body: raise ApiError('Specify at least one metadata field to update.')
            result = client.request('PATCH', target + '?revision=' + str(revision), body)
        if args.action == 'update' and args.command == 'person' and 'name' in body and token and token == cached.get('token'):
            if client.request('GET', '/api/v1/auth/session')['person'] == item['uuid']:
                cache['sessions'].pop(name, None)
                cache['sessions'][result['name']] = cached
                if cache.get('default') == name: cache['default'] = result['name']
                save_cache(path, cache)
        emit(result, args.output); return
    if args.action == 'account-policy':
        if args.operation == 'show': result = {key:item[key] for key in ('uuid','name','revision','policy')}
        else:
            endpoint = target + '/policy?revision=' + str(item['revision'])
            if args.operation == 'disable': result = client.request('DELETE', endpoint)
            else:
                policy = {key:value for key,value in (item['policy'] or {}).items() if value is not None}
                if args.operation != 'enable':
                    reset = args.operation.startswith('reset-')
                    field = (args.operation[6:] if reset else args.operation).replace('-','_')
                    value = None if reset else args.value
                    if field == 'allow_primary_cred_fallback' and not reset: value = value == 'true'
                    if reset: policy.pop(field, None)
                    else: policy[field] = value
                result = client.request('PUT', endpoint, policy)
        emit(result, args.output); return
    elif args.action == 'posix':
        endpoint = '/api/v1/entries/' + item['uuid']
        if args.operation == 'show':
            result = client.request('GET', endpoint + '/posix')
        elif args.operation == 'set-password':
            password = getpass.getpass('New machine password: ')
            if password != getpass.getpass('Confirm machine password: '):
                raise ApiError('Passwords do not match.')
            result = client.request('PUT', endpoint + '/unix-password', {'password': password})
        elif args.operation == 'delete-password':
            result = client.request('DELETE', endpoint + '/unix-password')
        elif args.operation == 'import-password':
            encoded = imported_hash(args.hash_file)
            result = client.request('POST', endpoint + '/unix-password/import', {'hash':encoded})
        else:
            try:
                current = client.request('GET', endpoint + '/posix')
            except ApiError as error:
                if error.status != 404: raise
                current = {'revision': 0}
            body = {'revision': current['revision'], 'shell': getattr(args, 'shell', None) or current.get('shell'), 'gidnumber': None if args.operation == 'reset-gidnumber' else (args.gidnumber if args.gidnumber is not None else current.get('gidnumber'))}
            result = client.request('PUT', endpoint + '/posix', body)
        emit(result, args.output); return
    if args.action == 'certificate':
        endpoint = '/api/v1/entries/' + item['uuid'] + '/certificates'
        if args.operation == 'status': result = client.request('GET',endpoint)
        elif args.operation == 'create': result = client.request('POST',endpoint,{'certificate_pem':Path(args.certificate_file).read_text(),'label':args.label})
        else: result = client.request('DELETE',endpoint + '/' + str(UUID(args.certificate)))
        emit(result,args.output); return
    if args.action == 'ssh':
        endpoint = '/api/v1/entries/' + item['uuid'] + '/ssh'
        if args.operation == 'list-publickeys': result = client.request('GET', endpoint)
        elif args.operation == 'add-publickey': result = client.request('PUT', endpoint + '/' + quote(args.label, safe=''), {'public_key': Path(args.key_file).read_text()})
        else: result = client.request('DELETE', endpoint + '/' + quote(args.label, safe=''))
        emit(result, args.output); return
    if args.action == 'get': result = item
    elif args.action == 'delete': result = client.request('DELETE', target + '?revision=' + str(item['revision']))
    elif args.action == 'radius':
        method = {'generate-secret':'POST','show-secret':'GET','delete-secret':'DELETE'}[args.operation]
        result = client.request(method, target + '/radius')
    elif args.action == 'credential' and args.command == 'person':
        if args.operation == 'update':
            credential_editor(client,item['uuid']); return
        if args.operation == 'import-password':
            result = client.request('POST',target+'/credentials/import-password',{'hash':imported_hash(args.hash_file)})
        else: result = client.request('GET',target+'/credentials')
    elif args.action == 'credential':
        if args.operation == 'status': result = [item for item in client.request('GET', target + '/tokens') if item.get('generated_password')]
        else: result = client.request('POST' if args.operation == 'generate' else 'DELETE', target + '/generated-password', {'expires_at': args.expires_at} if args.operation == 'generate' else None)
    elif args.action == 'send-reset-token': result = client.request('POST', target + '/credential-reset-email', {'mail':args.mail,'ttl':args.ttl})
    elif args.action == 'create-reset-token': result = client.request('POST', target + '/credential-reset', {'ttl': args.ttl})
    elif args.action == 'token-list': result = client.request('GET', target + '/tokens')
    elif args.action == 'token-generate': result = client.request('POST', target + '/tokens', {'label': args.label, 'expires_at': args.expires_at, 'readwrite': args.readwrite, 'compact': args.compact})
    elif args.action == 'token-destroy': result = client.request('DELETE', target + '/tokens/' + str(UUID(args.token)))
    elif args.action == 'list-members': result = list(client.collection(target + '/members'))
    else:
        members = {member['uuid'] for member in client.collection(target + '/members')}
        requested = {resolve_any(client, name)['uuid'] for name in args.members}
        members = members | requested if args.action == 'add-members' else members - requested
        result = client.request('PUT', target + '/members?revision=' + str(item['revision']), {'members': sorted(members)})
    emit(result, args.output)


def resolve_any(client, name):
    """Resolve an owner/member across the single shared directory namespace."""
    for collection in ['persons', 'groups', 'service-accounts']:
        try:
            return resolve(client, collection, name)
        except ApiError as error:
            if error.status != 404: raise
    raise ApiError('Entry not found.', 404)


if __name__ == '__main__':
    try:
        main()
    except (ApiError, ValueError, OSError, EOFError) as error:
        print(f'dgpctl: {error}', file=sys.stderr)
        raise SystemExit(1)
