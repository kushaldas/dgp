#!/usr/bin/env python3
"""Command-line administration for the versioned DGP API; requires Python 3.15."""

import argparse
import datetime as dt
import getpass
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import tomllib
from urllib.parse import quote
from uuid import UUID

from dgp_client import ApiError, Client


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
    if start['step'] != 'totp':
        raise ApiError('This credential requires a browser. Sign in through /ui.')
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
    root.add_argument('--debug', action='store_true', help='Print request metadata, with secrets omitted')
    sub = root.add_subparsers(dest='command', required=True)
    for name in ['login', 'reauth', 'logout']:
        sub.add_parser(name)
    session = sub.add_parser('session').add_subparsers(dest='action', required=True)
    for action in ['list', 'cleanup']:
        session.add_parser(action)
    self_commands = sub.add_parser('self').add_subparsers(dest='action', required=True)
    self_commands.add_parser('whoami')
    for entity in ['person', 'group', 'service-account']:
        commands = sub.add_parser(entity).add_subparsers(dest='action', required=True)
        commands.add_parser('list')
        for action in ['get', 'delete']:
            commands.add_parser(action).add_argument('entry')
        search = commands.add_parser('search'); search.add_argument('prefix')
        create = commands.add_parser('create'); create.add_argument('entry'); create.add_argument('display_name')
        if entity == 'service-account': create.add_argument('manager')
        if entity == 'group':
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
            ssh = commands.add_parser('ssh').add_subparsers(dest='operation', required=True)
            for operation in ['list-publickeys', 'add-publickey', 'delete-publickey']:
                op = ssh.add_parser(operation); op.add_argument('entry')
                if operation != 'list-publickeys': op.add_argument('label')
                if operation == 'add-publickey': op.add_argument('key_file', help='OpenSSH public key file')
            for operation in ['set-password', 'delete-password']:
                posix.add_parser(operation).add_argument('entry')
        if entity == 'person':
            emailed = commands.add_parser('send-reset-token'); emailed.add_argument('entry'); emailed.add_argument('--mail'); emailed.add_argument('--ttl',type=int,default=3600)
            reset = commands.add_parser('create-reset-token'); reset.add_argument('entry'); reset.add_argument('--ttl', type=int, default=3600)
        if entity == 'service-account':
            for action in ['token-list', 'token-generate', 'token-destroy']:
                op = commands.add_parser(action); op.add_argument('entry')
                if action == 'token-generate':
                    op.add_argument('label'); op.add_argument('--expires-at'); op.add_argument('--readwrite', action='store_true'); op.add_argument('--compact', action='store_true')
                if action == 'token-destroy': op.add_argument('token')
    raw = sub.add_parser('raw', help='Advanced direct JSON API request; mutations require normal server authorization')
    raw.add_argument('method', choices=['GET', 'POST', 'PUT', 'DELETE']); raw.add_argument('path'); raw.add_argument('--data-file', help='JSON file, or - for stdin')
    graph = sub.add_parser('graph'); graph.add_argument('format', choices=['mermaid', 'graphviz'])
    schema = sub.add_parser('system').add_subparsers(dest='action', required=True)
    schema.add_parser('download-schema')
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
    return root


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
    uri, ca = configuration(args)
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
        emit(client.request('GET', '/api/v1/auth/session'), args.output); return
    if args.command == 'system':
        if args.action == 'download-schema': result = client.request('GET','/openapi.json')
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
        groups = list(client.collection('/api/v1/groups'))
        lines = ['graph TD' if args.format == 'mermaid' else 'digraph directory {']
        for group in groups:
            node = 'n' + group['uuid'].replace('-', '')
            lines.append(f'  {node}["{group["name"]}"]' if args.format == 'mermaid' else f'  {node} [label="{group["name"]}"];')
            for member in client.collection(f'/api/v1/groups/{group["uuid"]}/members'):
                child = 'n' + member['uuid'].replace('-', '')
                lines.append(f'  {node} --> {child}["{member["name"]}"]' if args.format == 'mermaid' else f'  {node} -> {child};')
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
    item = resolve(client, collection, args.entry)
    target = base + '/' + item['uuid']
    if args.action == 'posix':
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
        else:
            try:
                current = client.request('GET', endpoint + '/posix')
            except ApiError as error:
                if error.status != 404: raise
                current = {'revision': 0}
            body = {'revision': current['revision'], 'shell': getattr(args, 'shell', None) or current.get('shell'), 'gidnumber': None if args.operation == 'reset-gidnumber' else (args.gidnumber if args.gidnumber is not None else current.get('gidnumber'))}
            result = client.request('PUT', endpoint + '/posix', body)
        emit(result, args.output); return
    if args.action == 'ssh':
        endpoint = '/api/v1/entries/' + item['uuid'] + '/ssh'
        if args.operation == 'list-publickeys': result = client.request('GET', endpoint)
        elif args.operation == 'add-publickey': result = client.request('PUT', endpoint + '/' + quote(args.label, safe=''), {'public_key': Path(args.key_file).read_text()})
        else: result = client.request('DELETE', endpoint + '/' + quote(args.label, safe=''))
        emit(result, args.output); return
    if args.action == 'get': result = item
    elif args.action == 'delete': result = client.request('DELETE', target + '?revision=' + str(item['revision']))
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
