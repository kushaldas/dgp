"""Local Unix directory cache and SSH helpers over a bounded Unix-socket protocol.

The daemon keeps encrypted account, group and offline password-verifier records.
Online denials always invalidate cached authorization. Only an actual transport
failure permits offline use, and both cache age and account validity still apply.
"""

import argparse
import base64
import ctypes
import datetime as dt
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import socket
import socketserver
import sqlite3
import stat
import struct
import sys
import threading
import time
import tomllib
from urllib.parse import quote, urlsplit
import uuid

from dgp_client import ApiError, Client
from dgp_unix_key import cache_key, private_read
from dgp_unix_home import layout

MAX_MESSAGE = 512 * 1024
MAX_ID = 2147483647
DIRECTORY_NAME = re.compile(r'[a-z][a-z0-9_.-]{0,63}')
# Fields only this daemon adds; a directory record carrying them is forged.
HOST_FIELDS = ('local', 'directory_groups', 'directory_name')


def configuration(path):
    """Use one administrator-owned TOML file; never load user configuration as root."""
    with open(path, 'rb') as stream:
        return tomllib.load(stream)


def canonical_name(key, origin):
    """Accept only this origin's SPNs; never strip a foreign identity's domain."""
    if '@' in key:
        name, domain = key.rsplit('@', 1)
        if not name or domain.lower() != urlsplit(origin).hostname:
            raise ApiError('Unknown directory domain.', 404)
        return name
    return key


def uuid_shaped(value):
    """Any string a UUID parser accepts is an identifier, never a name."""
    try:
        uuid.UUID(value)
    except (AttributeError, TypeError, ValueError):
        return False
    return True


def decimal_id(value):
    """A canonical unsigned decimal, as NSS formats a numeric uid/gid request."""
    return isinstance(value, str) and value.isascii() and value.isdigit() and str(int(value)) == value


def text(value, limit=256):
    """Bounded printable text, safe for colon-free NSS fields after presentation."""
    return isinstance(value, str) and len(value) <= limit and not any(ord(c) < 32 or ord(c) == 127 for c in value)


def directory_identity(value):
    """A canonical directory UUID, name and number, with JSON types checked exactly."""
    return (isinstance(value, dict) and uuid_shaped(value.get('uuid')) and isinstance(value.get('name'), str)
            and DIRECTORY_NAME.fullmatch(value['name']) is not None and not uuid_shaped(value['name'])
            and type(value.get('gidnumber')) is int and 1 <= value['gidnumber'] <= MAX_ID)


def token_file(path):
    """The service token is a bearer secret: read it only from a private file."""
    if not path:
        return None
    try:
        return private_read(path, 4096).decode('ascii').strip()
    except (ApiError, UnicodeDecodeError) as error:
        raise ApiError('The service account token file must be a private ASCII file owned by this process.') from error


def read_line(connection, limit, timeout):
    """Read one newline-terminated message within a total deadline, not per receive."""
    deadline = time.monotonic() + timeout
    data = bytearray()
    while len(data) <= limit:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError('Local request deadline exceeded.')
        connection.settimeout(remaining)
        chunk = connection.recv(min(65536, limit + 1 - len(data)))
        if not chunk:
            break
        end = chunk.find(b'\n')
        if end >= 0:
            data += chunk[:end + 1]
            break
        data += chunk
    return bytes(data)


def valid(account):
    """Re-evaluate absolute validity locally rather than trusting a cached boolean."""
    now = dt.datetime.now(dt.timezone.utc)
    start = account.get('valid_from')
    end = account.get('expires_at')
    return account.get('valid', False) and (not start or dt.datetime.fromisoformat(start) <= now) and (not end or dt.datetime.fromisoformat(end) > now)


def request_socket(path, payload):
    """Send one request with a total deadline and a strict response size bound."""
    deadline = time.monotonic() + 10
    with socket.socket(socket.AF_UNIX) as connection:
        connection.settimeout(10)
        connection.connect(path)
        connection.settimeout(max(deadline - time.monotonic(), 0.001))
        connection.sendall(json.dumps(payload).encode() + b'\n')
        data = read_line(connection, MAX_MESSAGE, max(deadline - time.monotonic(), 0.001))
    if len(data) > MAX_MESSAGE or not data.endswith(b'\n'):
        raise ApiError('Invalid local daemon response.')
    response = json.loads(data)
    if 'error' in response:
        raise ApiError(response['error'], response.get('status'))
    return response['result']


class Cache:
    """AES-GCM encrypted cache bound to the exact directory origin and record key."""

    def __init__(self, directory, origin, config=None):
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        self.root = Path(directory)
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        info = self.root.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise ApiError('The cache directory must be owned by this daemon and mode 0700.')
        key, self.backend = cache_key(self.root, config or {})
        self.cipher = AESGCM(key)
        self.origin = origin
        self.lock = threading.RLock()
        self.db = sqlite3.connect(self.root / 'cache.sqlite', check_same_thread=False)
        os.chmod(self.root / 'cache.sqlite', 0o600)
        self.db.execute('CREATE TABLE IF NOT EXISTS cache (key TEXT PRIMARY KEY, value BLOB NOT NULL)')

    def put(self, key, value):
        """Encrypt contents and their write time; authentication detects local corruption."""
        nonce = os.urandom(12)
        payload = json.dumps({'at': time.time(), 'value': value}).encode()
        sealed = nonce + self.cipher.encrypt(nonce, payload, (self.origin + '\0' + key).encode())
        with self.lock, self.db:
            self.db.execute('INSERT OR REPLACE INTO cache VALUES (?,?)', (key, sealed))

    def get(self, key, lifetime):
        """A corrupted, expired or origin-mismatched record is an ordinary cache miss."""
        with self.lock:
            row = self.db.execute('SELECT value FROM cache WHERE key=?', (key,)).fetchone()
        if not row:
            return None
        try:
            value = json.loads(self.cipher.decrypt(row[0][:12], row[0][12:], (self.origin + '\0' + key).encode()))
            if 0 <= time.time() - value['at'] <= lifetime:
                return value['value']
        except Exception:
            # Ciphertext is untrusted local state, never a reason to crash NSS/PAM.
            return None
        return None

    def delete(self, key):
        """Remove a record without returning its old secret material."""
        with self.lock, self.db:
            self.db.execute('DELETE FROM cache WHERE key=?', (key,))


class Provider:
    """Local account precedence, remote lookup and explicitly bounded offline access."""

    def __init__(self, config):
        self.config = config
        self.provider = config.get('provider', {})
        token = token_file(self.provider.get('service_account_token_path'))
        self.client = Client(config['uri'], config.get('ca_path'), token, timeout=config.get('request_timeout', 5))
        # Directory UIDs/GIDs below this floor are ignored, keeping them out of host
        # system ranges even when no local passwd/group entry exists yet.
        self.min_id = config.get('min_id', 1000)
        if type(self.min_id) is not int or not 1 <= self.min_id <= MAX_ID:
            raise ApiError('min_id must be an integer from 1 to 2147483647.')
        self.cache = Cache(config.get('cache_path', '/var/lib/dgp-unixd'), self.client.uri, config)
        self.cache_timeout = min(max(int(config.get('cache_timeout', 300)), 0), 86400)
        self.offline_timeout = min(max(int(config.get('offline_timeout', 86400)), 0), 604800)
        self.auth_lock = threading.Lock()
        self.host = urlsplit(self.client.uri).hostname
        self.local_lock = threading.RLock()
        self.local_files = {}
        for option in ('uid_attr_map', 'gid_attr_map'):
            if config.get(option, 'name') not in ('name', 'spn'):
                raise ApiError(option + ' must be name or spn.')
        self.group_maps = self.provider.get('map_group', [])
        if not isinstance(self.group_maps, list) or len(self.group_maps) > 128:
            raise ApiError('At most 128 local group mappings are supported.')
        for mapping in self.group_maps:
            if not isinstance(mapping, dict) or set(mapping) != {'local', 'with'} or any(not isinstance(value, str) or not value or len(value) > 320 or any(c in value for c in ('/', chr(92), ':', chr(10), chr(13), chr(0))) for value in mapping.values()):
                raise ApiError('Group mappings require bounded local and with identifiers.')
            self.directory_key(mapping['with'])


    def local_records(self, kind):
        """Cache parsed local files until their inode, size or modification time changes."""
        path = self.config.get('passwd_path', '/etc/passwd') if kind == 'accounts' else self.config.get('group_path', '/etc/group')
        info = os.stat(path)
        fingerprint = (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)
        with self.local_lock:
            old = self.local_files.get(kind)
            if old and old[0] == fingerprint:
                return old[1]
            records = []
            for line in Path(path).read_text().splitlines():
                fields = line.split(':')
                if len(fields) != (7 if kind == 'accounts' else 4) or not fields[2].isdigit():
                    continue
                if kind == 'accounts':
                    if not fields[3].isdigit(): continue
                    records.append({'name': fields[0], 'uidnumber': int(fields[2]), 'gidnumber': int(fields[3]), 'display_name': fields[4], 'home': fields[5], 'shell': fields[6], 'local': True})
                else:
                    records.append({'name': fields[0], 'gidnumber': int(fields[2]), 'members': fields[3].split(',') if fields[3] else [], 'local': True})
            self.local_files[kind] = (fingerprint, records)
            return records

    def local(self, kind, key, by=None):
        """Read local files without NSS recursion; configured overrides remain explicit.

        ``by`` limits the match to the name or the number; conflict checks use both.
        """
        for value in self.local_records(kind):
            number = str(value['uidnumber'] if kind == 'accounts' else value['gidnumber'])
            hit = key == value['name'] if by == 'name' else key == number if by == 'id' else key in (value['name'], number)
            if hit and value['name'] not in self.provider.get('allow_local_account_override', []):
                return dict(value)
        return None

    def directory_id(self, number):
        """A directory number is usable only inside the configured host range."""
        return type(number) is int and self.min_id <= number <= MAX_ID

    def checked(self, kind, value):
        """Reject malformed directory records before they are cached or presented."""
        ok = directory_identity(value) and not any(field in value for field in HOST_FIELDS)
        if ok and kind == 'accounts':
            groups = value.get('groups', [])
            keys = value.get('ssh_publickeys', [])
            ok = (text(value.get('display_name')) and text(value.get('shell', ''))
                  and type(value.get('valid')) is bool
                  and isinstance(groups, list) and len(groups) <= 4096 and all(map(directory_identity, groups))
                  and isinstance(keys, list) and len(keys) <= 64
                  and all(isinstance(key, dict) and text(key.get('public_key'), 16384) for key in keys))
            for field in ('valid_from', 'expires_at'):
                try:
                    ok = ok and (value.get(field) is None or dt.datetime.fromisoformat(value[field]).tzinfo is not None)
                except (TypeError, ValueError):
                    ok = False
        elif ok:
            members = value.get('members', [])
            ok = (type(value.get('private', False)) is bool and isinstance(members, list) and len(members) <= 4096
                  and all(isinstance(name, str) and DIRECTORY_NAME.fullmatch(name) for name in members))
        if not ok:
            raise ApiError('Invalid directory record.', 502)
        return value

    def directory_key(self, key):
        """Normalize account and group selectors consistently across local consumers."""
        return canonical_name(key, self.client.uri)

    def unix_name(self, name, kind):
        """Presentation mappings never rewrite cached canonical identities."""
        mode = self.config.get('uid_attr_map' if kind == 'accounts' else 'gid_attr_map', 'name')
        if mode == 'spn' and ':' in self.host:
            raise ApiError('SPN Unix names require a DNS name or IPv4 origin.')
        return name + '@' + self.host if mode == 'spn' else name

    def matches_group(self, selector, group):
        """Compare a UUID selector only to the immutable ID, otherwise only to the name."""
        if uuid_shaped(selector):
            return uuid_shaped(group.get('uuid')) and uuid.UUID(selector) == uuid.UUID(group['uuid'])
        name = group.get('directory_name', group['name'])
        return selector in (name, name + '@' + self.host)

    def mapped_local_group(self, group):
        """Extend a local group's members while retaining its local name and number."""
        members = set(group['members'])
        for mapping in self.group_maps:
            if mapping['local'] != group['name']: continue
            try:
                remote = self.remote_lookup('groups', self.directory_key(mapping['with']))
                if not self.matches_group(mapping['with'], remote) or not self.directory_id(remote['gidnumber']):
                    continue
            except ApiError:
                # Unavailable or denied directory groups never remove local members.
                continue
            for name in remote.get('members', []):
                presented = self.unix_name(name, 'accounts')
                if self.local('accounts', presented) is None:
                    members.add(presented)
        return {**group, 'members': sorted(members)}


    def store_account(self, value):
        """Store by immutable UUID, and make names and numbers non-authoritative aliases."""
        self.cache.put('accounts:' + value['uuid'], value)
        for alias in (value['name'], str(value['gidnumber'])):
            self.cache.put('alias:accounts:' + alias, value['uuid'])

    def forget_account(self, key):
        """A live denial invalidates every cached alias through the canonical record."""
        identity = self.cache.get('alias:accounts:' + key, self.offline_timeout) or key
        self.cache.delete('accounts:' + identity)
        self.cache.delete('password:' + identity)

    def lookup(self, kind, key, fresh=False, by=None):
        """Local entries win; a name lookup only matches names and an ID lookup only IDs.

        Without ``by``, a decimal key is an ID lookup and anything else a name lookup.
        The result must carry exactly the requested name or number, so a UID, UUID
        or foreign spelling never resolves as a login name.
        """
        if kind not in ('accounts', 'groups') or not isinstance(key, str) or not key or len(key) > 320:
            raise ApiError('Invalid lookup.', 400)
        by = by or ('id' if decimal_id(key) else 'name')
        if by not in ('name', 'id') or (by == 'id' and not decimal_id(key)):
            raise ApiError('Invalid lookup.', 400)
        local = self.local(kind, key, by)
        if local:
            return self.mapped_local_group(local) if kind == 'groups' else local
        missing = ApiError('Unknown directory identity.', 404)
        if by == 'id':
            if not self.directory_id(int(key)):
                raise missing
            value = self.present(self.remote_lookup(kind, key, fresh), kind)
            if value['gidnumber'] != int(key):
                raise missing
            return value
        canonical = self.directory_key(key)
        if decimal_id(canonical) or uuid_shaped(canonical):
            raise missing
        value = self.present(self.remote_lookup(kind, canonical, fresh), kind)
        if value['name'] != key:
            raise missing
        return value

    def remote_lookup(self, kind, key, fresh=False):
        """Lookup a canonical directory record without recursively applying local maps."""
        identity = self.cache.get('alias:' + kind + ':' + key, self.offline_timeout) or key
        cache_key = kind + ':' + identity
        cached = self.cache.get(cache_key, self.cache_timeout)
        if cached is not None and not fresh:
            return cached
        try:
            value = self.client.request('GET', '/api/v1/unix/' + kind + '/' + quote(key, safe=''))
        except ApiError as error:
            if error.status is not None and error.status < 500:
                if kind == 'accounts':
                    self.forget_account(key)
                self.cache.delete(cache_key)
                raise
            cached = self.cache.get(cache_key, self.offline_timeout)
            if cached is None:
                raise
            return cached
        self.checked(kind, value)
        if kind == 'accounts':
            self.store_account(value)
        else:
            self.cache.put('groups:' + value['uuid'], value)
            for alias in (value['name'], str(value['gidnumber'])):
                self.cache.put('alias:groups:' + alias, value['uuid'])
        return value

    def present(self, value, kind):
        """Derive host names and local membership from canonical cached records."""
        value = dict(value)
        raw_name = value['name']
        value['name'] = self.unix_name(raw_name, kind)
        # Remote names or numeric IDs cannot alias an unrelated local identity.
        if self.local(kind, value['name']) or self.local(kind, str(value['gidnumber'])):
            raise ApiError('Directory identity conflicts with a local identity.', 404)
        # An account's number is also its primary GID: it must not be a local group
        # (docker, shadow, sudo...) even if no local user has that UID.
        if kind == 'accounts' and self.local('groups', str(value['gidnumber']), 'id'):
            raise ApiError('Directory identity conflicts with a local group.', 404)
        if not self.directory_id(value['gidnumber']):
            raise ApiError('Directory identity is outside the permitted ID range.', 404)
        if kind == 'accounts':
            value['valid'] = valid(value)
            value['display_name'] = value['display_name'].replace(':', ' ')
            value['home'] = layout(self.config, value)['home']
            value['shell'] = value.get('shell') or self.config.get('default_shell', '/bin/sh')
            memberships = []
            for group in value.get('groups', []):
                if self.directory_id(group['gidnumber']) and not self.local('groups', self.unix_name(group['name'], 'groups')) and not self.local('groups', str(group['gidnumber'])):
                    memberships.append({**group, 'directory_name':group['name'], 'name':self.unix_name(group['name'], 'groups')})
            for mapping in self.group_maps:
                if any(self.matches_group(mapping['with'], group) for group in value.get('groups', [])):
                    local = self.local('groups', mapping['local'])
                    if local and all(group['gidnumber'] != local['gidnumber'] for group in memberships):
                        memberships.append({'name':local['name'],'gidnumber':local['gidnumber'],'local':True})
            # Keep canonical remote membership separately for host login policy.
            value['directory_groups'] = value.get('groups', [])
            value['groups'] = memberships
        else:
            value['members'] = [self.unix_name(name, 'accounts') for name in value.get('members', []) if self.local('accounts', self.unix_name(name, 'accounts')) is None]
        return value

    def allowed(self, account):
        """Mapped local roles never become directory login authorization groups."""
        if account.get('local') or not valid(account):
            return False
        allowed = self.provider.get('pam_allowed_login_groups', [])
        return any(self.matches_group(selector, group) for selector in allowed for group in account.get('directory_groups', account.get('groups', [])) if not group.get('local'))

    def host_allowed(self, account):
        """Apply local-identity precedence to online and cached password logins alike."""
        try:
            return self.allowed(self.present(account, 'accounts'))
        except ApiError:
            return False

    @staticmethod
    def verifier(password, salt):
        """A memory-hard local verifier; plaintext passwords never enter the cache."""
        return hashlib.scrypt(password.encode(), salt=salt, n=32768, r=8, p=1, maxmem=64 * 1024 * 1024)

    def authenticate(self, name, password):
        """Serialize password attempts, persist offline backoff and reject live denials."""
        if len(password) > 512 or len(name) > 320 or self.local('accounts', name):
            return False
        requested = name
        try:
            name = self.directory_key(name)
        except ApiError:
            return False
        # Only a canonical name logs in; a UID or UUID never aliases an account.
        if not name or decimal_id(name) or uuid_shaped(name):
            return False
        def same_account(account):
            return self.unix_name(account['name'], 'accounts') == requested
        with self.auth_lock:
            try:
                account = self.client.request('POST', '/api/v1/unix/authenticate', {'name': name, 'password': password})
            except ApiError as error:
                if error.status is not None and error.status < 500:
                    self.forget_account(name)
                    return False
                identity = self.cache.get('alias:accounts:' + name, self.offline_timeout) or name
                account = self.cache.get('accounts:' + identity, self.offline_timeout)
                credential = self.cache.get('password:' + identity, self.offline_timeout)
                if not account or not credential or not same_account(account) or not self.host_allowed(account):
                    return False
                if time.time() < credential.get('locked_until', 0):
                    return False
                salt = base64.b64decode(credential['salt'])
                expected = base64.b64decode(credential['hash'])
                accepted = hmac.compare_digest(self.verifier(password, salt), expected)
                failures = 0 if accepted else credential.get('failures', 0) + 1
                credential.update(failures=failures, locked_until=0 if accepted else time.time() + min(2 ** min(failures, 17), 86400))
                # Preserve the original online proof expiry: offline attempts must not extend it.
                if time.time() > credential['online_until']:
                    return False
                self.cache.put('password:' + identity, credential)
                return accepted
            try:
                self.checked('accounts', account)
            except ApiError:
                return False
            if not same_account(account):
                return False
            self.store_account(account)
            if not self.host_allowed(account):
                self.cache.delete('password:' + account['uuid'])
                return False
            salt = os.urandom(16)
            self.cache.put('password:' + account['uuid'], {'salt': base64.b64encode(salt).decode(), 'hash': base64.b64encode(self.verifier(password, salt)).decode(), 'online_until': time.time() + self.offline_timeout})
            return True

    def enumerate(self, kind, index):
        """Return one enumeration record per call, with a bounded cached snapshot."""
        if kind not in ('accounts', 'groups') or not 0 <= index < 10000:
            return None
        snapshot = self.cache.get('enumeration:' + kind, max(self.cache_timeout, 30))
        if snapshot is None:
            try:
                remote = []
                for value in self.client.collection('/api/v1/unix/' + kind):
                    if len(remote) >= 10000:
                        raise ApiError('Directory enumeration exceeds 10000 entries.', 413)
                    try:
                        self.present(self.checked(kind, value), kind)
                    except ApiError:
                        continue
                    remote.append(value)
                self.cache.put('enumeration:' + kind, remote)
            except ApiError as error:
                if error.status is not None and error.status < 500:
                    self.cache.delete('enumeration:' + kind)
                    raise
                remote = self.cache.get('enumeration:' + kind, self.offline_timeout)
                if remote is None:
                    raise
            snapshot = remote
        local = [value for record in self.local_records(kind) if (value := self.local(kind, record['name'])) is not None]
        if kind == 'groups': local = [self.mapped_local_group(value) for value in local]
        snapshot = [value for value in snapshot if not self.local(kind, self.unix_name(value['name'], kind)) and not self.local(kind, str(value['gidnumber']))]
        records = local + snapshot
        if index >= len(records):
            return None
        value = records[index]
        return value if value.get('local') else self.present(value, kind)

    @staticmethod
    def field(request, name):
        """Request fields have exact JSON types; nothing is coerced with str()."""
        value = request.get(name)
        if not isinstance(value, str):
            raise ApiError('Invalid request.', 400)
        return value

    def dispatch(self, request, uid):
        """Socket peer credentials, rather than request fields, protect password operations."""
        if not isinstance(request, dict):
            raise ApiError('Invalid request.', 400)
        command = request.get('command')
        if command == 'status':
            try:
                online = self.client.request('GET', '/status') is True
            except ApiError:
                online = False
            try:
                tasks = request_socket(self.config.get('tasks_socket_path', '/run/dgp/unixd-tasks.sock'), {'command': 'status'})['tasks']
            except (OSError, ApiError):
                tasks = 'offline'
            return {'local': 'online', 'provider': 'online' if online else 'offline', 'cache_backend': self.cache.backend, 'tasks': tasks}
        if command == 'enumerate':
            index = request.get('index')
            if type(index) is not int:
                raise ApiError('Invalid request.', 400)
            return self.enumerate(self.field(request, 'kind'), index)
        if command == 'lookup':
            by = request.get('by')
            if by not in (None, 'name', 'id'):
                raise ApiError('Invalid request.', 400)
            return self.lookup(self.field(request, 'kind'), self.field(request, 'key'), by=by)
        if command == 'ssh':
            account = self.lookup('accounts', self.field(request, 'name'), by='name')
            return [key['public_key'] for key in account.get('ssh_publickeys', [])] if self.allowed(account) else []
        if command == 'session-account' and uid == 0:
            account = self.lookup('accounts', self.field(request, 'name'), fresh=True, by='name')
            if not self.allowed(account): raise ApiError('Host login is not permitted.', 403)
            return account
        if command == 'open-session' and uid == 0:
            return request_socket(self.config.get('tasks_socket_path', '/run/dgp/unixd-tasks.sock'),
                                  {'command': 'prepare', 'name': self.field(request, 'name')})
        if command in ('authenticate', 'authorize') and uid == 0:
            if command == 'authorize':
                return self.allowed(self.lookup('accounts', self.field(request, 'name'), fresh=True, by='name'))
            return self.authenticate(self.field(request, 'name'), self.field(request, 'password'))
        raise ApiError('Operation not permitted.', 403)


def peer_uid(connection):
    """Use kernel credentials, never request JSON, to authorize local peers."""
    if sys.platform.startswith('freebsd'):
        library = ctypes.CDLL(None, use_errno=True)
        library.getpeereid.argtypes = [ctypes.c_int, ctypes.POINTER(ctypes.c_uint), ctypes.POINTER(ctypes.c_uint)]
        library.getpeereid.restype = ctypes.c_int
        uid, gid = ctypes.c_uint(), ctypes.c_uint()
        if library.getpeereid(connection.fileno(), ctypes.byref(uid), ctypes.byref(gid)) != 0:
            raise ApiError('Cannot establish local peer credentials.', 403)
        return uid.value
    _, uid, _ = struct.unpack('3i', connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    return uid


class Handler(socketserver.StreamRequestHandler):
    """One bounded request per connection; errors never include submitted secrets."""

    # Total time a peer may take to deliver its request or accept the response.
    deadline = 2

    def handle(self):
        uid = self.server.request_uid(self.request)
        try:
            data = read_line(self.connection, MAX_MESSAGE, self.deadline)
            if len(data) > MAX_MESSAGE or not data.endswith(b'\n'):
                raise ApiError('Request too large.', 400)
            request = json.loads(data)
            response = {'result': self.server.provider.dispatch(request, uid)}
        except ApiError as error:
            response = {'error': str(error), 'status': error.status}
        except Exception:
            response = {'error': 'Local directory request failed.', 'status': 503}
        try:
            # sendall applies this as one total deadline for the whole response.
            self.connection.settimeout(self.deadline)
            self.wfile.write(json.dumps(response).encode() + b'\n')
        except (BrokenPipeError, OSError):
            pass


class Server(socketserver.ThreadingUnixStreamServer):
    """Partition bounded workers by kernel-authenticated local identity."""
    daemon_threads = True
    request_queue_size = 64

    def __init__(self, *args, **kwargs):
        self.slots = threading.BoundedSemaphore(64)
        self.unprivileged_slots = threading.BoundedSemaphore(56)
        self.admission_lock = threading.Lock()
        self.uid_slots = {}
        self.request_uids = {}
        super().__init__(*args, **kwargs)

    def acquire_uid(self, uid):
        """Reserve global capacity, per-UID capacity and eight root-only slots."""
        if not self.slots.acquire(blocking=False):
            return False
        if uid == 0:
            return True
        if not self.unprivileged_slots.acquire(blocking=False):
            self.slots.release()
            return False
        with self.admission_lock:
            active = self.uid_slots.get(uid, 0)
            if active >= 8:
                self.unprivileged_slots.release()
                self.slots.release()
                return False
            self.uid_slots[uid] = active + 1
        return True

    def release_uid(self, uid):
        """Release one successful admission on every worker exit path."""
        if uid != 0:
            with self.admission_lock:
                active = self.uid_slots[uid] - 1
                if active:
                    self.uid_slots[uid] = active
                else:
                    del self.uid_slots[uid]
            self.unprivileged_slots.release()
        self.slots.release()

    def request_uid(self, request):
        """Return the immutable peer identity captured before worker creation."""
        with self.admission_lock:
            return self.request_uids[id(request)]

    def release_request(self, request):
        """Release a request once, including thread-start and handler failures."""
        with self.admission_lock:
            uid = self.request_uids.pop(id(request), None)
        if uid is not None:
            self.release_uid(uid)

    def process_request(self, request, address):
        """Authenticate and partition a local peer before starting its worker."""
        try:
            uid = peer_uid(request)
        except Exception:
            request.close()
            return
        if not self.acquire_uid(uid):
            request.close()
            return
        with self.admission_lock:
            self.request_uids[id(request)] = uid
        try:
            super().process_request(request, address)
        except Exception:
            self.release_request(request)
            raise

    def process_request_thread(self, request, address):
        """Release capacity on success, malformed requests and disconnected peers."""
        try:
            super().process_request_thread(request, address)
        finally:
            self.release_request(request)


def main():
    """Run the cache daemon or inspect both local and provider health."""
    parser = argparse.ArgumentParser(description='DGP Unix directory daemon')
    parser.add_argument('--config', default='/etc/dgp/unixd.toml')
    parser.add_argument('command', choices=['serve', 'status'], default='serve', nargs='?')
    args = parser.parse_args()
    config = configuration(args.config)
    path = config.get('socket_path', '/run/dgp/unixd.sock')
    if args.command == 'status':
        value = request_socket(path, {'command': 'status'})
        print('Local system: ' + value['local'])
        print('Directory provider: ' + value['provider'])
        print('Cache protection: ' + value.get('cache_backend', 'unknown'))
        print('Privileged tasks: ' + value.get('tasks', 'offline'))
        return 0 if value['provider'] == 'online' and value.get('tasks') == 'online' else 1
    Path(path).parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    if Path(path).exists():
        # Never unlink a live daemon or replace an arbitrary filesystem object.
        try:
            request_socket(path, {'command': 'status'})
        except (OSError, ApiError):
            if not stat.S_ISSOCK(Path(path).lstat().st_mode):
                raise ApiError('Socket path is not a socket.')
            os.unlink(path)
        else:
            raise ApiError('A directory daemon is already running.')
    with Server(path, Handler) as server:
        server.provider = Provider(config)
        os.chmod(path, 0o666)
        server.serve_forever()


def authorized_keys_main():
    """Print only validated public keys; all diagnostics go to standard error."""
    parser = argparse.ArgumentParser(description='DGP SSH AuthorizedKeysCommand')
    parser.add_argument('--config', default='/etc/dgp/unixd.toml')
    parser.add_argument('--direct', action='store_true')
    parser.add_argument('name')
    args = parser.parse_args()
    try:
        config = configuration(args.config)
        if args.direct:
            provider = config.get('provider', {})
            token = token_file(provider.get('service_account_token_path'))
            client = Client(config['uri'], config.get('ca_path'), token, timeout=config.get('request_timeout', 5))
            name = canonical_name(args.name, client.uri)
            # sshd passes a login name; a UID or UUID must not select another account.
            if not name or decimal_id(name) or uuid_shaped(name):
                raise ApiError('Unknown directory identity.', 404)
            result = client.request('GET', '/api/v1/unix/ssh/' + quote(name, safe=''))
            keys = [key['public_key'] for key in result['items']]
        else:
            keys = request_socket(config.get('socket_path', '/run/dgp/unixd.sock'), {'command': 'ssh', 'name': args.name})
        for key in keys:
            if '\n' in key or '\r' in key:
                raise ApiError('Invalid key returned by directory.')
            print(key)
    except (ApiError, OSError, ValueError) as error:
        print('Cannot retrieve SSH keys: ' + str(error), file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
