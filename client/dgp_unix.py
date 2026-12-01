"""Local Unix directory cache and SSH helpers over a bounded Unix-socket protocol.

The daemon keeps encrypted account, group and offline password-verifier records.
Online denials always invalidate cached authorization. Only an actual transport
failure permits offline use, and both cache age and account validity still apply.
"""

import argparse
import base64
import datetime as dt
import hashlib
import hmac
import json
import os
from pathlib import Path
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

from dgp_client import ApiError, Client

MAX_MESSAGE = 512 * 1024


def configuration(path):
    """Use one administrator-owned TOML file; never load user configuration as root."""
    with open(path, 'rb') as stream:
        return tomllib.load(stream)


def valid(account):
    """Re-evaluate absolute validity locally rather than trusting a cached boolean."""
    now = dt.datetime.now(dt.timezone.utc)
    start = account.get('valid_from')
    end = account.get('expires_at')
    return account.get('valid', False) and (not start or dt.datetime.fromisoformat(start) <= now) and (not end or dt.datetime.fromisoformat(end) > now)


def request_socket(path, payload):
    """Send one request with an I/O deadline and a strict response size bound."""
    with socket.socket(socket.AF_UNIX) as connection:
        connection.settimeout(10)
        connection.connect(path)
        connection.sendall(json.dumps(payload).encode() + b'\n')
        with connection.makefile('rb') as stream:
            data = stream.readline(MAX_MESSAGE + 1)
    if len(data) > MAX_MESSAGE or not data.endswith(b'\n'):
        raise ApiError('Invalid local daemon response.')
    response = json.loads(data)
    if 'error' in response:
        raise ApiError(response['error'], response.get('status'))
    return response['result']


class Cache:
    """AES-GCM encrypted cache bound to the exact directory origin and record key."""

    def __init__(self, directory, origin):
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        self.root = Path(directory)
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        info = self.root.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise ApiError('The cache directory must be owned by this daemon and mode 0700.')
        key_path = self.root / 'key'
        try:
            fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        except FileExistsError:
            pass
        else:
            with os.fdopen(fd, 'wb') as stream:
                stream.write(os.urandom(32))
                stream.flush()
                os.fsync(stream.fileno())
        info = key_path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise ApiError('The cache encryption key must be private and locally owned.')
        self.cipher = AESGCM(key_path.read_bytes())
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
        token_path = self.provider.get('service_account_token_path')
        token = Path(token_path).read_text().strip() if token_path else None
        self.client = Client(config['uri'], config.get('ca_path'), token, timeout=config.get('request_timeout', 5))
        self.cache = Cache(config.get('cache_path', '/var/lib/dgp-unixd'), self.client.uri)
        self.cache_timeout = min(max(int(config.get('cache_timeout', 300)), 0), 86400)
        self.offline_timeout = min(max(int(config.get('offline_timeout', 86400)), 0), 604800)
        self.auth_lock = threading.Lock()

    def local(self, kind, key):
        """Read local files directly, avoiding recursion through our own NSS module."""
        path = self.config.get('passwd_path', '/etc/passwd') if kind == 'accounts' else self.config.get('group_path', '/etc/group')
        for line in Path(path).read_text().splitlines():
            fields = line.split(':')
            if len(fields) != (7 if kind == 'accounts' else 4) or not fields[2].isdigit():
                continue
            if key not in (fields[0], fields[2]):
                continue
            if fields[0] in self.provider.get('allow_local_account_override', []):
                continue
            if kind == 'accounts':
                return {'name': fields[0], 'uidnumber': int(fields[2]), 'gidnumber': int(fields[3]), 'display_name': fields[4], 'home': fields[5], 'shell': fields[6], 'local': True}
            return {'name': fields[0], 'gidnumber': int(fields[2]), 'members': fields[3].split(',') if fields[3] else [], 'local': True}
        return None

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

    def lookup(self, kind, key, fresh=False):
        """Online 4xx responses never fall back to stale records."""
        if kind not in ('accounts', 'groups') or len(key) > 128:
            raise ApiError('Invalid lookup.', 400)
        local = self.local(kind, key)
        if local:
            return local
        identity = self.cache.get('alias:' + kind + ':' + key, self.offline_timeout) or key
        cache_key = kind + ':' + identity
        cached = self.cache.get(cache_key, self.cache_timeout)
        if cached is not None and not fresh:
            return self.present(cached, kind)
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
            return self.present(cached, kind)
        if kind == 'accounts':
            self.store_account(value)
        else:
            self.cache.put('groups:' + value['uuid'], value)
            for alias in (value['name'], str(value['gidnumber'])):
                self.cache.put('alias:groups:' + alias, value['uuid'])
        return self.present(value, kind)

    def present(self, value, kind):
        """Derive local presentation only; cached identity and home UUID remain stable."""
        value = dict(value)
        if kind == 'accounts':
            value['valid'] = valid(value)
            value['display_name'] = value['display_name'].replace(':', ' ')
            home_attr = self.config.get('home_attr', 'uuid')
            if home_attr not in ('uuid', 'name', 'spn'):
                raise ApiError('Invalid home_attr configuration.')
            suffix = value['name'] + '@' + urlsplit(self.client.uri).hostname if home_attr == 'spn' else value[home_attr]
            value['home'] = str(Path(self.config.get('home_prefix', '/home')) / suffix)
            value['shell'] = value.get('shell') or self.config.get('default_shell', '/bin/sh')
        return value

    def allowed(self, account):
        """An empty allowed-group list denies all directory logins."""
        if account.get('local') or not valid(account):
            return False
        allowed = set(self.provider.get('pam_allowed_login_groups', []))
        host = urlsplit(self.client.uri).hostname
        return any(allowed.intersection({group['name'], group['uuid'], group['name'] + '@' + host}) for group in account.get('groups', []))

    @staticmethod
    def verifier(password, salt):
        """A memory-hard local verifier; plaintext passwords never enter the cache."""
        return hashlib.scrypt(password.encode(), salt=salt, n=32768, r=8, p=1, maxmem=64 * 1024 * 1024)

    def authenticate(self, name, password):
        """Serialize password attempts, persist offline backoff and reject live denials."""
        if len(password) > 512 or len(name) > 128 or self.local('accounts', name):
            return False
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
                if not account or not credential or not self.allowed(account):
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
            self.store_account(account)
            if not self.allowed(account):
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
                    if self.local(kind, value['name']) is None:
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
        local_path = self.config.get('passwd_path', '/etc/passwd') if kind == 'accounts' else self.config.get('group_path', '/etc/group')
        names = [line.split(':', 1)[0] for line in Path(local_path).read_text().splitlines() if ':' in line]
        local = [value for name in names if (value := self.local(kind, name)) is not None]
        records = local + snapshot
        if index >= len(records):
            return None
        value = records[index]
        return value if value.get('local') else self.present(value, kind)

    def dispatch(self, request, uid):
        """Socket peer credentials, rather than request fields, protect password operations."""
        command = request.get('command')
        if command == 'status':
            try:
                online = self.client.request('GET', '/status') is True
            except ApiError:
                online = False
            return {'local': 'online', 'provider': 'online' if online else 'offline'}
        if command == 'enumerate':
            return self.enumerate(request['kind'], int(request['index']))
        if command == 'lookup':
            return self.lookup(request['kind'], str(request['key']))
        if command == 'ssh':
            account = self.lookup('accounts', str(request['name']))
            return [key['public_key'] for key in account.get('ssh_publickeys', [])] if self.allowed(account) else []
        if command in ('authenticate', 'authorize') and uid == 0:
            if command == 'authorize':
                return self.allowed(self.lookup('accounts', str(request['name']), fresh=True))
            return self.authenticate(str(request['name']), str(request['password']))
        raise ApiError('Operation not permitted.', 403)


class Handler(socketserver.StreamRequestHandler):
    """One bounded request per connection; errors never include submitted secrets."""

    def handle(self):
        self.connection.settimeout(10)
        try:
            data = self.rfile.readline(MAX_MESSAGE + 1)
            if len(data) > MAX_MESSAGE or not data.endswith(b'\n'):
                raise ApiError('Request too large.', 400)
            request = json.loads(data)
            _, uid, _ = struct.unpack('3i', self.connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            response = {'result': self.server.provider.dispatch(request, uid)}
        except ApiError as error:
            response = {'error': str(error), 'status': error.status}
        except Exception:
            response = {'error': 'Local directory request failed.', 'status': 503}
        try:
            self.wfile.write(json.dumps(response).encode() + b'\n')
        except (BrokenPipeError, OSError):
            pass


class Server(socketserver.ThreadingUnixStreamServer):
    """Concurrent lookup service; the credential verifier has its own serialization."""
    daemon_threads = True
    request_queue_size = 64
    slots = threading.BoundedSemaphore(64)

    def process_request(self, request, address):
        """Keep local socket clients from creating unbounded worker threads."""
        if not self.slots.acquire(blocking=False):
            request.close()
            return
        try:
            super().process_request(request, address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, address):
        """Release capacity on success, malformed requests and disconnected peers."""
        try:
            super().process_request_thread(request, address)
        finally:
            self.slots.release()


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
        return 0 if value['provider'] == 'online' else 1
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
            token_path = provider.get('service_account_token_path')
            token = Path(token_path).read_text().strip() if token_path else None
            client = Client(config['uri'], config.get('ca_path'), token, timeout=config.get('request_timeout', 5))
            result = client.request('GET', '/api/v1/unix/ssh/' + quote(args.name, safe=''))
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
