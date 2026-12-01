"""Root-only home preparation from a fresh Unix-daemon authorization decision.

Configured parent directories must be root-owned and not writable by users.
Filesystem operations use directory descriptors and never follow a user's
symlinks. Existing homes are inspected, never recursively rewritten as root.
"""

import argparse
import ctypes
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import threading
from urllib.parse import urlsplit
from uuid import UUID, uuid4

from dgp_client import ApiError
from dgp_unix_key import private_read, private_write


def component(value):
    """Only one bounded, colon-free Unix path component may come from an identity."""
    if not isinstance(value, str) or len(value.encode()) > 255 or not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.@-]{0,319}', value):
        raise ApiError('Invalid home path component.')
    return value


def prefix(value):
    """Reject relative paths, traversal and an unqualified filesystem-root prefix."""
    if not isinstance(value, str) or len(value) > 1024 or not value.startswith('/') or not value.rstrip('/') or any(part in ('.', '..') for part in value.split('/')) or '\0' in value:
        raise ApiError('Home prefixes must be absolute paths without dot components.')
    return value.rstrip('/')


def layout(config, account):
    """Keep the physical path stable while optionally presenting a friendly alias."""
    host = urlsplit(config['uri']).hostname
    name = account['name']
    if '@' in name:
        name, domain = name.rsplit('@', 1)
        if domain != host:
            raise ApiError('Home identity belongs to a different directory.')
    try:
        identity = str(UUID(account['uuid']))
    except (ValueError, TypeError, AttributeError) as error:
        raise ApiError('Invalid home identity UUID.') from error
    attributes = {'uuid': identity, 'name': component(name), 'spn': name + '@' + host}
    attr, alias = config.get('home_attr', 'uuid'), config.get('home_alias', 'none')
    strategy = config.get('home_strategy', 'symlink')
    if attr not in attributes or alias not in ('none', 'name', 'spn') or strategy not in ('symlink', 'bind'):
        raise ApiError('Invalid home attribute, alias or strategy.')
    physical_prefix = prefix(config.get('home_prefix', '/home'))
    visible_prefix = prefix(config.get('home_mount_prefix', '/home')) if strategy == 'bind' else physical_prefix
    physical_name = component(attributes[attr])
    visible_name = component(attributes[alias] if alias != 'none' else attributes[attr])
    return {'physical_prefix': physical_prefix, 'physical_name': physical_name,
            'visible_prefix': visible_prefix, 'visible_name': visible_name, 'strategy': strategy,
            'physical': physical_prefix + '/' + physical_name, 'home': visible_prefix + '/' + visible_name}


def trusted_directory(path, create=False):
    """Open every ancestor without following symlinks or crossing writable parents."""
    path = prefix(path)
    current = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in filter(None, path.split('/')):
            try:
                following = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=current)
            except FileNotFoundError:
                if not create: raise
                os.mkdir(part, 0o755, dir_fd=current)
                following = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=current)
            os.close(current)
            current = following
            info = os.fstat(current)
            if info.st_uid != 0 or info.st_mode & 0o022:
                raise ApiError('Home and skeleton parent directories must be root-owned and not writable by other users.')
        return current
    except Exception:
        os.close(current)
        raise


def entry_stat(parent, name):
    """A missing entry is distinct from any existing symlink or special object."""
    try:
        return os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        return None


def copy_skeleton(source, destination, budget):
    """Copy only trusted directories, regular files and preserved symlinks.

    Staging remains inaccessible to users until all copying and ownership changes
    have completed. Reject devices/FIFOs and bound file count, depth and bytes.
    """
    budget['depth'] += 1
    if budget['depth'] > 32:
        raise ApiError('Skeleton directory is too deeply nested.')
    try:
        for name in os.listdir(source):
            budget['entries'] += 1
            if budget['entries'] > 10000:
                raise ApiError('Skeleton directory contains too many entries.')
            info = os.stat(name, dir_fd=source, follow_symlinks=False)
            if info.st_uid != 0 or (not stat.S_ISLNK(info.st_mode) and info.st_mode & 0o022):
                raise ApiError('Skeleton entries must be root-owned and not writable by other users.')
            if stat.S_ISLNK(info.st_mode):
                os.symlink(os.readlink(name, dir_fd=source), name, dir_fd=destination)
                continue
            if stat.S_ISDIR(info.st_mode):
                src = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=source)
                os.mkdir(name, stat.S_IMODE(info.st_mode) & 0o777, dir_fd=destination)
                dst = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=destination)
                try:
                    copy_skeleton(src, dst, budget)
                finally:
                    os.close(src); os.close(dst)
                continue
            if not stat.S_ISREG(info.st_mode):
                raise ApiError('Skeleton contains a special file.')
            src = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=source)
            try:
                actual = os.fstat(src)
                if not stat.S_ISREG(actual.st_mode) or actual.st_uid != 0 or actual.st_mode & 0o022:
                    raise ApiError('Skeleton file changed while opening it.')
                dst = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                              stat.S_IMODE(actual.st_mode) & 0o777, dir_fd=destination)
                try:
                    while True:
                        chunk = os.read(src, 65536)
                        if not chunk: break
                        budget['bytes'] += len(chunk)
                        if budget['bytes'] > 64 * 1024 * 1024:
                            raise ApiError('Skeleton exceeds its copy size limit.')
                        view = memoryview(chunk)
                        while view:
                            written = os.write(dst, view)
                            view = view[written:]
                finally:
                    os.close(dst)
            finally:
                os.close(src)
    finally:
        budget['depth'] -= 1


def give_ownership(directory, number):
    """Change ownership bottom-up while the root-owned staging parent is private."""
    for name in os.listdir(directory):
        info = os.stat(name, dir_fd=directory, follow_symlinks=False)
        if stat.S_ISDIR(info.st_mode):
            child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
            try:
                give_ownership(child, number)
            finally:
                os.close(child)
        else:
            os.chown(name, number, number, dir_fd=directory, follow_symlinks=False)
    os.fchown(directory, number, number)


def publish_home(parent, staging, name):
    """Publish without replacing an entry created concurrently by another process."""
    if sys.platform.startswith('freebsd'):
        # FreeBSD has no renameat2(RENAME_NOREPLACE). Reserve the final name
        # atomically before renaming onto our own empty directory. Both names
        # have a root-controlled parent: users cannot exchange the reservation.
        # A failed rename leaves a root-owned reservation and fails closed.
        os.mkdir(name, 0o700, dir_fd=parent)
        os.rename(staging, name, src_dir_fd=parent, dst_dir_fd=parent)
        return
    library = ctypes.CDLL(None, use_errno=True)
    library.renameat2.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    library.renameat2.restype = ctypes.c_int
    if library.renameat2(parent, staging.encode(), parent, name.encode(), 1) != 0:
        raise ApiError('Cannot publish the home without replacing an existing entry: ' + os.strerror(ctypes.get_errno()))


def bind_home(source, target, source_path=None, target_path=None):
    """Mount only opened entries below root-controlled parent directories."""
    if (os.fstat(source).st_dev, os.fstat(source).st_ino) == (os.fstat(target).st_dev, os.fstat(target).st_ino):
        return
    freebsd = sys.platform.startswith('freebsd')
    if freebsd:
        # nullfs takes paths. Check the final entries as well as the trusted
        # ancestors established by prepare(). Users cannot exchange these names.
        for descriptor, path in ((source, source_path), (target, target_path)):
            opened = os.fstat(descriptor)
            actual = os.stat(path, follow_symlinks=False)
            if not stat.S_ISDIR(actual.st_mode) or (opened.st_dev, opened.st_ino) != (actual.st_dev, actual.st_ino):
                raise ApiError('Home mount path changed while opening it.')
        # nullfs can report a different st_dev. Consult the kernel mount table
        # before treating a previously mounted, user-owned home as a conflict.
        try:
            mounts = subprocess.run(['/sbin/mount', '-p'], check=True, capture_output=True, text=True, timeout=10).stdout
        except (OSError, subprocess.SubprocessError) as error:
            raise ApiError('Cannot inspect home mounts.') from error
        for line in mounts.splitlines():
            fields = line.split()
            if len(fields) >= 3:
                origin, destination = [re.sub(r'\\([0-7]{3})', lambda match: chr(int(match[1], 8)), field) for field in fields[:2]]
                if (origin, destination, fields[2]) == (source_path, target_path, 'nullfs'):
                    # nullfs changes the filesystem ID but preserves file IDs.
                    # Refuse a stale mount after an administrator replaced its
                    # backing directory with a different inode at the same path.
                    if os.fstat(source).st_ino != os.fstat(target).st_ino:
                        raise ApiError('Existing home mount refers to a different directory.')
                    return
    if os.fstat(target).st_uid != 0:
        raise ApiError('An unmounted home target must be owned by root.')
    if os.listdir(target):
        raise ApiError('Home mount target is not empty.')
    if freebsd:
        try:
            subprocess.run(['/sbin/mount_nullfs', source_path, target_path], check=True,
                           capture_output=True, timeout=10)
        except (OSError, subprocess.SubprocessError) as error:
            raise ApiError('Cannot mount the home directory with nullfs.') from error
        return
    library = ctypes.CDLL(None, use_errno=True)
    library.mount.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_ulong, ctypes.c_void_p]
    library.mount.restype = ctypes.c_int
    if library.mount(f'/proc/self/fd/{source}'.encode(), f'/proc/self/fd/{target}'.encode(), None, 4096, None) != 0:
        raise ApiError('Cannot bind the home directory: ' + os.strerror(ctypes.get_errno()))


class Homes:
    """Serialize host-local filesystem work; account authority stays in unixd."""

    def __init__(self, config):
        self.config = config
        self.lock = threading.Lock()

    def prepare(self, account):
        """Create a private stable home and the configured root-controlled alias."""
        paths = layout(self.config, account)
        number = account['gidnumber']
        if type(number) is not int or not 1 <= number <= 2147483647 or account.get('local'):
            raise ApiError('Invalid directory home owner.')
        with self.lock:
            parent = trusted_directory(paths['physical_prefix'], create=True)
            visible = None
            try:
                name = paths['physical_name']
                existing = entry_stat(parent, name)
                if existing:
                    if not stat.S_ISDIR(existing.st_mode) or existing.st_uid != number or existing.st_gid != number:
                        raise ApiError('Home directory already exists with conflicting type or ownership.')
                else:
                    # Root-owned private staging is a sibling, so final rename is atomic.
                    staging = '.dgp-' + uuid4().hex
                    os.mkdir(staging, 0o700, dir_fd=parent)
                    staged = os.open(staging, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
                    try:
                        if self.config.get('use_etc_skel', True):
                            skel = trusted_directory(self.config.get('skel_path', '/etc/skel'))
                            try:
                                copy_skeleton(skel, staged, {'entries': 0, 'bytes': 0, 'depth': 0})
                            finally:
                                os.close(skel)
                        # Publish complete content while still root-owned. Label
                        # at its final path before handing any directory to users.
                        publish_home(parent, staging, name)
                        self.label(paths['physical'], recursive=True)
                        give_ownership(staged, number)
                    finally:
                        os.close(staged)
                        if entry_stat(parent, staging):
                            shutil.rmtree(staging, dir_fd=parent)
                if paths['home'] != paths['physical']:
                    visible = trusted_directory(paths['visible_prefix'], create=True)
                    alias = paths['visible_name']
                    current = entry_stat(visible, alias)
                    if paths['strategy'] == 'symlink':
                        if current:
                            if not stat.S_ISLNK(current.st_mode) or current.st_uid != 0 or os.readlink(alias, dir_fd=visible) != paths['physical']:
                                raise ApiError('Home alias already exists with a conflicting target or owner.')
                        else:
                            os.symlink(paths['physical'], alias, dir_fd=visible)
                    else:
                        if not current:
                            os.mkdir(alias, 0o700, dir_fd=visible)
                        elif not stat.S_ISDIR(current.st_mode) or current.st_uid not in (0, number):
                            raise ApiError('Home mount target has a conflicting type or owner.')
                        source = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
                        target = os.open(alias, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=visible)
                        try:
                            bind_home(source, target, paths['physical'], paths['home'])
                        finally:
                            os.close(source); os.close(target)
                self.record_alias(account, paths)
                self.label(paths['physical'])
                return True
            finally:
                os.close(parent)
                if visible is not None: os.close(visible)

    def record_alias(self, account, paths):
        """Remove only an unchanged symlink previously recorded for this identity."""
        state = Path(self.config.get('tasks_state_path', '/var/lib/dgp-unixd-tasks'))
        directory = trusted_directory(str(state), create=True)
        os.fchmod(directory, 0o700)
        os.close(directory)
        record = state / (str(UUID(account['uuid'])) + '.json')
        old = json.loads(private_read(record, 16384)) if os.path.lexists(record) else None
        if old and old['strategy'] == 'symlink' and old['home'] != paths['home'] and old['physical'] == paths['physical']:
            # A configuration change cannot turn recorded metadata into a delete
            # instruction for a different parent or a different stable home.
            if old['visible_prefix'] == paths['physical_prefix']:
                parent = trusted_directory(old['visible_prefix'])
                try:
                    name = component(old['visible_name'])
                    info = entry_stat(parent, name)
                    if info and stat.S_ISLNK(info.st_mode) and info.st_uid == 0 and os.readlink(name, dir_fd=parent) == old['physical']:
                        os.unlink(name, dir_fd=parent)
                finally:
                    os.close(parent)
        private_write(record, json.dumps(paths).encode())

    def label(self, path, recursive=False):
        """Relabel the home root only; never traverse a user's existing home as root."""
        if self.config.get('selinux', True) and Path('/sys/fs/selinux/enforce').exists():
            try:
                subprocess.run(['/usr/sbin/restorecon', '-F', *(['-R'] if recursive else []), '--', path], check=True,
                               capture_output=True, timeout=10)
            except (OSError, subprocess.SubprocessError) as error:
                raise ApiError('Cannot set the SELinux home directory label.') from error

    def dispatch(self, request, uid):
        """Only a root peer may ask for work; resolve fresh authority through unixd."""
        from dgp_unix import request_socket
        if uid != 0: raise ApiError('Home tasks require a root peer.', 403)
        if request.get('command') == 'status': return {'tasks': 'online'}
        if request.get('command') != 'prepare': raise ApiError('Unknown home task.', 400)
        account = request_socket(self.config.get('socket_path', '/run/dgp/unixd.sock'),
                                 {'command': 'session-account', 'name': str(request['name'])})
        return self.prepare(account)


def main():
    """Run the separately supervised privileged tasks service on a root-only socket."""
    from dgp_unix import configuration, Server, Handler, request_socket
    parser = argparse.ArgumentParser(description='DGP privileged home tasks')
    parser.add_argument('--config', default='/etc/dgp/unixd.toml')
    args = parser.parse_args()
    if os.geteuid() != 0: raise ApiError('Home tasks must run as root.')
    config = configuration(args.config)
    path = Path(config.get('tasks_socket_path', '/run/dgp/unixd-tasks.sock'))
    parent = trusted_directory(str(path.parent), create=True)
    os.close(parent)
    if os.path.lexists(path):
        try:
            request_socket(str(path), {'command': 'status'})
        except (OSError, ApiError):
            if not stat.S_ISSOCK(path.lstat().st_mode): raise ApiError('Tasks socket path is not a socket.')
            path.unlink()
        else:
            raise ApiError('Home tasks service is already running.')
    old_mask = os.umask(0o177)
    try:
        with Server(str(path), Handler) as server:
            server.provider = Homes(config)
            os.chmod(path, 0o600)
            server.serve_forever()
    finally:
        os.umask(old_mask)
