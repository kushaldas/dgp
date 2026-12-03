"""Host daemon name/ID separation and record checks, without a directory server.

Runs in the container suite and directly on a host:
``python3 -I -m pytest --noconftest tests/test_unix_selectors.py``.
"""

import os
from pathlib import Path
import socket
import sys
import threading
import time
from urllib.parse import unquote
from uuid import uuid4

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'client'))
from dgp_client import ApiError
import dgp_unix
from dgp_unix import Provider, decimal_id, read_line, token_file, uuid_shaped

ORIGIN = 'https://idm.example.test'
ALICE = str(uuid4())
TEAM = str(uuid4())
ADMINS = str(uuid4())


def account(**extra):
    value = {'uuid': ALICE, 'name': 'alice', 'display_name': 'Alice', 'gidnumber': 70001234, 'shell': '/bin/sh',
             'home': '/home/' + ALICE, 'valid': True, 'valid_from': None, 'expires_at': None,
             'groups': [{'uuid': TEAM, 'name': 'team', 'gidnumber': 70005000},
                        {'uuid': ADMINS, 'name': 'admins', 'gidnumber': 70005001}],
             'ssh_publickeys': []}
    value.update(extra)
    return value


@pytest.fixture
def provider(tmp_path):
    """A provider whose directory answers like the server's disjoint selectors."""
    passwd = tmp_path / 'passwd'
    passwd.write_text('root:x:0:0:root:/root:/bin/sh\nlocaluser:x:1000:1000::/home/l:/bin/sh\n')
    group = tmp_path / 'group'
    group.write_text('root:x:0:\ndocker:x:70009999:\nwheel:x:10:\n')
    config = {'uri': ORIGIN, 'cache_path': str(tmp_path / 'cache'), 'hsm_type': 'soft', 'cache_timeout': 0,
              'passwd_path': str(passwd), 'group_path': str(group),
              'provider': {'pam_allowed_login_groups': [ADMINS]}}
    value = Provider(config)
    records = {'accounts': [account()],
               'groups': [{'uuid': TEAM, 'name': 'team', 'gidnumber': 70005000, 'members': ['alice'], 'private': False},
                          {'uuid': ADMINS, 'name': 'admins', 'gidnumber': 70005001, 'members': ['alice'], 'private': False}]}

    def request(method, path, data=None):
        kind, key = path.split('/')[-2:]
        key = unquote(key)
        for record in records[kind]:
            if key == (record['uuid'] if uuid_shaped(key) else str(record['gidnumber']) if key.isdigit() else record['name']):
                return dict(record)
        raise ApiError('Not found.', 404)

    value.client.request = request
    value.records = records
    return value


def test_selector_shapes():
    assert uuid_shaped(ALICE) and uuid_shaped(ALICE.replace('-', '')) and uuid_shaped(ALICE.upper())
    assert not uuid_shaped('alice') and not uuid_shaped('') and not uuid_shaped(None)
    assert decimal_id('0') and decimal_id('70001234')
    assert not decimal_id('007') and not decimal_id('-1') and not decimal_id('١٢') and not decimal_id('alice')


def test_uuid_selector_matches_only_the_uuid(provider):
    # A group *named* like another group's UUID must not satisfy that UUID selector.
    impostor = {'uuid': TEAM, 'name': ADMINS, 'gidnumber': 70005000}
    real = {'uuid': ADMINS, 'name': 'admins', 'gidnumber': 70005001}
    assert not provider.matches_group(ADMINS, impostor)
    assert provider.matches_group(ADMINS, real)
    assert provider.matches_group(ADMINS.upper(), real)
    assert provider.matches_group('admins', real)
    assert provider.matches_group('admins@idm.example.test', real)
    assert not provider.matches_group('admins', impostor)
    assert provider.allowed(provider.lookup('accounts', 'alice'))
    # The directory no longer accepts such names; a record carrying one is rejected.
    provider.records['accounts'][0]['groups'] = [impostor]
    with pytest.raises(ApiError):
        provider.lookup('accounts', 'alice')
    provider.records['accounts'][0]['groups'] = [{'uuid': TEAM, 'name': 'team', 'gidnumber': 70005000}]
    assert not provider.allowed(provider.lookup('accounts', 'alice'))


def test_name_lookups_never_resolve_ids_or_aliases(provider):
    assert provider.lookup('accounts', 'alice')['uuid'] == ALICE
    assert provider.lookup('accounts', '70001234')['name'] == 'alice'
    for key, by in [('70001234', 'name'), (ALICE, None), (ALICE, 'name'), ('alice@idm.example.test', None)]:
        with pytest.raises(ApiError):
            provider.lookup('accounts', key, by=by)
    with pytest.raises(ApiError):
        provider.lookup('accounts', 'alice', by='id')
    # Local precedence also respects the lookup kind: "0" is not a name of root.
    assert provider.lookup('accounts', '0')['name'] == 'root'
    with pytest.raises(ApiError):
        provider.lookup('accounts', '0', by='name')
    assert provider.dispatch({'command': 'lookup', 'kind': 'accounts', 'key': 'alice', 'by': 'name'}, 1000)['name'] == 'alice'
    with pytest.raises(ApiError):
        provider.dispatch({'command': 'lookup', 'kind': 'accounts', 'key': '70001234', 'by': 'name'}, 1000)
    with pytest.raises(ApiError):
        provider.dispatch({'command': 'ssh', 'name': '70001234'}, 1000)


def test_lookup_rejects_a_record_for_another_identity(provider):
    # A server or cache answering with a different entry is not the requested one.
    provider.client.request = lambda method, path, data=None: account(name='bob')
    with pytest.raises(ApiError):
        provider.lookup('accounts', 'alice')
    provider.client.request = lambda method, path, data=None: account(gidnumber=70001299)
    with pytest.raises(ApiError):
        provider.lookup('accounts', '70001234')


def test_primary_gid_cannot_be_a_local_group_or_below_minimum(provider):
    provider.records['accounts'][0]['gidnumber'] = 70009999
    with pytest.raises(ApiError, match='local group'):
        provider.lookup('accounts', 'alice')
    provider.records['accounts'][0]['gidnumber'] = 999
    with pytest.raises(ApiError, match='range'):
        provider.lookup('accounts', 'alice')
    with pytest.raises(ApiError):
        provider.lookup('accounts', '999')
    provider.records['accounts'][0]['gidnumber'] = 70001234
    provider.records['accounts'][0]['groups'].append({'uuid': str(uuid4()), 'name': 'sys', 'gidnumber': 27})
    assert 27 not in [group['gidnumber'] for group in provider.lookup('accounts', 'alice')['groups']]
    provider.config['min_id'] = 0
    with pytest.raises(ApiError):
        Provider(provider.config)
    provider.config['min_id'] = True
    with pytest.raises(ApiError):
        Provider(provider.config)


@pytest.mark.parametrize('change', [
    {'gidnumber': '70001234'}, {'gidnumber': 4294967296}, {'gidnumber': True}, {'gidnumber': 0},
    {'name': ALICE}, {'name': 'Alice'}, {'name': 'a:b'}, {'uuid': 'not-a-uuid'}, {'local': True},
    {'display_name': None}, {'display_name': 'a\nb'}, {'valid': 'yes'}, {'groups': {}},
    {'groups': [{'uuid': TEAM, 'name': 'team', 'gidnumber': -1}]}, {'ssh_publickeys': ['key']},
    {'expires_at': 'tomorrow'}, {'expires_at': '2030-01-01T00:00:00'},
])
def test_malformed_directory_records_are_rejected(provider, change):
    provider.client.request = lambda method, path, data=None: account(**change)
    with pytest.raises(ApiError):
        provider.lookup('accounts', 'alice')


def test_request_fields_have_exact_types(provider):
    for request in [[], {'command': 'lookup', 'kind': 'accounts', 'key': None},
                    {'command': 'lookup', 'kind': 'accounts', 'key': 'alice', 'by': 'uuid'},
                    {'command': 'enumerate', 'kind': 'accounts', 'index': '0'},
                    {'command': 'enumerate', 'kind': 'accounts', 'index': True},
                    {'command': 'authenticate', 'name': 'alice', 'password': 5}]:
        with pytest.raises(ApiError):
            provider.dispatch(request, 0)


def test_authentication_requires_the_canonical_name(provider):
    calls = []

    def request(method, path, data=None):
        calls.append(data['name'])
        return account()
    provider.client.request = request
    assert not provider.authenticate('70001234', 'secret')
    assert not provider.authenticate(ALICE, 'secret')
    assert calls == []
    provider.config['uid_attr_map'] = 'spn'
    assert not provider.authenticate('alice', 'secret')
    assert provider.authenticate('alice@idm.example.test', 'secret')


def test_service_token_requires_a_private_file(tmp_path):
    path = tmp_path / 'token'
    path.write_text('secret-token\n')
    os.chmod(path, 0o644)
    with pytest.raises(ApiError):
        token_file(str(path))
    os.chmod(path, 0o600)
    assert token_file(str(path)) == 'secret-token'
    link = tmp_path / 'link'
    link.symlink_to(path)
    with pytest.raises(ApiError):
        token_file(str(link))
    assert token_file(None) is None


def test_socket_requests_have_a_total_deadline():
    server, client = socket.socketpair()
    stop = threading.Event()

    def trickle():
        while not stop.is_set():
            try:
                client.sendall(b'x')
            except OSError:
                return
            time.sleep(0.05)
    worker = threading.Thread(target=trickle, daemon=True)
    worker.start()
    started = time.monotonic()
    try:
        with pytest.raises(TimeoutError):
            read_line(server, dgp_unix.MAX_MESSAGE, 0.3)
        assert time.monotonic() - started < 1
    finally:
        stop.set()
        server.close()
        client.close()
        worker.join(timeout=1)
    first, second = socket.socketpair()
    with first, second:
        second.sendall(b'{"a":1}\nextra')
        assert read_line(first, dgp_unix.MAX_MESSAGE, 1) == b'{"a":1}\n'
