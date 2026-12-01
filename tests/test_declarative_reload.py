"""Container assertions around host-orchestrated SIGHUP and process restart."""
import json
import os
import time
from pathlib import Path
from uuid import uuid4

ROOT = Path('/data/migrations.d')


def test_declarative_process_reload(api, db):
    mode = os.environ['DGP_TEST_DECL_RELOAD']
    metadata = ROOT / 'reload-test-state'
    if mode == 'prepare':
        entry = str(uuid4())
        value = {'id': str(uuid4()), 'assertions': [{
            'state': 'present', 'id': entry, 'class': ['person', 'account'],
            'name': 'declarative_signal_' + uuid4().hex[:12],
            'displayname': 'Applied by SIGHUP',
        }]}
        (ROOT / '90-signal.json').write_text(json.dumps(value))
        metadata.write_text(json.dumps(value))
        assert api.get('/api/v1/persons/' + entry).status == 404
        return
    value = json.loads(metadata.read_text())
    entry = value['assertions'][0]['id']
    expected = 'Applied by SIGHUP' if mode == 'hup' else 'Applied at startup'
    deadline = time.monotonic() + 15
    while True:
        result = api.get('/api/v1/persons/' + entry)
        if result.status == 200 and result.json()['display_name'] == expected:
            break
        assert time.monotonic() < deadline, result.text()
        time.sleep(0.1)
    assert db.execute('SELECT count(*) FROM entry_migration WHERE id=%s', (value['id'],)).fetchone()[0] == 1
    if mode == 'hup':
        value['assertions'][0]['displayname'] = 'Applied at startup'
        (ROOT / '90-signal.json').write_text(json.dumps(value))
