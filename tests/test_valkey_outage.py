"""Replay storage fails closed without consuming durable OAuth artifacts."""

import json
import os
from pathlib import Path

import pytest

from test_auth import enroll, login
from test_groups import create_group
from test_oidc import authorize, create_client, exchange, replace_members


PHASE = os.environ.get("DGP_TEST_VALKEY_OUTAGE")
STATE = Path("/data/migrations.d/.valkey-outage-state.json")


@pytest.mark.skipif(PHASE != "prepare", reason="Valkey outage preparation only")
def test_prepare_one_use_code(api, anonymous, person):
    """Create a real authorization code while every dependency is healthy."""
    group = create_group(api)
    replace_members(api, group, [person["uuid"]])
    app = create_client(api, group)
    login(anonymous, enroll(api, anonymous, person))
    code, verifier, _ = authorize(anonymous, app)
    STATE.write_text(json.dumps({"app": app, "code": code, "verifier": verifier}))


@pytest.mark.skipif(PHASE != "outage", reason="Valkey outage assertion only")
def test_valkey_outage_fails_closed(anonymous):
    """Reject redemption and readiness while Valkey cannot arbitrate replay."""
    saved = json.loads(STATE.read_text())
    assert anonymous.get("/status").status == 503
    response = exchange(anonymous, saved["app"], saved["code"], saved["verifier"])
    assert response.status in (500, 503), response.text()


@pytest.mark.skipif(PHASE != "recover", reason="Valkey recovery assertion only")
def test_failed_replay_write_did_not_consume_code(anonymous):
    """Redeem the same code after Valkey recovers, proving SQL rolled back."""
    saved = json.loads(STATE.read_text())
    assert anonymous.get("/status").status == 200
    response = exchange(anonymous, saved["app"], saved["code"], saved["verifier"])
    assert response.status == 200, response.text()
    STATE.unlink()
