"""Account acceptance tests exercise the real TLS/Actix/SeaORM/PostgreSQL path."""

import asyncio
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from uuid import uuid4

import psycopg
import pytest
from playwright.async_api import async_playwright


def test_create_get_and_pii_boundary(api, person, anonymous):
    """UUID, ordered email aliases and protected personal data survive a round trip."""
    path = f"/api/v1/persons/{person['uuid']}"
    result = api.get(path)
    assert result.status == 200
    assert result.json() == person
    assert result.headers["cache-control"] == "no-store"
    assert person["mail"] == ["primary@example.com", "alias@example.net"]
    assert person["revision"] == 1
    assert person["status"] == "active"
    response = anonymous.get(path)
    assert response.status == 401
    assert person["legal_name"] not in response.text()
    assert response.headers["www-authenticate"] == "Bearer"


@pytest.mark.parametrize("method,path", [
    ("get", "/api/v1/persons"), ("post", "/api/v1/persons"),
    ("get", "/api/v1/persons/{id}"), ("put", "/api/v1/persons/{id}?revision=1"),
    ("delete", "/api/v1/persons/{id}?revision=1"),
    ("get", "/api/v1/recycle-bin"), ("get", "/api/v1/recycle-bin/{id}"),
    ("post", "/api/v1/recycle-bin/{id}/revive?revision=1"),
])
def test_every_directory_route_requires_auth(anonymous, method, path):
    """No directory route may accidentally omit the operator extractor."""
    response = getattr(anonymous, method)(path.replace("{id}", str(uuid4())))
    assert response.status == 401


@pytest.mark.parametrize("header", ["Bearer wrong", "Basic abc", "Bearer " + "0" * 64])
def test_wrong_credentials(anonymous, header):
    """Malformed and unrelated credentials cannot read the directory."""
    assert anonymous.get("/api/v1/persons", headers={"Authorization": header}).status == 401


def test_rename_history_revision_and_clear(api, person, person_data, db):
    """Renames preserve identity; stale edits fail and optional fields can be cleared."""
    path = f"/api/v1/persons/{person['uuid']}"
    renamed = {"name": f"renamed_{uuid4().hex}", "display_name": "New Name"}
    response = api.put(f"{path}?revision=1", data=renamed)
    assert response.status == 200
    changed = response.json()
    assert changed["uuid"] == person["uuid"]
    assert changed["created_at"] == person["created_at"]
    assert changed["name_history"] == [person["name"]]
    assert changed["mail"] == [] and changed["legal_name"] is None
    assert changed["revision"] == 2
    assert api.put(f"{path}?revision=1", data=person_data).status == 409
    assert api.get(path).json() == changed
    events = db.execute(
        "SELECT action, revision FROM audit_event WHERE person_id = %s ORDER BY revision",
        (person["uuid"],),
    ).fetchall()
    assert events == [("create", 1), ("update", 2)]


def test_duplicate_rename_rolls_back_history_and_audit(api, person, person_data, db):
    """A uniqueness violation must not leave a partial rename or audit event."""
    other_data = dict(person_data, name=f"other_{uuid4().hex}")
    other = api.post("/api/v1/persons", data=other_data).json()
    path = f"/api/v1/persons/{other['uuid']}"
    assert api.put(f"{path}?revision=1", data=person_data).status == 409
    assert api.get(path).json() == other
    count = db.execute("SELECT count(*) FROM audit_event WHERE person_id = %s", (other["uuid"],)).fetchone()[0]
    assert count == 1


def test_recycle_and_revive(api, person, person_data):
    """Deletion hides a person, reserves its name, and permits lossless restoration."""
    path = f"/api/v1/persons/{person['uuid']}"
    recycled = api.delete(f"{path}?revision=1")
    assert recycled.status == 200
    assert recycled.json()["status"] == "recycled"
    assert recycled.json()["deleted_at"] is not None
    assert api.get(path).status == 404
    assert api.get("/api/v1/persons", params={"q": person["name"]}).json()["items"] == []
    assert api.post("/api/v1/persons", data=person_data).status == 409
    trash = f"/api/v1/recycle-bin/{person['uuid']}"
    assert api.get(trash).json() == recycled.json()
    assert api.post(f"{trash}/revive?revision=1").status == 409
    response = api.post(f"{trash}/revive?revision=2")
    assert response.status == 200
    restored = response.json()
    for key in ["uuid", "name", "mail", "legal_name", "created_at", "name_history"]:
        assert restored[key] == person[key]
    assert restored["revision"] == 3 and restored["deleted_at"] is None
    assert api.get(trash).status == 404
    assert api.get(path).status == 200


@pytest.mark.parametrize("dates,status", [
    ({"valid_from": "2099-01-01T00:00:00Z"}, "pending"),
    ({"expires_at": "2000-01-01T00:00:00Z"}, "expired"),
    ({"valid_from": "2099-01-01T00:00:00Z", "expires_at": "2000-01-01T00:00:00Z"}, "expired"),
    ({"valid_from": "2000-01-01T13:00:00+13:00"}, "active"),
])
def test_validity(api, person_data, dates, status):
    """Validity handles offsets, future starts, and expiry precedence."""
    response = api.post("/api/v1/persons", data=dict(person_data, **dates))
    assert response.status == 201
    assert response.json()["status"] == status
    if "+13:00" in dates.get("valid_from", ""):
        assert response.json()["valid_from"] == "2000-01-01T00:00:00Z"


@pytest.mark.parametrize("changes", [
    {"name": "root"}, {"name": "IDM_admin"}, {"name": "anonymous"},
    {"name": "../person"}, {"name": "x' OR 1=1--"}, {"name": "a" * 65},
    {"display_name": " "}, {"display_name": "a\nb"},
    {"legal_name": "a" * 257}, {"mail": ["not-mail"]},
    {"mail": ["a@b", "A@B"]}, {"mail": ["a@-bad.example"]},
    {"mail": ["a..b@example.com"]}, {"mail": [f"a{i}@b" for i in range(17)]},
    {"expires_at": "tomorrow"}, {"unexpected": True},
])
def test_invalid_input(api, person_data, changes):
    """Malformed, excessive, reserved and unknown attributes fail before insertion."""
    response = api.post("/api/v1/persons", data=dict(person_data, **changes))
    assert response.status == 400
    assert "error" in response.json()


def test_case_insensitive_unique_names(api, person_data):
    """Normalization and the unique constraint agree on account identity."""
    response = api.post("/api/v1/persons", data=dict(person_data, name=person_data["name"].upper()))
    assert response.status == 201
    assert response.json()["name"] == person_data["name"]
    assert api.post("/api/v1/persons", data=person_data).status == 409


def test_search_and_pagination(api, person_data):
    """Keyset pages are bounded and search treats SQL wildcard characters literally."""
    prefix = f"page_{uuid4().hex}"
    expected = set()
    for i in range(3):
        created = api.post("/api/v1/persons", data=dict(person_data, name=f"{prefix}_{i}"))
        assert created.status == 201
        expected.add(created.json()["uuid"])
    first = api.get("/api/v1/persons", params={"q": prefix.upper(), "limit": 2}).json()
    assert len(first["items"]) == 2 and first["next"]
    second = api.get("/api/v1/persons", params={"q": prefix, "limit": 2, "after": first["next"]}).json()
    assert len(second["items"]) == 1 and second["next"] is None
    assert {p["uuid"] for p in first["items"] + second["items"]} == expected
    assert api.get("/api/v1/persons", params={"q": "%"}).json()["items"] == []
    assert api.get("/api/v1/persons", params={"q": prefix + "_"}).json()["items"]
    for params in [{"limit": 101}, {"limit": 0}, {"after": "invalid"}, {"q": "a" * 65}, {"unknown": 1}]:
        assert api.get("/api/v1/persons", params=params).status == 400


def test_invalid_uuid_and_mutation_preconditions(api, person, person_data):
    """Malformed IDs and missing revisions are explicit JSON errors."""
    assert api.get("/api/v1/persons/not-a-uuid").status == 400
    path = f"/api/v1/persons/{person['uuid']}"
    assert api.put(path, data=person_data).status == 400
    assert api.delete(path).status == 400
    assert api.delete(f"{path}?revision=0").status == 409
    assert api.get(f"/api/v1/persons/{uuid4()}").status == 404


def test_parallel_updates_have_one_winner(base_url, token, person, person_data, api, db):
    """Two independent requests cannot both commit from the same revision."""
    async def race():
        async with async_playwright() as driver:
            client = await driver.request.new_context(base_url=base_url, extra_http_headers={"Authorization": f"Bearer {token}"})
            path = f"/api/v1/persons/{person['uuid']}?revision=1"
            responses = await asyncio.gather(*[
                client.put(path, data=dict(person_data, name=f"racer_{uuid4().hex}"))
                for _ in range(2)
            ])
            statuses = sorted(response.status for response in responses)
            await client.dispose()
            return statuses
    # Playwright's synchronous fixture already owns an event loop in this thread.
    # Run the independent async clients on their own thread and event loop.
    with ThreadPoolExecutor(max_workers=1) as pool:
        assert pool.submit(asyncio.run, race()).result() == [200, 409]
    result = api.get(f"/api/v1/persons/{person['uuid']}").json()
    assert result["revision"] == 2 and result["name_history"] == [person["name"]]
    assert db.execute("SELECT count(*) FROM audit_event WHERE person_id = %s", (person["uuid"],)).fetchone()[0] == 2


def test_body_limit(api):
    """Oversized request bodies produce a bounded public error."""
    response = api.post("/api/v1/persons", data={"name": "large", "display_name": "x" * 17000})
    assert response.status == 400
    assert len(response.body()) < 200


def test_database_constraints_and_tls(db, migration_count):
    """Acceptance uses PostgreSQL 18 and all network database clients use TLS."""
    assert db.execute("SHOW server_version_num").fetchone()[0].startswith("18")
    assert db.execute("SELECT bool_and(ssl) FROM pg_stat_ssl JOIN pg_stat_activity USING(pid) WHERE datname = 'dgp' AND client_addr IS NOT NULL").fetchone()[0]
    assert db.execute("SELECT count(*) FROM seaql_migrations").fetchone()[0] == migration_count


def test_database_rejects_plaintext():
    """The database server itself refuses unencrypted network connections."""
    with pytest.raises(psycopg.OperationalError, match="no encryption"):
        psycopg.connect(host="db", dbname="dgp", user="dgp",
                         password=Path("/run/dgp/db-password").read_text().strip(),
                         sslmode="disable", connect_timeout=3)


def test_write_restart_sentinel(api):
    """A second test process verifies this record after the server is restarted."""
    response = api.post("/api/v1/persons", data={"name": "restart_sentinel", "display_name": "Survives restart"})
    assert response.status == 201
