"""The real PostgreSQL graph enforces namespaces, cycles and policy composition."""

import asyncio
from concurrent.futures import ThreadPoolExecutor
from uuid import uuid4

from playwright.async_api import async_playwright
import pytest


def create_group(api, **fields):
    """Create an independent custom group for a test."""
    response = api.post("/api/v1/groups", data={"name": f"group_{uuid4().hex}", **fields})
    assert response.status == 201, response.text()
    return response.json()


def replace_members(api, group, members):
    """Submit an optimistic membership replacement."""
    return api.put(f"/api/v1/groups/{group['uuid']}/members?revision={group['revision']}", data={"members": members})


def test_builtin_groups_and_automatic_members(api, person):
    """Automatic membership is live and cannot be changed through manual writes."""
    groups, after = [], None
    while True:
        params = {"limit": 100, **({"after": after} if after else {})}
        result = api.get("/api/v1/groups", params=params).json()
        groups.extend(result["items"])
        after = result["next"]
        if not after:
            break
    names = {group["name"]: group for group in groups}
    assert {"idm_admins", "system_admins", "idm_high_privilege", "idm_all_persons"} <= names.keys()
    assert all(group["description"] for group in groups if group["builtin"])
    memberships = api.get(f"/api/v1/entries/{person['uuid']}/memberof").json()
    assert {g["name"] for g in memberships} == {"idm_all_persons", "idm_all_accounts"}
    all_persons = names["idm_all_persons"]
    assert replace_members(api, all_persons, []).status == 403
    assert api.delete(f"/api/v1/groups/{all_persons['uuid']}?revision=1").status == 403


def test_nested_memberships_and_deletion(api, person):
    """Every ancestor appears immediately, and deleted intermediates stop inheritance."""
    parent, child = create_group(api), create_group(api)
    assert replace_members(api, child, [person["uuid"]]).status == 200
    assert replace_members(api, parent, [child["uuid"]]).status == 200
    memberships = api.get(f"/api/v1/entries/{person['uuid']}/memberof").json()
    assert {parent["uuid"], child["uuid"]} <= {g["uuid"] for g in memberships}
    response = api.get(f"/api/v1/groups/{child['uuid']}/members").json()
    assert response["items"] == [{"uuid": person["uuid"], "name": person["name"], "kind": "person"}]
    assert api.delete(f"/api/v1/groups/{child['uuid']}?revision=2").status == 200
    assert {g["name"] for g in api.get(f"/api/v1/entries/{person['uuid']}/memberof").json()} == {"idm_all_persons", "idm_all_accounts"}


def test_shared_namespace_and_revisions(api, person, person_data):
    """Groups and accounts cannot impersonate one another through colliding names."""
    assert api.post("/api/v1/groups", data={"name": person["name"].upper()}).status == 409
    group = create_group(api, description="Team", mail=["team@example.com"])
    assert api.post("/api/v1/persons", data=dict(person_data, name=group["name"])).status == 409
    path = f"/api/v1/groups/{group['uuid']}"
    changed = api.put(path + "?revision=1", data={"name": "renamed_" + uuid4().hex, "description": "Changed", "mail": []})
    assert changed.status == 200
    assert changed.json()["revision"] == 2
    assert api.put(path + "?revision=1", data={"name": group["name"]}).status == 409
    assert api.get(path).json()["description"] == "Changed"


def test_cycle_and_invalid_references_roll_back(api, person, db):
    """A rejected graph edit leaves membership, version and audit history unchanged."""
    parent, child = create_group(api), create_group(api)
    assert replace_members(api, parent, [child["uuid"]]).status == 200
    assert replace_members(api, child, [parent["uuid"]]).status == 400
    assert replace_members(api, child, [child["uuid"]]).status == 400
    assert replace_members(api, child, [str(uuid4())]).status == 404
    assert replace_members(api, child, [person["uuid"], person["uuid"]]).status == 400
    assert api.get(f"/api/v1/groups/{child['uuid']}").json()["revision"] == 1
    assert api.get(f"/api/v1/groups/{child['uuid']}/members").json()["items"] == []
    assert db.execute("SELECT count(*) FROM directory_audit WHERE entry_id=%s", (child["uuid"],)).fetchone()[0] == 1
    assert replace_members(api, child, [person["uuid"]]).status == 200


def test_concurrent_cycle_has_one_winner(api, base_url, token):
    """Opposite edges in independent transactions cannot jointly create a cycle."""
    first, second = create_group(api), create_group(api)
    async def race():
        async with async_playwright() as driver:
            client = await driver.request.new_context(base_url=base_url, extra_http_headers={"Authorization": f"Bearer {token}"})
            responses = await asyncio.gather(*[
                client.put(f"/api/v1/groups/{left['uuid']}/members?revision=1", data={"members": [right["uuid"]]})
                for left, right in [(first, second), (second, first)]
            ])
            statuses = sorted(r.status for r in responses)
            await client.dispose()
            return statuses
    with ThreadPoolExecutor(max_workers=1) as pool:
        assert pool.submit(asyncio.run, race()).result() == [200, 400]


def test_policy_composition_and_reset(api, person):
    """Composition uses every inherited group and resets only one contribution."""
    first, second = create_group(api), create_group(api)
    for group in [first, second]:
        assert replace_members(api, group, [person["uuid"]]).status == 200
    a = {"auth_expiry": 86400, "privilege_expiry": 600, "password_minimum_length": 10,
         "webauthn_attestation_ca_list": ["a", "b"], "allow_primary_cred_fallback": True}
    b = {"auth_expiry": 3600, "privilege_expiry": 3600, "password_minimum_length": 15,
         "webauthn_attestation_ca_list": ["b", "c"], "credential_type_minimum": "passkey",
         "allow_primary_cred_fallback": False}
    for group, policy in [(first, a), (second, b)]:
        assert api.put(f"/api/v1/groups/{group['uuid']}/policy?revision=2", data=policy).status == 200
    effective = api.get(f"/api/v1/entries/{person['uuid']}/policy").json()
    assert effective["auth_expiry"] == 3600 and effective["privilege_expiry"] == 600
    assert effective["password_minimum_length"] == 15
    assert effective["webauthn_attestation_ca_list"] == ["b"]
    assert effective["credential_type_minimum"] == "passkey"
    assert not effective["allow_primary_cred_fallback"]
    assert api.delete(f"/api/v1/groups/{second['uuid']}/policy?revision=3").status == 200
    assert api.get(f"/api/v1/entries/{person['uuid']}/policy").json()["auth_expiry"] == 86400
    assert api.put(f"/api/v1/groups/{first['uuid']}/policy?revision=3", data={"privilege_expiry": 3601}).status == 400


def test_delegation_metadata_is_separate(api, person):
    """Ordinary attribute updates cannot quietly change the group's manager."""
    group = create_group(api, entry_managed_by=person["uuid"])
    path = f"/api/v1/groups/{group['uuid']}"
    assert api.put(path + "?revision=1", data={"name": group["name"], "entry_managed_by": None}).status == 400
    assert api.put(path + "/manager?revision=1", data={"entry_managed_by": str(uuid4())}).status == 404
    response = api.put(path + "/manager?revision=1", data={"entry_managed_by": None})
    assert response.status == 200 and response.json()["entry_managed_by"] is None


@pytest.mark.parametrize("method,path", [
    ("get", "/groups"), ("post", "/groups"), ("get", "/groups/{id}"),
    ("put", "/groups/{id}?revision=1"), ("delete", "/groups/{id}?revision=1"),
    ("get", "/groups/{id}/members"), ("put", "/groups/{id}/members?revision=1"),
    ("put", "/groups/{id}/manager?revision=1"), ("put", "/groups/{id}/policy?revision=1"),
    ("delete", "/groups/{id}/policy?revision=1"), ("get", "/entries/{id}/memberof"),
    ("get", "/entries/{id}/policy"),
])
def test_group_routes_require_auth(anonymous, method, path):
    """All graph routes require authenticated directory access."""
    response = getattr(anonymous, method)("/api/v1" + path.replace("{id}", str(uuid4())))
    assert response.status == 401
