"""OpenID Federation OP acceptance with an independently signed trust chain."""

import hashlib
import json
import ssl
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit
from uuid import uuid4

import pytest
import psycopg
from playwright.sync_api import expect
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature

from test_auth import enroll, login
from test_groups import create_group
from test_oidc import b64, replace_members, unb64


ANCHOR = "https://tests:9445"
RP = ANCHOR + "/rp"
REDIRECT = "https://rp.example.test/callback"


def public_jwk(key, kid):
    numbers = key.public_key().public_numbers()
    return {
        "kty": "EC", "crv": "P-256", "use": "sig", "alg": "ES256", "kid": kid,
        "x": b64(numbers.x.to_bytes(32, "big")), "y": b64(numbers.y.to_bytes(32, "big")),
    }


def jwt(key, kid, claims, typ):
    head = b64(json.dumps({"alg": "ES256", "kid": kid, "typ": typ}, separators=(",", ":")).encode())
    body = b64(json.dumps(claims, separators=(",", ":")).encode())
    r, s = decode_dss_signature(key.sign((head + "." + body).encode(), ec.ECDSA(hashes.SHA256())))
    return head + "." + body + "." + b64(r.to_bytes(32, "big") + s.to_bytes(32, "big"))


class FederationAuthority:
    """A TLS trust anchor and RP whose statements are signed outside DGP."""

    def __init__(self):
        self.anchor_key = ec.generate_private_key(ec.SECP256R1())
        self.rp_key = ec.generate_private_key(ec.SECP256R1())
        self.calls = []
        self.rp = RP
        self.grants = ["authorization_code", "refresh_token"]
        self.response_policy = {}

    def statements(self):
        now = int(time.time())
        anchor_jwks = {"keys": [public_jwk(self.anchor_key, "anchor-key")]}
        rp_jwks = {"keys": [public_jwk(self.rp_key, "rp-key")]}
        anchor = jwt(self.anchor_key, "anchor-key", {
            "iss": ANCHOR, "sub": ANCHOR, "iat": now, "exp": now + 600,
            "jwks": anchor_jwks,
            "metadata": {"federation_entity": {"federation_resolve_endpoint": ANCHOR + "/resolve"}},
        }, "entity-statement+jwt")
        rp = jwt(self.rp_key, "rp-key", {
            "iss": self.rp, "sub": self.rp, "iat": now, "exp": now + 600, "jwks": rp_jwks,
            "metadata": {"openid_relying_party": {}},
        }, "entity-statement+jwt")
        subordinate = jwt(self.anchor_key, "anchor-key", {
            "iss": ANCHOR, "sub": self.rp, "iat": now, "exp": now + 600,
            "jwks": rp_jwks, "metadata": {"openid_relying_party": {}},
        }, "entity-statement+jwt")
        metadata = {"openid_relying_party": {
            "client_registration_types": ["automatic"],
            "redirect_uris": [REDIRECT], "response_types": ["code"],
            "grant_types": ["authorization_code", "refresh_token"],
            "token_endpoint_auth_method": "private_key_jwt", "subject_type": "pairwise",
            "scope": "openid profile", "client_name": "Federated test RP", "jwks": rp_jwks,
        }}
        metadata["openid_relying_party"].update(self.response_policy)
        if self.grants is None:
            del metadata["openid_relying_party"]["grant_types"]
        else:
            metadata["openid_relying_party"]["grant_types"] = self.grants
        resolved = jwt(self.anchor_key, "anchor-key", {
            "iss": ANCHOR, "sub": self.rp, "iat": now, "exp": now + 300,
            "metadata": metadata, "trust_chain": [rp, subordinate, anchor],
        }, "resolve-response+jwt")
        return anchor, resolved

    def serve(self):
        authority = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                authority.calls.append(self.path)
                anchor, resolved = authority.statements()
                if self.path == "/.well-known/openid-federation":
                    body = anchor.encode()
                elif self.path.startswith("/resolve?"):
                    query = parse_qs(urlsplit(self.path).query)
                    if query.get("sub") != [authority.rp] or query.get("trust_anchor") != [ANCHOR]:
                        self.send_response(400); self.end_headers(); return
                    body = resolved.encode()
                else:
                    self.send_response(404); self.end_headers(); return
                self.send_response(200)
                self.send_header("Content-Type", "application/entity-statement+jwt")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.server = ThreadingHTTPServer(("0.0.0.0", 9445), Handler)
        self.server.daemon_threads = True
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain("/run/dgp/server.crt", "/run/dgp/server.key")
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        return self

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)


@pytest.fixture
def authority():
    value = FederationAuthority().serve()
    yield value
    value.close()


def create_op(api, group, federation, public=False, **config):
    name = "fedop_" + uuid4().hex
    response = api.post("/api/v1/system/oauth2", data={"name": name, "config": {
        "display_name": "Federation OP", "redirect_uris": [REDIRECT], "public": public,
        "scope_map": {group["uuid"]: ["openid", "profile"]}, "federation": federation,
        **config,
    }})
    assert response.status == 201, response.text()
    result = response.json()
    if not public:
        result["secret"] = api.get(f"/api/v1/system/oauth2/{name}/secret").json()["secret"]
    return result


def verify_es256(token, public_key):
    head, body, signature = token.split(".")
    raw = unb64(signature)
    public_key.verify(
        encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big")),
        (head + "." + body).encode(), ec.ECDSA(hashes.SHA256()),
    )
    return json.loads(unb64(head)), json.loads(unb64(body))


@pytest.mark.parametrize("public", [False, True])
def test_federation_op_defaults_to_explicit_registration(api, anonymous, person, base_url, public):
    group = create_group(api)
    replace_members(api, group, [person["uuid"]])
    app = create_op(api, group, {}, public=public)
    statement = anonymous.get(
        f"/oauth2/openid/{app['name']}/.well-known/openid-federation"
    )
    assert statement.status == 200
    assert statement.headers["content-type"].startswith("application/entity-statement+jwt")
    keys = anonymous.get(f"/oauth2/openid/{app['name']}/public_key.jwk").json()["keys"]
    header = json.loads(unb64(statement.text().split(".")[0]))
    key = next(value for value in keys if value["kid"] == header["kid"])
    public_key = ec.EllipticCurvePublicNumbers(
        int.from_bytes(unb64(key["x"]), "big"), int.from_bytes(unb64(key["y"]), "big"),
        ec.SECP256R1(),
    ).public_key()
    head, body, signature = statement.text().split(".")
    raw = unb64(signature)
    public_key.verify(encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big")),
                  (head + "." + body).encode(), ec.ECDSA(hashes.SHA256()))
    claims = json.loads(unb64(body))
    assert claims["iss"] == claims["sub"] == base_url + "/oauth2/openid/" + app["name"]
    assert claims["metadata"]["openid_provider"]["client_registration_types_supported"] == ["explicit"]
    discovery = anonymous.get(f"/oauth2/openid/{app['name']}/.well-known/openid-configuration").json()
    for metadata in [discovery, claims["metadata"]["openid_provider"]]:
        assert metadata["subject_types_supported"] == ["public"]
        assert metadata["token_endpoint_auth_methods_supported"] == (["none"] if public else ["client_secret_basic"])
    response = anonymous.get("/oauth2/authorise", params={
        "op": app["name"], "client_id": RP, "redirect_uri": REDIRECT,
        "response_type": "code", "scope": "openid", "state": uuid4().hex,
    })
    assert response.status == 400


@pytest.mark.parametrize("public", [False, True])
@pytest.mark.parametrize("grants", [None, ["authorization_code"], ["authorization_code", "refresh_token", "client_credentials"]])
def test_automatic_registration_request_object_cache_and_private_key_jwt(
    api, anonymous, person, base_url, authority, db, grants, browser, public
):
    group = create_group(api)
    replace_members(api, group, [person["uuid"]])
    app = create_op(api, group, {
        "automatic_registration": True, "authority_hints": [ANCHOR],
        "trust_anchors": [{"entity_id": ANCHOR, "keys": [public_jwk(authority.anchor_key, "anchor-key")]}],
        "ca_pem": Path("/run/dgp/ca.crt").read_text(), "rp_cache_ttl": 600,
    }, public=public)
    authority.grants = grants
    authority.response_policy = {"id_token_signed_response_alg": "ES256", "request_object_signing_alg": "ES256"}
    discovery = anonymous.get(f"/oauth2/openid/{app['name']}/.well-known/openid-configuration").json()
    statement = anonymous.get(f"/oauth2/openid/{app['name']}/.well-known/openid-federation").text()
    entity_metadata = json.loads(unb64(statement.split('.')[1]))["metadata"]["openid_provider"]
    for metadata in [discovery, entity_metadata]:
        assert metadata["subject_types_supported"] == ["public", "pairwise"]
        assert "introspection_endpoint" not in metadata
        assert "revocation_endpoint" not in metadata
        assert metadata["token_endpoint_auth_methods_supported"] == ["none" if public else "client_secret_basic", "private_key_jwt"]
    account = enroll(api, anonymous, person)
    login(anonymous, account)
    verifier = "verify-" + uuid4().hex + uuid4().hex
    params = {
        "client_id": RP, "redirect_uri": REDIRECT, "response_type": "code",
        "scope": "openid profile", "state": uuid4().hex, "nonce": uuid4().hex,
        "code_challenge": b64(hashlib.sha256(verifier.encode()).digest()),
        "code_challenge_method": "S256",
    }
    now = int(time.time())
    unsigned = anonymous.get("/oauth2/authorise", params={"op": app["name"], **params})
    assert unsigned.status == 400, unsigned.text()
    # Every authorization parameter must be covered by the signature.
    for missing in ["redirect_uri", "scope", "code_challenge", "code_challenge_method", "state"]:
        partial = jwt(authority.rp_key, "rp-key", {
            "iss": RP, "aud": base_url + "/oauth2/openid/" + app["name"],
            "iat": now, "exp": now + 120, "jti": uuid4().hex,
            **{key: value for key, value in params.items() if key != missing},
        }, "oauth-authz-req+jwt")
        rejected = anonymous.get("/oauth2/authorise", params={"op": app["name"], **params, "request": partial})
        assert rejected.status == 400, rejected.text()
    request_object = jwt(authority.rp_key, "rp-key", {
        "iss": RP, "aud": base_url + "/oauth2/openid/" + app["name"],
        "iat": now, "exp": now + 120, "jti": uuid4().hex, **params,
    }, "oauth-authz-req+jwt")
    response = anonymous.get("/oauth2/authorise", params={"op": app["name"], **params, "request": request_object})
    assert response.status == 200, response.text()
    pending = response.json()
    assert pending["consent_required"] and pending["federated"]
    assert pending["client_id"] == RP and pending["client_name"] == "Federated test RP"
    calls = len(authority.calls)
    replay = anonymous.get("/oauth2/authorise", params={"op": app["name"], **params, "request": request_object})
    assert replay.status == 400
    assert len(authority.calls) == calls
    approved = anonymous.post("/oauth2/consent", data={"flow": pending["flow"], "approve": True})
    assert approved.status == 200, approved.text()
    code = parse_qs(urlsplit(approved.json()["redirect_uri"]).query)["code"][0]
    token_url = base_url + "/oauth2/openid/" + app["name"] + "/token"
    assertion = jwt(authority.rp_key, "rp-key", {
        "iss": RP, "sub": RP, "aud": token_url, "iat": now, "exp": now + 120, "jti": uuid4().hex,
    }, "JWT")
    tokens = anonymous.post(token_url, form={
        "grant_type": "authorization_code", "client_id": RP, "code": code,
        "redirect_uri": REDIRECT, "code_verifier": verifier,
        "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        "client_assertion": assertion,
    })
    assert tokens.status == 200, tokens.text()
    assert bool(tokens.json().get("refresh_token")) == bool(grants and "refresh_token" in grants)
    id_token = tokens.json()["id_token"]
    id_header = json.loads(unb64(id_token.split(".")[0]))
    assert id_header["alg"] == "ES256"
    op_keys = anonymous.get(f"/oauth2/openid/{app['name']}/public_key.jwk").json()["keys"]
    op_key = next(value for value in op_keys if value["kid"] == id_header["kid"])
    op_public = ec.EllipticCurvePublicNumbers(
        int.from_bytes(unb64(op_key["x"]), "big"), int.from_bytes(unb64(op_key["y"]), "big"),
        ec.SECP256R1(),
    ).public_key()
    _, claims = verify_es256(id_token, op_public)
    assert claims["aud"] in (RP, [RP]) and claims["sub"] != person["uuid"]
    cached = db.execute(
        "SELECT template_revision,expires_at>now() FROM oauth_federation_client WHERE oauth_client_id=%s AND entity_id=%s",
        (app["uuid"], RP),
    ).fetchone()
    assert cached == (1, True)
    cached_client = db.execute(
        "SELECT client FROM oauth_federation_client WHERE oauth_client_id=%s AND entity_id=%s",
        (app["uuid"], RP),
    ).fetchone()[0]
    assert cached_client["id_token_signed_response_alg"] == "ES256"
    assert cached_client["response_policy"]["request_object_signing_alg"] == "ES256"
    assert cached_client["grant_types"] == (["authorization_code", "refresh_token"] if grants and "refresh_token" in grants else ["authorization_code"])

    userinfo_url = f"/oauth2/openid/{app['name']}/userinfo"
    headers = {"Authorization": "Bearer " + tokens.json()["access_token"]}
    assert anonymous.get(userinfo_url, headers=headers).status == 200
    for policy in [
        {"response_policy": {"userinfo_encrypted_response_enc": "A256GCM"}},
        {"id_token_signed_response_alg": "RS256"},
        {"userinfo_signed_response_alg": "ES256"},
    ]:
        unsafe = {**cached_client, **policy}
        db.execute("UPDATE oauth_federation_client SET client=%s WHERE oauth_client_id=%s AND entity_id=%s", (json.dumps(unsafe), app["uuid"], RP))
        rejected = anonymous.get("/oauth2/authorise", params={"op": app["name"], "client_id": RP})
        assert rejected.status == 400 and rejected.json()["error"] == "invalid_grant"
        assert anonymous.get(userinfo_url, headers=headers).status == 400
    db.execute("UPDATE oauth_federation_client SET client=%s WHERE oauth_client_id=%s AND entity_id=%s", (json.dumps(cached_client), app["uuid"], RP))
    # UserInfo fails closed when the signed registration is no longer current.
    expiry = db.execute("SELECT expires_at FROM oauth_federation_client WHERE oauth_client_id=%s AND entity_id=%s", (app["uuid"], RP)).fetchone()[0]
    db.execute("UPDATE oauth_federation_client SET expires_at=now()-interval '1 second' WHERE oauth_client_id=%s AND entity_id=%s", (app["uuid"], RP))
    assert anonymous.get(userinfo_url, headers=headers).status == 400
    db.execute("UPDATE oauth_federation_client SET expires_at=%s WHERE oauth_client_id=%s AND entity_id=%s", (expiry, app["uuid"], RP))
    assert anonymous.get(userinfo_url, headers=headers).status == 200

    def authorize_rp(rp, prompt=None):
        signed = {**params, "client_id": rp}
        if prompt:
            signed["prompt"] = prompt
        request = jwt(authority.rp_key, "rp-key", {
            "iss": rp, "aud": discovery["issuer"], "iat": now,
            "exp": now + 120, "jti": uuid4().hex, **signed,
        }, "oauth-authz-req+jwt")
        return {"op": app["name"], "client_id": rp, "request": request}

    # Approval is reusable by RP A, but never by RP B under the same template.
    repeated = anonymous.get("/oauth2/authorise", params=authorize_rp(RP)).json()
    assert "redirect_uri" in repeated and "consent_required" not in repeated
    authority.rp = ANCHOR + "/rp-b"
    silent = anonymous.get("/oauth2/authorise", params=authorize_rp(authority.rp, "none")).json()
    assert parse_qs(urlsplit(silent["redirect_uri"]).query)["error"] == ["consent_required"]
    context = browser.new_context(storage_state=anonymous.storage_state())
    page = context.new_page()
    page.goto(base_url + "/ui/oauth2?" + urlencode(authorize_rp(authority.rp)))
    expect(page.locator("#oauth-client-id")).to_have_text(authority.rp)
    expect(page.locator("#oauth-consent")).to_be_visible()
    # The RP is named by its own metadata, never by the local template.
    expect(page.locator("#oauth-application")).to_have_text("Federated test RP")
    expect(page.locator("#oauth-federation")).to_be_visible()
    expect(page.locator("#oauth-federation-op")).to_have_text("Federation OP")
    context.close()
    pending_b = anonymous.get("/oauth2/authorise", params=authorize_rp(authority.rp)).json()
    assert pending_b["consent_required"] and pending_b["client_id"] == authority.rp
    assert anonymous.post("/oauth2/consent", data={"flow": pending_b["flow"], "approve": True}).status == 200
    assert db.execute("SELECT protocol_client_id FROM oauth_consent WHERE client_id=%s ORDER BY protocol_client_id", (app["uuid"],)).fetchall() == [(RP,), (authority.rp,)]
    current = api.get("/api/v1/system/oauth2/" + app["name"]).json()
    updated = api.put("/api/v1/system/oauth2/" + app["name"], data={
        "revision": current["revision"], "config": current["config"],
    })
    assert updated.status == 200
    assert db.execute("SELECT count(*) FROM oauth_federation_client WHERE oauth_client_id=%s", (app["uuid"],)).fetchone()[0] == 0


@pytest.mark.parametrize("legacy_rows", [False, True])
def test_federation_migration_upgrades_original_schema(db, legacy_rows):
    """Use the complete main schema, without precreating federation objects."""
    with db.transaction(force_rollback=True):
        schema = "upgrade_" + uuid4().hex
        db.execute(psycopg.sql.SQL("CREATE SCHEMA {}").format(psycopg.sql.Identifier(schema)))
        db.execute(psycopg.sql.SQL("SET LOCAL search_path TO {}").format(psycopg.sql.Identifier(schema)))
        db.execute(Path("/tests/migrations/0001_initial.sql").read_text())
        person_id, client_id, grant_id = uuid4(), uuid4(), uuid4()
        db.execute("INSERT INTO person(id,name,display_name,revision,created_at,updated_at) VALUES (%s,'legacy','Legacy',1,now(),now())", (person_id,))
        db.execute("INSERT INTO oauth_client(id,name,config) VALUES (%s,'legacy_rp','{}')", (client_id,))
        if legacy_rows:
            db.execute("INSERT INTO oauth_consent VALUES (%s,%s,'[\"openid\"]')", (person_id, client_id))
            db.execute("INSERT INTO oauth_grant(id,client_id,principal_kind,principal_hash,requested_scopes,issued_scopes,expires_at) VALUES (%s,%s,'session','old-session','[]','[]',now()+interval '1 hour')", (grant_id, client_id))
            db.execute("INSERT INTO oauth_pending(token_hash,client_id,session_hash,request,expires_at) VALUES ('old-flow',%s,'old-session','old-request',now()+interval '1 hour')", (client_id,))
        db.execute(Path("/tests/migrations/0002_federation_consent.sql").read_text())
        assert db.execute("SELECT count(*) FROM oauth_consent").fetchone()[0] == 0
        assert db.execute("SELECT count(*) FROM oauth_federation_client").fetchone()[0] == 0
        assert db.execute("SELECT count(*) FROM oauth_pending").fetchone()[0] == 0
        assert db.execute("SELECT to_regclass('oauth_token_use')").fetchone()[0] is None
        if legacy_rows:
            assert db.execute("SELECT rp_client_id,subject,revoked FROM oauth_grant WHERE id=%s", (grant_id,)).fetchone() == ('legacy_rp', '', True)
        for rp in [RP, RP + "-b"]:
            db.execute("INSERT INTO oauth_consent VALUES (%s,%s,'[\"openid\"]',%s)", (person_id, client_id, rp))
        with pytest.raises(psycopg.errors.UniqueViolation), db.transaction():
            db.execute("INSERT INTO oauth_consent VALUES (%s,%s,'[\"openid\"]',%s)", (person_id, client_id, RP))


@pytest.mark.parametrize("policy", [
    {"userinfo_encrypted_response_alg": "ECDH-ES"},
    {"userinfo_encrypted_response_enc": "A256GCM"},
    {"userinfo_encrypted_response_alg": "ECDH-ES", "userinfo_encrypted_response_enc": "A256GCM"},
])
def test_federation_rejects_userinfo_encryption(api, anonymous, authority, db, policy):
    app = create_op(api, create_group(api), {
        "automatic_registration": True,
        "trust_anchors": [{"entity_id": ANCHOR, "keys": [public_jwk(authority.anchor_key, "anchor-key")]}],
        "ca_pem": Path("/run/dgp/ca.crt").read_text(),
    })
    authority.response_policy = policy
    rejected = anonymous.get("/oauth2/authorise", params={"op": app["name"], "client_id": RP})
    assert rejected.status == 400, rejected.text()
    assert rejected.json()["error"] == "invalid_grant"
    assert db.execute("SELECT count(*) FROM oauth_federation_client WHERE oauth_client_id=%s", (app["uuid"],)).fetchone()[0] == 0


@pytest.mark.parametrize("expiry_offset", [1.5, -10.5])
def test_request_object_replay_marker_covers_expiry_leeway(api, anonymous, authority, base_url, expiry_offset):
    app = create_op(api, create_group(api), {
        "automatic_registration": True,
        "trust_anchors": [{"entity_id": ANCHOR, "keys": [public_jwk(authority.anchor_key, "anchor-key")]}],
        "ca_pem": Path("/run/dgp/ca.crt").read_text(),
    })
    now = int(time.time())
    request = jwt(authority.rp_key, "rp-key", {
        "iss": RP, "aud": base_url + "/oauth2/openid/" + app["name"],
        "iat": now - 20, "exp": now + expiry_offset, "jti": uuid4().hex,
        "client_id": RP, "redirect_uri": REDIRECT, "response_type": "code",
        "scope": "openid", "code_challenge": b64(hashlib.sha256(b"verifier").digest()),
        "code_challenge_method": "S256",
    }, "oauth-authz-req+jwt")
    parameters = {"op": app["name"], "client_id": RP, "request": request}
    accepted = anonymous.get("/oauth2/authorise", params=parameters)
    assert accepted.status == 200, accepted.text()
    time.sleep(3)
    rejected = anonymous.get("/oauth2/authorise", params=parameters)
    assert rejected.status == 400, rejected.text()
    assert "request object was already used" in rejected.text()


@pytest.mark.parametrize("legacy", [False, True])
@pytest.mark.parametrize("algorithm", ["ES256", "RS256", "PS256", "none", "unknown", None, 256])
def test_federation_id_token_signing_policy(api, anonymous, authority, db, legacy, algorithm):
    """Only cache an explicit ID-token policy matching this OP's signing key."""
    app = create_op(api, create_group(api), {
        "automatic_registration": True,
        "trust_anchors": [{"entity_id": ANCHOR, "keys": [public_jwk(authority.anchor_key, "anchor-key")]}],
        "ca_pem": Path("/run/dgp/ca.crt").read_text(),
    })
    if legacy:
        config = {**app["config"], "legacy_crypto": True}
        updated = api.put("/api/v1/system/oauth2/" + app["name"], data={
            "revision": app["revision"], "config": config,
        })
        assert updated.status == 200, updated.text()
    authority.response_policy = {"id_token_signed_response_alg": algorithm}
    response = anonymous.get("/oauth2/authorise", params={"op": app["name"], "client_id": RP})
    assert response.status == 400, response.text()
    expected = "RS256" if legacy else "ES256"
    cached = db.execute("SELECT client FROM oauth_federation_client WHERE oauth_client_id=%s", (app["uuid"],)).fetchone()
    if algorithm == expected:
        # Resolution succeeds, then the missing signed request is rejected.
        assert "signed request object required" in response.text()
        assert cached[0]["id_token_signed_response_alg"] == expected
    else:
        assert response.json() == {"error": "invalid_grant"}
        assert cached is None


def test_crypto_change_cancels_incompatible_scheduled_key(api, anonymous, authority, db):
    """A pre-existing rotation cannot outlive a signing-algorithm change."""
    app = create_op(api, create_group(api), {
        "automatic_registration": True,
        "trust_anchors": [{"entity_id": ANCHOR, "keys": [public_jwk(authority.anchor_key, "anchor-key")]}],
        "ca_pem": Path("/run/dgp/ca.crt").read_text(),
    })
    scheduled = api.post(f"/api/v1/system/oauth2/{app['name']}/keys", data={
        "activate_at": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(),
    })
    assert scheduled.status == 200, scheduled.text()
    stale = next(key for key in scheduled.json()["keys"]
                 if key["algorithm"] == "ES256" and key["status"] == "scheduled")

    changed = api.put(f"/api/v1/system/oauth2/{app['name']}", data={
        "revision": app["revision"],
        "config": {**app["config"], "legacy_crypto": True},
    })
    assert changed.status == 200, changed.text()
    assert stale["id"] not in {key["id"] for key in changed.json()["keys"]}
    assert not db.execute(
        "SELECT EXISTS(SELECT 1 FROM oauth_key WHERE client_id=%s AND activate_at>now() "
        "AND public_jwk->>'alg'<>'RS256')", (app["uuid"],),
    ).fetchone()[0]

    authority.response_policy = {"id_token_signed_response_alg": "RS256"}
    response = anonymous.get("/oauth2/authorise", params={"op": app["name"], "client_id": RP})
    assert response.status == 400, response.text()
    assert "signed request object required" in response.text()
    cached = db.execute(
        "SELECT client FROM oauth_federation_client WHERE oauth_client_id=%s", (app["uuid"],),
    ).fetchone()[0]
    assert cached["id_token_signed_response_alg"] == "RS256"


def test_provider_rejects_activated_incompatible_key(api, anonymous, authority, db):
    """An activated pre-upgrade rotation cannot violate current crypto policy."""
    app = create_op(api, create_group(api), {
        "automatic_registration": True,
        "trust_anchors": [{"entity_id": ANCHOR, "keys": [public_jwk(authority.anchor_key, "anchor-key")]}],
        "ca_pem": Path("/run/dgp/ca.crt").read_text(),
    })
    scheduled = api.post(f"/api/v1/system/oauth2/{app['name']}/keys", data={
        "activate_at": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(),
    })
    assert scheduled.status == 200, scheduled.text()
    stale = next(key for key in scheduled.json()["keys"]
                 if key["algorithm"] == "ES256" and key["status"] == "scheduled")

    # Reproduce an upgrade from a version that changed policy without cancelling
    # its existing schedule, then let that stale rotation become primary.
    db.execute(
        "UPDATE oauth_client SET config=jsonb_set(config,'{legacy_crypto}','true') WHERE id=%s",
        (app["uuid"],),
    )
    db.execute(
        "UPDATE oauth_key SET activate_at=clock_timestamp() WHERE id=%s",
        (stale["id"].removesuffix(":sig"),),
    )
    authority.response_policy = {"id_token_signed_response_alg": "RS256"}

    response = anonymous.get("/oauth2/authorise", params={"op": app["name"], "client_id": RP})
    assert response.status == 503, response.text()
    assert response.json() == {"error": "temporarily_unavailable"}


@pytest.mark.parametrize("algorithm", ["ES256", "RS256", "none", "", None, 256])
def test_federation_rejects_signed_userinfo(api, anonymous, authority, db, algorithm):
    app = create_op(api, create_group(api), {
        "automatic_registration": True,
        "trust_anchors": [{"entity_id": ANCHOR, "keys": [public_jwk(authority.anchor_key, "anchor-key")]}],
        "ca_pem": Path("/run/dgp/ca.crt").read_text(),
    })
    authority.response_policy = {"userinfo_signed_response_alg": algorithm}
    rejected = anonymous.get("/oauth2/authorise", params={"op": app["name"], "client_id": RP})
    assert rejected.status == 400, rejected.text()
    assert rejected.json() == {"error": "invalid_grant"}
    assert db.execute("SELECT count(*) FROM oauth_federation_client WHERE oauth_client_id=%s", (app["uuid"],)).fetchone()[0] == 0


def test_signing_policy_migration_discards_lossy_snapshots(db):
    """Upgrades discard lossy RP snapshots and incompatible future rotations."""
    with db.transaction(force_rollback=True):
        schema = "policy_upgrade_" + uuid4().hex
        db.execute(psycopg.sql.SQL("CREATE SCHEMA {}").format(psycopg.sql.Identifier(schema)))
        db.execute(psycopg.sql.SQL("SET LOCAL search_path TO {}").format(psycopg.sql.Identifier(schema)))
        for migration in ["0001_initial.sql", "0002_federation_consent.sql"]:
            db.execute(Path("/tests/migrations", migration).read_text())
        client_id = uuid4()
        db.execute(
            "INSERT INTO oauth_client(id,name,config) "
            "VALUES (%s,'legacy_rp','{\"legacy_crypto\":true}')",
            (client_id,),
        )
        db.execute("INSERT INTO oauth_federation_client VALUES (%s,%s,'{}',1,now()+interval '1 hour')", (client_id, RP))
        future_es256, future_rs256, active_es256 = uuid4(), uuid4(), uuid4()
        for key_id, algorithm, activation in [
            (future_es256, "ES256", "now()+interval '1 hour'"),
            (future_rs256, "RS256", "now()+interval '1 hour'"),
            (active_es256, "ES256", "now()-interval '1 hour'"),
        ]:
            db.execute(
                f"INSERT INTO oauth_key(id,client_id,material,public_jwk,activate_at) "
                f"VALUES (%s,%s,'sealed',jsonb_build_object('alg',%s::text),{activation})",
                (key_id, client_id, algorithm),
            )
        db.execute(Path("/tests/migrations/0003_federation_signing_policy.sql").read_text())
        assert db.execute("SELECT count(*) FROM oauth_federation_client").fetchone()[0] == 0
        assert db.execute("SELECT count(*) FROM oauth_client WHERE id=%s", (client_id,)).fetchone()[0] == 1
        remaining = {
            row[0] for row in db.execute(
                "SELECT id FROM oauth_key WHERE client_id=%s", (client_id,),
            ).fetchall()
        }
        assert remaining == {future_rs256, active_es256}
        # Databases that applied the original 0003 (without key cleanup) get it from 0004;
        # the cleanup is idempotent.
        stale_es256 = uuid4()
        db.execute(
            "INSERT INTO oauth_key(id,client_id,material,public_jwk,activate_at) "
            "VALUES (%s,%s,'sealed',jsonb_build_object('alg','ES256'::text),now()+interval '1 hour')",
            (stale_es256, client_id),
        )
        for _ in range(2):
            db.execute(Path("/tests/migrations/0004_federation_signing_key_cleanup.sql").read_text())
        remaining = {
            row[0] for row in db.execute(
                "SELECT id FROM oauth_key WHERE client_id=%s", (client_id,),
            ).fetchall()
        }
        assert remaining == {future_rs256, active_es256}


def test_federated_rp_requires_consent_even_when_template_skips_it(
    api, anonymous, person, base_url, authority
):
    """consent_required=false covers only the administrator-reviewed registration."""
    group = create_group(api)
    replace_members(api, group, [person["uuid"]])
    app = create_op(api, group, {
        "automatic_registration": True,
        "trust_anchors": [{"entity_id": ANCHOR, "keys": [public_jwk(authority.anchor_key, "anchor-key")]}],
        "ca_pem": Path("/run/dgp/ca.crt").read_text(),
    }, consent_required=False, pkce_required=False)
    issuer = base_url + "/oauth2/openid/" + app["name"]
    token_url = issuer + "/token"
    account = enroll(api, anonymous, person)
    login(anonymous, account)
    verifier = "verify-" + uuid4().hex + uuid4().hex
    challenge = b64(hashlib.sha256(verifier.encode()).digest())

    def signed(**extra):
        now = int(time.time())
        params = {
            "client_id": RP, "redirect_uri": REDIRECT, "response_type": "code",
            "scope": "openid profile", "state": uuid4().hex,
            "code_challenge": challenge, "code_challenge_method": "S256", **extra,
        }
        params = {key: value for key, value in params.items() if value is not None}
        request = jwt(authority.rp_key, "rp-key", {
            "iss": RP, "aud": issuer, "iat": now, "exp": now + 120, "jti": uuid4().hex, **params,
        }, "oauth-authz-req+jwt")
        return {"op": app["name"], "client_id": RP, "request": request}

    # Federated codes always require S256 PKCE, even though this template does not.
    unbound = anonymous.get("/oauth2/authorise", params=signed(code_challenge=None, code_challenge_method=None))
    assert unbound.status == 400 and "S256 PKCE required" in unbound.text(), unbound.text()
    silent = anonymous.get("/oauth2/authorise", params=signed(prompt="none"))
    assert silent.status == 200, silent.text()
    assert parse_qs(urlsplit(silent.json()["redirect_uri"]).query)["error"] == ["consent_required"]
    pending = anonymous.get("/oauth2/authorise", params=signed()).json()
    assert pending["consent_required"] and pending["federated"]
    assert pending["client_name"] == "Federated test RP" and pending["client_id"] == RP
    assert pending["application"] == "Federation OP"
    approved = anonymous.post("/oauth2/consent", data={"flow": pending["flow"], "approve": True})
    assert approved.status == 200, approved.text()
    code = parse_qs(urlsplit(approved.json()["redirect_uri"]).query)["code"][0]

    def assertion(aud, typ="JWT"):
        now = int(time.time())
        return jwt(authority.rp_key, "rp-key", {
            "iss": RP, "sub": RP, "aud": aud, "iat": now, "exp": now + 120, "jti": uuid4().hex,
        }, typ)

    base = {
        "client_id": RP,
        "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
    }
    # A federated RP never reaches the template's service or device grants.
    machine = anonymous.post(token_url, form={
        **base, "grant_type": "client_credentials", "scope": "profile",
        "client_assertion": assertion(token_url),
    })
    assert machine.status == 400 and machine.json()["error"] == "unauthorized_client", machine.text()
    # The assertion audience is the token endpoint itself, never the issuer, and
    # a request object cannot double as a client assertion.
    exchange = {**base, "grant_type": "authorization_code", "code": code,
                "redirect_uri": REDIRECT, "code_verifier": verifier}
    for rejected in [assertion(issuer), assertion(token_url, "oauth-authz-req+jwt"), signed()["request"]]:
        response = anonymous.post(token_url, form={**exchange, "client_assertion": rejected})
        assert response.json()["error"] == "invalid_client", response.text()
    tokens = anonymous.post(token_url, form={**exchange, "client_assertion": assertion(token_url)})
    assert tokens.status == 200, tokens.text()
    # The approval is reused for the same RP and scope set.
    repeated = anonymous.get("/oauth2/authorise", params=signed()).json()
    assert "redirect_uri" in repeated and "consent_required" not in repeated

    # The administrator-reviewed registration still honors consent_required=false.
    local = anonymous.get("/oauth2/authorise", params={
        "op": app["name"], "client_id": app["name"], "redirect_uri": REDIRECT,
        "response_type": "code", "scope": "openid", "state": uuid4().hex,
    })
    assert local.status == 200, local.text()
    assert "code" in parse_qs(urlsplit(local.json()["redirect_uri"]).query)


def test_federated_consent_migration_requires_fresh_approval(db):
    """Approvals and grants collected under the template's name are discarded."""
    with db.transaction(force_rollback=True):
        schema = "consent_upgrade_" + uuid4().hex
        db.execute(psycopg.sql.SQL("CREATE SCHEMA {}").format(psycopg.sql.Identifier(schema)))
        db.execute(psycopg.sql.SQL("SET LOCAL search_path TO {}").format(psycopg.sql.Identifier(schema)))
        for migration in ["0001_initial.sql", "0002_federation_consent.sql"]:
            db.execute(Path("/tests/migrations", migration).read_text())
        person_id, client_id = uuid4(), uuid4()
        db.execute("INSERT INTO person(id,name,display_name,revision,created_at,updated_at) VALUES (%s,'legacy','Legacy',1,now(),now())", (person_id,))
        db.execute("INSERT INTO oauth_client(id,name,config) VALUES (%s,'local_rp','{}')", (client_id,))
        for rp in ["local_rp", RP]:
            db.execute("INSERT INTO oauth_consent VALUES (%s,%s,'[\"openid\"]',%s)", (person_id, client_id, rp))
        grants = {}
        for rp, machine in [("local_rp", False), (RP, False), ("local_rp", True)]:
            grants[(rp, machine)] = uuid4()
            db.execute(
                "INSERT INTO oauth_grant(id,client_id,principal_kind,principal_hash,requested_scopes,issued_scopes,expires_at,client_credentials,rp_client_id,subject) "
                "VALUES (%s,%s,'session','s','[]','[]',now()+interval '1 hour',%s,%s,'sub')",
                (grants[(rp, machine)], client_id, machine, rp),
            )
        db.execute("INSERT INTO oauth_pending(token_hash,client_id,session_hash,request,expires_at,login) VALUES ('login-flow',%s,'','r',now()+interval '5 minutes',true)", (client_id,))
        db.execute("INSERT INTO oauth_pending(token_hash,client_id,session_hash,request,expires_at) VALUES ('consent-flow',%s,'s','r',now()+interval '5 minutes')", (client_id,))
        db.execute(Path("/tests/migrations/0006_oauth_federated_consent_and_pruning.sql").read_text())
        assert db.execute("SELECT protocol_client_id FROM oauth_consent").fetchall() == [("local_rp",)]
        revoked = dict(db.execute("SELECT id,revoked FROM oauth_grant").fetchall())
        assert revoked == {grants[("local_rp", False)]: False, grants[(RP, False)]: True, grants[("local_rp", True)]: False}
        assert db.execute("SELECT token_hash,consent_scopes FROM oauth_pending").fetchall() == [("login-flow", None)]
