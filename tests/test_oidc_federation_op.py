"""OpenID Federation OP acceptance with an independently signed trust chain."""

import hashlib
import json
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit
from uuid import uuid4

import pytest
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
            "iss": RP, "sub": RP, "iat": now, "exp": now + 600, "jwks": rp_jwks,
            "metadata": {"openid_relying_party": {}},
        }, "entity-statement+jwt")
        subordinate = jwt(self.anchor_key, "anchor-key", {
            "iss": ANCHOR, "sub": RP, "iat": now, "exp": now + 600,
            "jwks": rp_jwks, "metadata": {"openid_relying_party": {}},
        }, "entity-statement+jwt")
        metadata = {"openid_relying_party": {
            "client_registration_types": ["automatic"],
            "redirect_uris": [REDIRECT], "response_types": ["code"],
            "grant_types": ["authorization_code", "refresh_token"],
            "token_endpoint_auth_method": "private_key_jwt", "subject_type": "pairwise",
            "scope": "openid profile", "client_name": "Federated test RP", "jwks": rp_jwks,
        }}
        resolved = jwt(self.anchor_key, "anchor-key", {
            "iss": ANCHOR, "sub": RP, "iat": now, "exp": now + 300,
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
                    if query.get("sub") != [RP] or query.get("trust_anchor") != [ANCHOR]:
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


def create_op(api, group, federation):
    name = "fedop_" + uuid4().hex
    response = api.post("/api/v1/system/oauth2", data={"name": name, "config": {
        "display_name": "Federation OP", "redirect_uris": [REDIRECT],
        "scope_map": {group["uuid"]: ["openid", "profile"]}, "federation": federation,
    }})
    assert response.status == 201, response.text()
    result = response.json()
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


def test_federation_op_defaults_to_explicit_registration(api, anonymous, person, base_url):
    group = create_group(api)
    replace_members(api, group, [person["uuid"]])
    app = create_op(api, group, {})
    statement = anonymous.get(
        f"/oauth2/openid/{app['name']}/.well-known/openid-federation"
    )
    assert statement.status == 200
    assert statement.headers["content-type"].startswith("application/entity-statement+jwt")
    keys = anonymous.get(f"/oauth2/openid/{app['name']}/public_key.jwk").json()["keys"]
    header = json.loads(unb64(statement.text().split(".")[0]))
    key = next(value for value in keys if value["kid"] == header["kid"])
    public = ec.EllipticCurvePublicNumbers(
        int.from_bytes(unb64(key["x"]), "big"), int.from_bytes(unb64(key["y"]), "big"),
        ec.SECP256R1(),
    ).public_key()
    head, body, signature = statement.text().split(".")
    raw = unb64(signature)
    public.verify(encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big")),
                  (head + "." + body).encode(), ec.ECDSA(hashes.SHA256()))
    claims = json.loads(unb64(body))
    assert claims["iss"] == claims["sub"] == base_url + "/oauth2/openid/" + app["name"]
    assert claims["metadata"]["openid_provider"]["client_registration_types_supported"] == ["explicit"]
    response = anonymous.get("/oauth2/authorise", params={
        "op": app["name"], "client_id": RP, "redirect_uri": REDIRECT,
        "response_type": "code", "scope": "openid", "state": uuid4().hex,
    })
    assert response.status == 400


def test_automatic_registration_request_object_cache_and_private_key_jwt(
    api, anonymous, person, base_url, authority, db
):
    group = create_group(api)
    replace_members(api, group, [person["uuid"]])
    app = create_op(api, group, {
        "automatic_registration": True, "authority_hints": [ANCHOR],
        "trust_anchors": [{"entity_id": ANCHOR, "keys": [public_jwk(authority.anchor_key, "anchor-key")]}],
        "ca_pem": Path("/run/dgp/ca.crt").read_text(), "rp_cache_ttl": 600,
    })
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
    request_object = jwt(authority.rp_key, "rp-key", {
        "iss": RP, "aud": base_url + "/oauth2/openid/" + app["name"],
        "iat": now, "exp": now + 120, "jti": uuid4().hex, **params,
    }, "oauth-authz-req+jwt")
    response = anonymous.get("/oauth2/authorise", params={"op": app["name"], **params, "request": request_object})
    assert response.status == 200, response.text()
    pending = response.json()
    assert pending["consent_required"]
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
    id_token = tokens.json()["id_token"]
    id_header = json.loads(unb64(id_token.split(".")[0]))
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
    current = api.get("/api/v1/system/oauth2/" + app["name"]).json()
    updated = api.put("/api/v1/system/oauth2/" + app["name"], data={
        "revision": current["revision"], "config": current["config"],
    })
    assert updated.status == 200
    assert db.execute("SELECT count(*) FROM oauth_federation_client WHERE oauth_client_id=%s", (app["uuid"],)).fetchone()[0] == 0
