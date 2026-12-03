OAuth 2.0 and OpenID Connect
============================

DGP acts as an authorization server and OpenID Provider for registered clients.
Each application has its own issuer and keys. Device authorization and a standalone
registration tester are available. Explicit inbound provider trust also lets an
existing person authenticate through an external OpenID Provider.

Register an application
-----------------------

An elevated member of ``idm_oauth2_admins`` can create a confidential or public
client::

    dgpctl system oauth2 create reports 'Reports' https://reports.example.com
    dgpctl system oauth2 add-redirect-url reports https://reports.example.com/callback
    dgpctl system oauth2 update-scope-map reports report_users openid profile email
    dgpctl system oauth2 get reports
    dgpctl system oauth2 show-basic-secret reports

Use ``create-public`` for a client unable to protect a secret. Client name and
public/confidential type are immutable. Registration reads return configuration
and public key metadata, never client secrets or private keys. Secret retrieval
and rotation require a current write window.

Redirect matching is exact. HTTPS is required except explicitly enabled HTTP
loopback redirects for public clients. Public clients must use consent and S256
PKCE; these protections cannot be disabled for them. The CLI exposes deliberately
named compatibility commands for confidential clients; inspect their consequences
before changing defaults.

Discovery and endpoints
-----------------------

For client ``reports`` on ``https://identity.example.com``:

.. list-table::
   :header-rows: 1

   * - Purpose
     - Path
   * - Issuer
     - ``/oauth2/openid/reports``
   * - OpenID discovery
     - ``/oauth2/openid/reports/.well-known/openid-configuration``
   * - OAuth server metadata
     - ``/oauth2/openid/reports/.well-known/oauth-authorization-server``
   * - Public JWKS
     - ``/oauth2/openid/reports/public_key.jwk``
   * - UserInfo
     - ``/oauth2/openid/reports/userinfo``
   * - Browser authorization
     - ``/ui/oauth2``
   * - Token endpoint
     - ``/oauth2/token``
   * - Introspection / revocation
     - ``/oauth2/token/introspect`` / ``/oauth2/token/revoke``

Configure the application from its exact discovery URL; do not share another
client's issuer or keys. UserInfo accepts the access bearer. Introspection and
revocation use the owning confidential client's Basic authentication.

OpenID Federation OP
---------------------

An application can publish its isolated issuer as an OpenID Federation entity.
Add a ``federation`` object to its OAuth configuration. Explicit, administrator-
managed RP registration remains the default; merely enabling federation never
allows an unknown RP to start a login::

   {
     "display_name": "Federation OP",
     "redirect_uris": ["https://registered-rp.example/callback"],
     "scope_map": {"GROUP_UUID": ["openid", "profile"]},
     "federation": {
       "authority_hints": ["https://ta.example"],
       "organization_name": "Example organization",
       "organization_uri": "https://example.org"
     }
   }

The signed entity configuration is at
``/oauth2/openid/CLIENT/.well-known/openid-federation``. It uses the
application's current signing key, publishes its unrevoked public signing keys,
and advertises ``client_registration_types_supported: ["explicit"]``. The
federation token endpoint is ``/oauth2/openid/CLIENT/token``. Existing explicit
clients continue to use their assigned client ID and HTTP Basic secret.

Automatic registration is a separate administrator decision. Enable it only
with at least one pinned trust anchor::

   {
     "automatic_registration": true,
     "authority_hints": ["https://ta.example"],
     "trust_anchors": [{
       "entity_id": "https://ta.example",
       "keys": [{"kty": "EC", "crv": "P-256", "x": "...", "y": "...", "kid": "ta-1"}]
     }],
     "entity_configuration_lifetime": 86400,
     "rp_cache_ttl": 3600,
     "request_object_max_age": 300
   }

Unknown RP entity IDs are then resolved through the trust anchor's signed
resolve response. DGP accepts only ``openid_relying_party`` metadata declaring
automatic registration, HTTPS redirects, authorization code, and
``private_key_jwt``. Inline, signed, or issuer-bound remote JWKS representations
are supported by the shared Grindvakt implementation. Cached registrations are
bound to the application revision and expire at the earlier of ``rp_cache_ttl``
or the signed trust-chain deadline. Editing the application deletes its cache.
Explicit ID token signing requirements must match the OP's signing algorithm
(``ES256``, or ``RS256`` with ``legacy_crypto``). Signed or encrypted UserInfo
settings are rejected until the endpoint supports them; cached registrations
are checked too. Federated UserInfo requires an unexpired, current registration.

A trust anchor vouches for an RP's protocol metadata, not for the release of
directory data. Automatically registered RPs therefore always require the
person's consent, even when the template sets ``consent_required`` to false;
that setting only covers the template's own explicit registration. The consent
screen names the RP by the ``client_name`` from its signed metadata and shows its
entity ID prominently, with a notice that the RP is not registered in the
directory. It never shows the template's display name as the RP's name. An
approval is bound to the exact RP and scope set. ``prompt=none`` without a
recorded approval returns ``consent_required``. Federated RPs must also use S256
PKCE, whatever the template's ``pkce_required`` setting. They can only use the
authorization-code and refresh-token grants. Client credentials, token exchange
and device grants return ``unauthorized_client``.

Trust-chain resolution happens before any client is authenticated, so each
application process bounds it. Each peer (IPv6 peers grouped by /64) may cause 120
uncached resolutions a minute, and the process 600. At most eight resolutions run
at once, and each has a 20-second limit across all its remote fetches. Callers
over a limit receive HTTP 429 ``temporarily_unavailable``. A failed resolution
is remembered for 60 seconds for that application revision and entity ID, so
repeating it does not contact the trust anchor again. Successful resolutions
are cached in PostgreSQL as described above. These limits are per replica.

DGP does not itself evaluate trust-chain ``constraints``, ``metadata_policy`` or
trust marks. It relies on the pinned trust anchor's resolve endpoint, which
must apply them before signing the resolve response. Choose a trust anchor
whose resolver enforces the policy you need. DGP cannot yet require specific
trust marks of an RP.

Signed request objects require the RP issuer, this OP as audience, ``iat``,
``exp``, and a single-use ``jti`` or nonce. Conflicting signed and outer values
are rejected, and a registered ``request_object_signing_alg`` constrains the
accepted signature algorithm. Client assertions are verified against the resolved RP keys and
their ``jti`` values are atomically consumed in the shared Valkey replay store.
A client assertion's ``aud`` must be exactly the federation token endpoint. The
issuer is not accepted, so a request object cannot double as a client assertion.
Assertions explicitly typed for another purpose, such as
``oauth-authz-req+jwt``, are rejected.
Pairwise RPs must register one
redirect sector or a valid ``sector_identifier_uri`` containing every redirect;
DGP derives an opaque subject from the OP, sector, and person.

Valkey also arbitrates authorization-code and refresh-token replay across all
application replicas. For refresh tokens DGP marks the digest of the token the
client presented, in addition to the durable ``consumed`` flag that PostgreSQL
checks under the directory lock. Markers use protocol-derived expirations and contain only
keyed token digests, never tokens or claims. If Valkey is unavailable, issuance
fails closed and ``/status`` reports unavailable; durable grants remain in
PostgreSQL and a failed replay write does not consume their artifacts. Configure
Valkey with persistent AOF and ``appendfsync always`` so acknowledged markers
survive an unclean restart. Request-object markers expire at the earlier of
``exp`` and ``iat`` plus the maximum configurable request-object age (currently
3,600 seconds), including clock-skew leeway and fractional-second rounding. This
prevents a later increase to ``request_object_max_age`` from reopening a
consumed request.

Upgrading from the pre-federation schema applies migration 0002. It revokes
existing grants, clears pending flows and consent, and requires fresh
authorization because legacy grants lack the original RP subject binding.
Migration 0003 clears cached RP registrations that did not retain signed
response requirements; the next authorization must resolve their trust again.
It also cancels incompatible future signing-key rotations left by older crypto
mode changes. If one already became primary, protocol issuance fails closed.
Migration 0006 discards stored approvals for automatically registered RPs and
revokes their existing grants. Those approvals were given on a screen that
showed the template's name, or were never asked for, so the next authorization
asks the person again. Pending consent prompts are cleared too.

Remote federation fetches (trust anchors, RP ``jwks_uri``, ``signed_jwks_uri``
and ``sector_identifier_uri``, and inbound provider metadata) only connect to
publicly routable addresses. The check runs after DNS resolution, on the
addresses actually used, so loopback, private, link-local (including cloud
metadata), shared, documentation, multicast and similar ranges are refused.
URLs with such IP literals are refused too. A deployment whose trust anchors or
upstream providers are on a private network must set
``DGP_OUTBOUND_ALLOW_PRIVATE_NETWORKS=true``. If an egress proxy is configured
with ``HTTPS_PROXY``, the proxy resolves destinations and must enforce the same
policy itself.

``ca_pem`` may extend normal Web PKI trust for a private federation. It is public
CA material, limited to 64 KiB, and must not contain private keys. Trust-anchor
keys remain the authority for federation decisions; TLS alone never registers an
RP. A private CA does not lift the public-address requirement described above.

Authorization code flow
-----------------------

Use a standard authorization-code request with state, nonce and S256 PKCE. The
portal requests login or consent as needed. The consent screen lists every scope
that will be issued, including scopes added by ``supplemental_scope_map``, and
the approval covers exactly that set. If the set changes, the person is asked
again. Internal login/consent tickets last
five minutes and are single-use; login resume is bound to the originating browser,
while consent is bound to the exact named session. Decline returns
``access_denied`` to the registered redirect URI.

The form-encoded token endpoint consumes the authorization code. Confidential
clients authenticate using HTTP Basic; public clients send ``client_id`` and the
PKCE verifier. Codes, access tokens and ID tokens last at most five minutes and
are shortened by nearer account/session deadlines. Refresh tokens rotate on every
use and never outlive their source directory session or configured refresh lifetime.
Concurrent/replayed refresh cannot create multiple valid successors. Presenting
an already-used refresh token is treated as theft: DGP revokes the whole grant,
including the newest refresh token and its access tokens, and the client must
start a new authorization. Only the client the grant was issued to can trigger
this. A refresh request that is rejected, for example for asking for a wider scope,
does not use up the token.

Each peer (IPv6 peers grouped by /64) may start 600 authorization requests a
minute. Further requests receive HTTP 429 ``temporarily_unavailable``. There
is no global limit, so one client cannot block everyone else's sign-in. Expired
pending flows, codes, tokens and grants are deleted automatically (at most once
a minute per process, an hour after expiry). ``dgp database prune`` does the
same on demand.

Scope and claim maps
--------------------

``scope_map`` maps group UUIDs to allowed scopes. ``supplemental_scope_map`` adds
configured scopes for current groups. ``claim_map`` maps a claim name to a join
mode (array, CSV or space-separated) and group-to-value mappings. Membership is
live and transitive.

Use ``update-scope-map``, ``update-sup-scope-map``, ``update-claim-map`` and their
delete counterparts to maintain these maps. ``update-claim-map-join`` selects
``array``, ``csv`` or ``ssv``. Normal identity claims expose attributes DGP stores;
``email_verified`` remains false without durable per-address verification evidence.
The application launch list also follows current group authorization.

Revocation and key management
-----------------------------

Application deletion, credential/session revocation, source-token revocation and
membership changes affect subsequent protocol use immediately. Revoking a token
retires its grant family. Revocation only affects tokens issued to the
authenticating client (RFC 7009 section 2.1). Unknown or foreign tokens produce inactive/no-op results
without exposing another client's ownership.

Rotate confidential secrets with ``reset-basic-secret``. Use
``rotate-cryptographic-keys CLIENT [ACTIVATION_TIME]`` to prepare keys and
``revoke-cryptographic-key CLIENT KEY_ID`` to revoke a signing/encryption key.
The identifiers distinguish ``UUID:sig`` and ``UUID:enc``. Plan consumer JWKS
refresh and active-token expectations before retiring keys. Changing
``legacy_crypto`` cancels scheduled rotations that use the previous signing
algorithm, so they cannot later become primary.

Service token exchange
----------------------

The token endpoint also accepts a normal live service API token with
``grant_type=urn:ietf:params:oauth:grant-type:token-exchange``. Supply
``client_id``, ``subject_token``, the access-token subject type, ``audience`` equal
to the client ID, and explicit scopes. Do not send Basic authentication or a
client secret for this grant. Optional ``resource`` must exactly match the
application issuer or HTTPS landing URL. Actor tokens and non-access requested
token types are unsupported.

A confidential client can instead be bound to a normal service token::

    dgpctl system oauth2 set-service-binding reports /private/service-token
    dgpctl system oauth2 get-service-binding reports
    dgpctl system oauth2 remove-service-binding reports

Binding requires elevated OAuth administration and a valid source token. Public
clients cannot be bound. A bound client uses Basic authentication and
``grant_type=client_credentials`` with explicit scopes. This returns only an
access token: no ``openid``, ID token or refresh token. Unbinding immediately
invalidates that grant's tokens. Every use remains bounded by source-token and
current service authority.

Device authorization (preview)
------------------------------

Enable a registration explicitly::

   dgpctl system oauth2 device-flow-enable mydevice

Declarative OAuth assertions also accept ``config.device_flow``; ``null`` resets
it to the disabled default. Existing clients keep this disabled. Discovery
advertises the endpoint only when
enabled. Send a form POST to ``/oauth2/device_authorization`` with ``client_id`` and
``scope``; confidential clients also send current HTTP Basic credentials. The
response supplies a private ``device_code``, a displayable ``user_code``,
``verification_uri``, ``verification_uri_complete``, ``expires_in`` and ``interval``.

Display the code and verification URL on the initiating device. The user signs in
at ``/ui/device``, reviews the named client, code and scopes, then explicitly
approves or denies. A complete URL only prefills the form. Users should approve
only sign-ins they initiated. The white confirmation page uses an ordinary human
session; administrative credentials cannot approve on the user's behalf.

Poll ``/oauth2/token`` with grant type
``urn:ietf:params:oauth:grant-type:device_code``, ``client_id`` and ``device_code``.
Authenticate the client in the same way as at issuance. Wait at least the returned
interval (initially five seconds). Continue after ``authorization_pending``;
increase every later interval by five seconds after ``slow_down``. Stop after
``access_denied``, ``expired_token`` or ``invalid_grant``. Codes expire in five
minutes and can issue tokens only once.

Approval does not freeze account authority. Current session validity, credential
policy and groups are checked again at token issuance and use. Tokens inherit the
approval scope ceiling and the session/account expiry. Registration changes
invalidate unfinished requests. Disabling the feature stops pending requests;
normal grant/session revocation retires tokens already issued.

Issuance and code review have persistent per-minute global, client/account and
socket-peer limits. See the HTTP API documentation for exact limits. Failed code
lookups consume the review budget; proxy forwarding headers do not bypass it.

Test a client registration
--------------------------

The bundled ``dgp-oidc-test`` starts a small HTTPS callback server and performs one
complete authorization-code exchange. It uses no DGP database or administrator
credential. It works with a DGP client registration or another compatible OpenID
Provider. Copy ``config/oidc-test.toml.example`` and configure::

   issuer = "https://identity.example.com/oauth2/openid/tester"
   client_id = "tester"
   redirect_uri = "https://localhost:9443/callback"
   tls_certificate = "/private/localhost.crt"
   tls_private_key = "/private/localhost.key"
   client_secret_file = "/private/client-secret"
   ca_path = "/private/ca.crt"
   scope = "openid profile"
   timeout_seconds = 300

Register that exact redirect URI and permit the requested scopes for the test
user. Omit ``client_secret_file`` for a public client. The private key and secret
must be regular files with no group/other permission bits (for example mode
``0600``). File paths are resolved relative to the process working directory.
The callback certificate must cover the redirect hostname and be trusted by the
browser. ``ca_path`` extends the tester's trust for outbound provider HTTPS; it
does not install browser trust.

Run the installed executable::

   dgp-oidc-test --config /private/tester.toml

Or use the application image, with the configuration and certificates mounted
read-only. Set ``bind = "0.0.0.0:9443"`` in the container configuration and make
the private files readable by image user 10001::

   docker run --rm -p 127.0.0.1:9443:9443 \
     -v /private/tester:/private:ro \
     dgp:dev oidc-test --config /private/tester.toml

The first JSON line contains ``authorization_url`` and ``redirect_uri``. Open
the authorization URL in the browser, sign in and approve the requested scopes.
The callback page reports success or failure on a white background. On success,
the terminal prints a second JSON object containing ``verified``, ``issuer``,
``subject``, ``client_id``, ``scope``, ``userinfo_verified`` and
``id_token_algorithm``. Exit status is zero only after successful verification.
Access, refresh and ID tokens and client secrets are never printed or saved.

The tester verifies TLS, discovery issuer, exact callback origin/path, unique
callback parameters, state, advertised authorization-response issuer, S256 PKCE,
ID-token signature, issuer, audience, nonce and time constraints. Present
``at_hash`` and ``c_hash`` values are checked. When UserInfo is advertised, its
subject must match the verified ID token. ES256 is the default accepted signature
algorithm; ``legacy_crypto = true`` selects RS256 explicitly.

The default listener is ``127.0.0.1`` on the redirect URI's port. Redirect URIs
must use HTTPS without query strings, fragments or credentials. The process
exits after one valid callback or the configured timeout (default 300 seconds,
allowed range 5--600). Unrelated callbacks do not consume the pending sign-in.
A matching callback claims it once, including a provider denial or token failure.
Outbound requests have fixed connection/read/total timeouts, never follow
redirects and reject response bodies over 1 MiB. Discovery failure usually means
an incorrect issuer, CA trust problem, unreachable endpoint or invalid metadata;
callback verification failures return a generic error without upstream secrets.

Inbound external authentication
-------------------------------

DGP can use another OpenID Provider to authenticate an explicitly enrolled local
person. It does not create accounts from remote claims or match accounts by email.
The configured provider and exact ``sub`` identify the credential. Remote groups,
roles, ``acr`` and ``amr`` never grant directory roles or local MFA assurance.
An external credential satisfies only an ``any`` credential policy; a local MFA,
passkey or attested-passkey minimum excludes it.

Register trust
~~~~~~~~~~~~~~

An elevated member of ``idm_oauth2_client_admins`` registers the provider. At that
provider, first register DGP with the exact callback
``https://identity.example.com/federation/callback``. Enable authorization code,
S256 PKCE and ES256 ID-token signing. Set ``legacy_crypto`` to true when the
provider requires RS256 instead. DGP requests the ``openid`` scope and uses
HTTP Basic client authentication for confidential registrations.

Create a JSON configuration file::

   {
     "display_name": "Company identity",
     "issuer": "https://login.example.com",
     "client_id": "dgp",
     "public": false,
     "enabled": true,
     "legacy_crypto": false
   }

Optionally include ``ca_pem`` with an additional PEM CA bundle (at most 8192
bytes). HTTPS verification is mandatory. Store the confidential client secret
in a regular file readable only by its owner, then run::

   dgpctl system federation create company provider.json --secret-file /private/secret
   dgpctl system federation list
   dgpctl system federation get company

Public registrations use ``public: true`` and omit the secret. Discovery verifies
the exact issuer and advertised protocol requirements. Metadata is pinned until
explicit rediscovery. Reads show the fixed callback, revision and ``has_secret``;
they never return the secret. At most 32 active providers are supported.

Update using the observed revision and a complete configuration::

   dgpctl system federation update company provider.json --revision 1 --rediscover
   dgpctl system federation delete company --revision 2

Omit ``--rediscover`` to retain pinned metadata; disabling trust works without
contacting the provider. Omit ``--secret-file`` to preserve the existing secret.
Issuer, client identifier and public/confidential type are immutable. Every
configuration update, including rediscovery or secret rotation, cancels unfinished
logins and revokes sessions bound to that provider. Reenabling never restores
revoked sessions. Deleted provider names remain reserved.

Enroll an existing person
~~~~~~~~~~~~~~~~~~~~~~~~~

An elevated member of ``idm_oauth2_account_admins`` separately associates the
provider's exact subject with an existing person. Obtain that subject through
trusted provider administration; it is not necessarily a username or email.
Enrollment prompts privately, or reads an owner-only regular file::

   dgpctl person credential enroll-federated alice company 'Company login'
   dgpctl person credential enroll-federated alice company 'Company login' --subject-file /private/subject

A provider/subject pair can belong to only one active credential. DGP stores a
keyed digest, not the subject itself. The target must have an ``any`` credential
policy. A high-privilege target additionally requires ``idm_people_admins``, even
when enrolling the administrator's own account. Source-controlled people require
the source to yield ``primary_password``. Ordinary credential editing can rename
or remove the credential under the existing primary-credential authority.

Members of ``idm_ui_enable_experimental_features`` who also hold the account
administrator role can enroll from the experimental person detail page. The UI
flag alone grants no permission. Provider configuration remains available through
the CLI and API.

Sign in and manage sessions
~~~~~~~~~~~~~~~~~~~~~~~~~~~

Enter the local DGP account name, choose the external credential when prompted,
and authenticate at the provider. The browser returns to the portal, admin page,
device approval, or original OAuth login flow. Initial sessions are read-only.
Step-up uses the same credential and session, requests fresh provider login, and
requires a signed fresh ``auth_time``. A provider that cannot supply this proof
cannot elevate a session. The CLI's interactive login does not perform browser
federation.

Each login is bound to an independent Secure, HttpOnly, SameSite=Lax browser
cookie, state, nonce and S256 verifier. It expires after five minutes and can be
consumed once. DGP keeps at most eight pending attempts per credential and limits
starts to 10 per credential, 60 per socket peer and 600 globally per minute.
A ``429`` response includes ``Retry-After: 60``. Starting another login replaces
the browser's ceremony cookie.

Provider requests have verified HTTPS, no redirect following, bounded response
sizes and timeouts. DGP validates signed ID tokens and matching UserInfo subjects,
then rechecks current local trust, policy, account, credential and original
step-up session before issuing a session. Provider tokens remain transient in
memory. DGP session revocation is local: signing out at the external provider does
not automatically end an already issued DGP session.
