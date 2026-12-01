OAuth 2.0 and OpenID Connect
============================

DGP acts as an authorization server and OpenID Provider for registered clients.
Each application has its own issuer and keys. Device authorization and a standalone
registration tester are available. Inbound federation is not yet implemented.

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

Authorization code flow
-----------------------

Use a standard authorization-code request with state, nonce and S256 PKCE. The
portal requests login or consent as needed. Internal login/consent tickets last
five minutes and are single-use; login resume is bound to the originating browser,
while consent is bound to the exact named session. Decline returns
``access_denied`` to the registered redirect URI.

The form-encoded token endpoint consumes the authorization code. Confidential
clients authenticate using HTTP Basic; public clients send ``client_id`` and the
PKCE verifier. Codes, access tokens and ID tokens last at most five minutes and
are shortened by nearer account/session deadlines. Refresh tokens rotate on every
use and never outlive their source directory session or configured refresh lifetime.
Concurrent/replayed refresh cannot create multiple valid successors.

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
retires its grant family. Unknown or foreign tokens produce inactive/no-op results
without exposing another client's ownership.

Rotate confidential secrets with ``reset-basic-secret``. Use
``rotate-cryptographic-keys CLIENT [ACTIVATION_TIME]`` to prepare keys and
``revoke-cryptographic-key CLIENT KEY_ID`` to revoke a signing/encryption key.
The identifiers distinguish ``UUID:sig`` and ``UUID:enc``. Plan consumer JWKS
refresh and active-token expectations before retiring keys.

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
