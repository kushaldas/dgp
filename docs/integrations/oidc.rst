OAuth 2.0 and OpenID Connect
============================

DGP acts as an authorization server and OpenID Provider for registered clients.
Each application has its own issuer and keys. Inbound federation, device-code
preview and the OAuth tester are not yet implemented.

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
