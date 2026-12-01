# ADR 0010: Directory-owned OpenID Connect

Status: accepted.

DGP uses grindvakt 0.13, the same protocol engine as Tunnelbana, directly inside
its Actix application. A provider is constructed from a registration snapshot
while the directory graph lock is held. The protocol engine owns validation,
PKCE, JWT signatures, typed JWE artifacts and client authentication. DGP owns
identity, consent, live scope authorization, key lifecycle and durable replay
protection. Dynamic registration and implicit grants are not exposed.

## Authority and state

Only a live elevated `idm_oauth2_admins` principal can change applications,
secrets or keys. Each application has an immutable issuer name, separate ES256
signing key and AES-256-GCM sealing secret. Private material is encrypted under
the instance secret with a key/application-specific purpose. Exact redirect
matching is mandatory. Public registrations always require S256 and consent.
RS256 and disabling confidential-client PKCE are explicit compatibility options.

A logged-in person grants exactly the requested scopes. Membership in an
application scope-map group must authorize every requested scope. Supplemental
maps add information only. Custom claims cannot overwrite protocol or standard
identity claims. The application launcher uses this same scope predicate.

Login tickets are five-minute random capabilities bound to an HttpOnly cookie.
Fresh login is checked against the ticket's server timestamp. Consent tickets
are five-minute capabilities bound to the exact person session, and requests
are encrypted in PostgreSQL. Approval revalidates the registration, person,
policy and graph before issuing a code. Pending requests never authorize a
browser-supplied replacement request. `prompt=none` returns a protocol error
instead of displaying an interaction. Existing consent matches an exact scope
set; scope changes require a new decision.

Every code, access token and refresh token has a hashed persistent artifact
record attached to a grant. The grant retains the original directory credential
reference and its original scope ceiling. Every exchange, refresh, UserInfo and
introspection rechecks that credential and current policy/group membership.
Removing access, expiring/deleting the account, revoking the source session or
credential, and advancing the domain session epoch therefore retire derived
authority immediately. Access artifacts have their own scope ceiling so a
narrowed refresh cannot regain claims at UserInfo. Claims are rebuilt on refresh.
Authorization codes whose approved claims changed require fresh authorization.

Graph changes, grant use, consent, key operations and revocation serialize under
the same database transaction lock. Code/refresh artifacts are single-use in
PostgreSQL. The protocol engine also has a PostgreSQL uniqueness-backed replay
store sharing the issuance transaction and connection. A failed operation rolls
back both reservations and artifacts. Sharing the connection avoids pool
exhaustion when concurrent writers wait on the directory lock. No process-local
replay store is used. Revoking any access
or refresh artifact retires the whole family, even if it was already rotated.

## Key and browser behavior

Rotation activates a new primary signing/sealing key at the scheduled timestamp;
retained keys only decrypt or verify existing artifacts. Revocation of either
half rejects artifacts issued under that key bundle. A revoked newest key does
not silently reactivate an older signer. Operators must rotate to restore
issuance. Public JWKS includes active and retained, unrevoked public keys only.

The portal uses white pages with application names and requested scope lists.
Session cookies use SameSite=Lax for top-level authorization navigation; login
and OAuth flow cookies remain Strict. Unsafe cookie requests also enforce the
configured Origin. No tokens or flow capabilities are stored in localStorage.

## Verification

Container acceptance tests use real PostgreSQL and HTTPS, independent Python
cryptography verification of ES256 ID tokens, and a Chromium sign-in/consent
flow. Rejections cover redirect substitution, duplicate parameters, missing or
incorrect PKCE, cross-client replay, consumed codes/refresh tokens, foreign
consent, public-client secret/consent bypasses, narrowed scope expansion,
post-issuance group/session revocation, key rotation/revocation and token-family
revocation. CLI tests exercise the operator path through the same HTTP boundary.
