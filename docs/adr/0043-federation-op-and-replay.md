# ADR 0043: OpenID Federation OP and shared replay arbitration

Status: Accepted

## Context

DGP already owns one isolated OpenID Provider issuer, signing-key set, scope map,
and policy template per OAuth application. OpenID Federation adds a second path
by which a relying party can become known: an administrator may allow a remote
entity statement, resolved to a pinned trust anchor, to supply RP protocol
metadata. That remote trust decision must never grant directory membership,
claims, scopes, or administrative authority.

Request objects, private-key client assertions, authorization codes, and refresh
tokens are one-time values. Process-local memory cannot arbitrate concurrent use
across application containers, while a PostgreSQL replay table creates durable
row churn for state whose lifetime is only the protocol acceptance window.

## Decision

Treat the existing OAuth application as the OP entity and local issuance-policy
template. Manual, administrator-managed registration remains the default.
Automatic registration is enabled only by `federation.automatic_registration`
and requires at least one explicitly configured HTTPS trust anchor and public
JWK set. DGP publishes a signed entity configuration from the application's
current signing key and uses named authorization and token endpoints beneath its
issuer.

The trust anchor is the sole authority for automatic RP protocol metadata. DGP
accepts only the `openid_relying_party` role, automatic registration, HTTPS
redirects, authorization code, and `private_key_jwt`. It bounds remote documents,
keys, redirects, request age, and cache lifetime. The directory remains the sole
authority for scopes, claims, account status, membership, consent, session policy,
and signing keys. RP-requested scopes are intersected with the local template.

Resolve federation metadata over bounded, verified HTTPS before taking the
directory graph lock. Cache the verified result in PostgreSQL only until the
earlier of its signed expiry and the configured cache TTL, and bind it to the
OAuth application revision. Re-read that exact revision under the graph lock.
Application edits delete cached registrations, so a response resolved under an
old policy cannot authorize a new flow.

Require signed request objects for automatically registered RPs. Bind issuer,
audience, client ID, redirect values, expiry, and a non-empty `jti` or nonce.
Verify `private_key_jwt` against the resolved RP keys and exact named token
endpoint. Pairwise subjects are a domain-separated HMAC over OP issuer, RP
sector, and local person UUID; no RP receives the directory UUID as its pairwise
subject.

Use Valkey as the shared replay authority for request identifiers, client
assertions, authorization codes, and refresh tokens. Each application container
uses the same namespace and atomic `SET key 1 NX EX ttl`; values are keyed
digests and every key expires after the protocol acceptance window, including
clock-skew leeway and fractional-second rounding. A duplicate loses the
atomic race. Store errors fail closed and make `/status` unavailable. PostgreSQL
continues to own grants and artifact lifecycle, but has no replay-marker table.

Compose runs Valkey only on the private network, with an AOF-backed volume and
`appendfsync always`. Each acknowledged replay write is synchronously persisted
so an unclean restart cannot reopen its acceptance window. This adds write
latency. A marker can be accepted before the surrounding SQL transaction commits; a later SQL failure may therefore require the client to
start a new protocol ceremony. The reverse outcome is forbidden: DGP never
issues after a failed replay-store operation.

## Authority and ordering

Administrators alone choose the OP template, trust anchors, and whether automatic
registration exists. A pinned trust anchor signs the RP metadata. The RP proves
request and client-assertion possession with its registered key. Valkey only
arbitrates first use and cannot create registrations or grants. PostgreSQL and
the graph lock arbitrate local account, scope, consent, and artifact state.

Network resolution and sector-document retrieval never hold the graph lock.
Competing uses serialize first in Valkey and then against durable artifact state;
only one can issue. An application revision racing resolution invalidates the
staged cache on re-read. Valkey outage, malformed metadata, expired trust, replay,
or a missing cache all reject without widening local authority.

## Rejected alternatives

Process-local replay maps do not protect multi-container deployments. PostgreSQL
replay rows make short-lived protocol traffic durable and couple replay pressure
to directory transactions. Enabling automatic registration by default would
delegate RP admission without an administrator decision. Trusting HTTPS alone,
remote scopes, or remote subject identifiers would give the wrong authority
control over local issuance.

## Rollout and validation

Provision and health-check Valkey before starting any application container,
then roll the same release image to every web service and worker that embeds the
application. Preserve the Valkey replay volume or equivalent managed-service
persistence during ordinary restarts. Mixed deployments using PostgreSQL and
Valkey replay arbitration are not supported.

Rust tests cover configuration defaults, unsafe trust inputs, pairwise subject
separation, and replay-store URL validation. Container acceptance uses an
independent TLS trust anchor and RP to verify entity statements, manual-default
rejection, automatic resolution, request-object replay, private-key client
authentication, cache/revision invalidation, and independent ID-token signatures.
An explicit Valkey outage test proves readiness and token issuance fail closed,
then redeems the same durable authorization code after recovery to prove the
failed attempt left no SQL side effect. Existing OAuth, device, and service-grant
regressions remain mandatory.

## Amendment: federated consent, admission and refresh replay (2026-12-03)

A security review found that the implementation diverged from this record in
places and that unauthenticated resolution was unbounded. The decision is
amended as follows.

- **Consent.** The directory is the sole authority for consent, so an
  automatically registered RP always requires the person's approval. The
  template's `consent_required=false` applies only to its explicit registration.
  The consent screen names the RP by its signed `client_name` and entity ID,
  never by the template's display name, and the approval covers the full issued
  scope union, including supplemental scopes. Migration 0006 discards earlier
  federated approvals and revokes federated grants.
- **Client binding.** Federated codes always require S256 PKCE. A
  `private_key_jwt` assertion's audience must be exactly the named token
  endpoint (not the issuer), so a request object cannot double as an assertion.
  Federated RPs cannot use client-credentials, token-exchange or device grants.
- **Resolution admission.** Resolution runs before client authentication, so
  each process limits uncached resolutions per peer (IPv6 by /64) and overall,
  caps concurrent resolutions, puts a total deadline on the remote fetches,
  and remembers failures for a short time per template revision and entity. The
  limits are in process memory: they protect that process's workers and
  connections and must not write state for rejected requests. Remote fetches
  only reach publicly routable addresses, checked after DNS resolution, unless
  `DGP_OUTBOUND_ALLOW_PRIVATE_NETWORKS` is set.
- **Refresh replay.** The token handler re-seals a refresh token with current
  claims before Grindvakt exchanges it, so Grindvakt's replay marker only
  covered the re-sealed copy. DGP now also consumes the digest of the presented
  refresh token in Valkey after a successful exchange and before the durable
  commit, as this record requires. PostgreSQL's `consumed` flag, checked under
  the graph lock, stays the durable arbiter. A second presentation of a
  consumed refresh token by the grant's own RP revokes the whole grant.
- **Lock ordering.** Client authentication and cheap request validation happen
  before the graph lock. Registrations are re-read and the client authenticated
  again under the lock before anything is issued. Read-only UserInfo and
  introspection take the lock in shared mode.

Trust-chain `constraints`, `metadata_policy` and trust marks are still
evaluated only by the trust anchor's resolver, which must apply them before
signing its resolve response. Requiring specific trust marks locally needs
resolver output that Grindvakt does not yet expose.

## Consequences

Valkey is now a required security dependency for serving DGP. Operators must
monitor it, preserve unexpired keys through routine restarts, protect any URL
credentials, and size memory for bounded TTL traffic. Replay state expires
automatically and no longer adds PostgreSQL rows. A replay-store success followed
by another failure can sacrifice availability for that one ceremony, but cannot
cause duplicate issuance.
