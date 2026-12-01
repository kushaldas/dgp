# ADR 0038: Explicit inbound trust with live local session authority

Status: Accepted

## Context

Inbound OpenID authentication crosses two independent authorities. A remote
provider proves one registered subject; DGP alone owns account enrollment, roles,
credential policy and session lifetime. Provider requests can outlive local trust
changes and cannot hold the directory transaction open.

## Decision

Separate trust configuration (`idm_oauth2_client_admins`) from subject enrollment
(`idm_oauth2_account_admins`). Require explicit existing-person enrollment, exact
provider/subject uniqueness, protected-target people authority, and source-owned
primary credential guards. Store a keyed subject digest and purpose-bound encrypted
client secrets. Never auto-create or email-link people or import remote roles or
MFA assurance. External credentials satisfy only policy Any.

Use the existing grindvakt RP and shared bounded HTTPS transport. Pin verified
metadata until explicit rediscovery. Require code, S256 and one configured signing
algorithm (ES256 or explicit legacy RS256). Each ceremony has independent browser
proof, state, nonce and verifier; encrypted state records expire in five minutes.
Consume under the graph lock before outbound token/JWKS/UserInfo calls. Reacquire
the lock afterwards, revalidate token time and local provider revision, person,
credential, policy and original step-up session before ordinary session issuance.
No network call holds the directory lock. Concurrent callbacks have one winner;
failed remote exchanges require a new ceremony.

Initial sessions are read-only. Same-credential step-up requests prompt=login and
max_age=0 and requires signed auth_time no earlier than ceremony creation (five
seconds tolerance). Configuration updates cancel ceremonies and revoke bound local
sessions, so disabling/re-enabling trust cannot resurrect authority. Local session
checks continue to enforce current provider availability and credential policy.

Keep eight pending ceremonies per credential. Persist per-minute start counters:
10 per credential, 60 per real socket peer and 600 globally. Use wall-clock SQL
rather than transaction-start time after lock contention. Redirect only to fixed
local destinations; existing browser-bound OAuth resume prevents downstream
prompt=login loops. Return only cookies and 303, never upstream or local bearer
material in callback JSON. Provider tokens are transient. External logout is not
continuous local session revocation.

## Validation

Container acceptance uses an independent TLS OpenID Provider with real signed
claims, private CA verification, browser cookies, actual Chromium redirects and
PostgreSQL state. Tests cover invalid proofs, issuer/subject isolation, one-use
callbacks, policy/credential/provider/session changes during a held token exchange,
fresh step-up, encrypted storage, rate limits, source ownership, separated roles,
CLI input privacy and the experimental enrollment UI. Existing standalone tester,
Rust checks, native host clients and restart/outage checks remain in the harness.

## Consequences

Providers must implement the required protocol protections. Browser federation is
not a CLI password flow. Operators maintain stable subjects and explicit trust;
remote logout alone does not end a DGP session. Strict local MFA policy requires a
local credential that meets it. No deferred replication or backup work is implied.
