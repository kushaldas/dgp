# ADR 0005: Staged credentials and live session authority

Status: Accepted

## Context

The directory now needs real named principals before exposing delegation or any
identity-provider integration. Authentication must not turn a client-supplied
account name, group claim or credential class into authority.

## Decision

Use WebAuthn-rs for user-verified passkeys, Argon2id for passwords, and totp-rs for
RFC 6238 verification. Password authentication is a two-step server-held exchange:
consume a fresh TOTP step or a single-use recovery code, then check the password.
Failed attempts consume the challenge and impose only a fixed two-second
credential-local delay. A replica-shared PostgreSQL limiter independently bounds
one-minute global, peer and peer-plus-account attempt buckets across browser login,
Unix-password authentication and LDAP password bind. Bucket identifiers are keyed
digests; raw network addresses and account names are not retained. The fixed
ceilings are 5,000 global, 1,000 per peer and 20 per peer/account per minute, so a
shared gateway does not inherit the narrow victim-account budget. This keeps a
caller from escalating a named victim credential into a renewable long-term lock.
Password strength uses zxcvbn with account-specific inputs and a mandatory length
floor. Expensive hashing runs on blocking workers with fixed Argon2id parameters.

Enrollment starts with a bounded invitation or an elevated authenticated session.
The edit capability travels in a header, never a request URL. New credentials and
removals are staged, reviewed and atomically committed; cancelling makes no live
changes. Invitations are consumed at commit. Named issuers and authenticated edit
sessions are checked again at every step. WebAuthn challenge state stays exclusively
in PostgreSQL; enabling its serialization feature does not authorize exporting it.

TOTP secrets and password hashes are encrypted with AES-256-GCM and purpose-bound
associated data. Session identifiers are random, domain-signed opaque tokens;
PostgreSQL stores only their digests. Session cookies are Secure, HttpOnly,
SameSite=Strict, host-only and rooted at `/`. Unsafe cookie requests with a supplied
Origin must match the configured HTTPS origin. WebAuthn validates that exact origin.

A successful login creates a read-only session. Reauthentication binds the original
credential and session, and grants the current policy's short write window. Every
request checks account validity, credential revocation, session revocation, signing
epoch and current policy. Every write repeats these checks under the same advisory
transaction lock used for group changes. Group removal and taint propagation take
effect without refreshing a token. PII and mail have independent projections reused
for detail, list and mutation responses.

The bootstrap secret can be retired persistently through `/bootstrap/complete`
after named administrators have enrolled in both silos. No endpoint can enable it
again. The bootstrap actor remains visibly distinct in audit records. This supersedes
ADR 0003's temporary prohibition on named sessions; protocol plugins still require
their separate, tested authentication adapters before being enabled.

## Consequences and validation

The portal uses a white background, same-origin assets and no browser token store.
It exposes login, step-up, profile, credentials, commit/cancel and session inspection.
Reset links carry their secret in a fragment, removed before the first API call.

Container tests cover actual TOTP enrollment, recovery-code replay, soft locks,
read-only defaults, same-credential step-up, current-role revocation, delegated
high-privilege protection, policy changes, expired accounts and session revocation.
Chromium's virtual authenticator performs actual passkey registration and assertion
ceremonies through the portal with normal CA validation.

Attested device allowlists, imported legacy hashes, client certificates, scoped
legacy passwords, identity verification codes and email recovery require subsequent
implementation. This ADR does not claim that those credential paths already exist.

Primary implementation references: [WebAuthn-rs](https://docs.rs/webauthn-rs/0.6.2/webauthn_rs/),
[Argon2](https://docs.rs/argon2/0.6.0/argon2/),
[TOTP replay handling](https://docs.rs/totp-rs/6.0.0/totp_rs/type.TOTP.html),
and [zxcvbn](https://docs.rs/zxcvbn/latest/zxcvbn/).

ADR 0010 changes only the authenticated session cookie to SameSite=Lax for
OIDC top-level navigation. Login challenge cookies remain Strict; unsafe
cookie requests continue to enforce the configured Origin.
