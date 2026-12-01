# ADR 0036: Standalone OIDC registration tester

Status: Accepted

## Context

Administrators need to distinguish a broken client registration from integration
code errors. The test should exercise actual discovery, browser authorization,
PKCE, token exchange and identity verification without directory administration
access or a second database. Protocol failures must not leak issued credentials.

## Decision

Package `dgp-oidc-test` beside the server as an independent binary. It reads a
bounded TOML configuration and private secret/key files, binds an explicit HTTPS
callback, generates per-process state/nonce/S256 PKCE, and completes one ceremony.
The container entrypoint dispatches `oidc-test` before reading server secrets.

Use the existing Grindvakt relying-party and callback parser APIs for protocol
validation and JOSE verification. Accept ES256 by default or explicitly selected
RS256. Verify issuer, audience, nonce, times, present access/code hashes and the
UserInfo subject. Wrong origins/paths, duplicate parameters, mismatched state and
issuer never consume the pending ceremony. The first matching callback claims it
atomically; later requests cannot exchange the same code. A configured deadline
terminates abandoned ceremonies.

Share a bounded HTTPS transport with future relying-party integrations: normal
certificate verification plus an optional bounded CA bundle, no redirect following,
3/5/10-second connection/read/total limits, and a streamed 1 MiB response maximum.
Errors omit remote bodies. The browser receives fixed white success/failure pages
with no-store, no-referrer and a restrictive content security policy. Stdout has
only the authorization URL and verified summary; issued tokens stay in memory.

## Consequences

The tester needs a trusted callback certificate and an exact registered HTTPS
redirect. It does not silently register clients, bypass TLS, import identities or
change directory data. It requires the user to open the printed URL. The default
loopback listener is appropriate for local use; container publishing requires an
explicit bind address. It deliberately tests one selected signature algorithm and
one authorization-code flow rather than becoming a generic protocol debugger.

## Validation

Container acceptance runs the packaged release binary against DGP with public and
confidential registrations through Chromium. An independent Python HTTPS provider
uses real ECDSA signatures and verifies client authentication/PKCE. Negative cases
cover wrong signature, issuer, audience, nonce, expiry/not-before, token hashes,
UserInfo subject, callback duplicates/state/origin, redirects, excessive responses,
CA trust, file permissions and timeout. No host authentication service is used.
