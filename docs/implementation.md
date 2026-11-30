# Implementation status

The feature documents are the target specification. This table distinguishes
the first runnable slice from the full product. No feature is considered complete
solely because its foundation exists.

| Feature | Current status and remaining work |
| --- | --- |
| 00 Platform | Tunnelbana runtime, mandatory HTTPS, PostgreSQL 18, Compose, container tests; full identity platform pending |
| 01 Accounts | Person CRUD/search, UUIDs, aliases, PII protection, history, validity, revision checks, recycling; self-service, anonymous/service accounts, configurable denied names and name memorial pending |
| 02 Groups | Pending: group schema, nested membership, cycle handling, delegation, built-in roles |
| 03 Credentials | Pending: passkeys, passwords/TOTP, recovery, scoped credentials, enrollment |
| 04 Authentication | Only explicit operator bootstrap boundary; named principals, sessions and step-up pending |
| 05 Account policy | Pending: policy composition and enforcement |
| 06 Roles/access | Pending: capability evaluation, PII projections and high-privilege protection |
| 07 Service accounts | Pending: ownership, tokens, rotation, scope and expiry |
| 08 User portal | Simple white public landing page only; sign-in, profile and self-service pending |
| 09 OIDC | Upstream runtime available; DGP plugins disabled until real auth, policy and shared stores exist |
| 10 LDAP | Pending |
| 11 Unix/Linux | Pending; add distribution-specific container tests with implementation |
| 12 SSH | Pending |
| 13 RADIUS | Pending |
| 14 Replication/HA | Deferred by request; PostgreSQL primary does not implement leaderless peer replication |
| 15 Directory sync | Pending |
| 16 Declarative entries | Pending; schema migrations are not declarative entry reconciliation |
| 17 Backup/restore | Deferred by request |
| 18 Recycle bin | Deferred by request; retain the existing person recycle/inspect/revive behavior needed by account deletion, with no further expansion or automatic purge for now |
| 19 Maintenance | Explicit schema migration and startup check; other tooling pending |
| 20 Monitoring | Public DB readiness and runtime logging; metrics, OTel and auth-event stream pending |
| 21 Email | Pending |
| 22 Branding | Simple DGP page; configurable domain branding pending |
| 23 CLI/API | Documented protected person HTTP API; general client CLI and other APIs pending |
| 24 Hardening | Deferred by request; retain the foundation's TLS, secret handling, bounded requests and container defaults |
| 25 Planning | Deferred by request; local Compose environment remains available for development/tests |

## Next implementation slices

1. Groups and principal/capability model, including taint propagation and safe
   delegation. Add PostgreSQL concurrency and authorization-matrix tests.
2. Named-user enrollment, credentials, sessions and short-lived write privilege;
   retire the broad bootstrap credential after enrollment. Add browser ceremonies
   and revocation tests before enabling protocol issuance.
3. Group policy, service accounts, self-service and OIDC with persistent shared
   replay/token stores; then the remaining integrations and tooling.

Features 14, 17, 18, 24 and 25 will be handled separately at the user's request.
Their descriptions remain as reference specifications, not active implementation
work. Existing account deletion and baseline transport/container behavior remain
in place; this does not imply completing the deferred feature chapters.

Each slice needs an ADR, updated API/status documentation, container acceptance
tests and a local commit. The broad feature catalog needs multiple slices; this
first milestone deliberately does not claim that it implements all of them.
