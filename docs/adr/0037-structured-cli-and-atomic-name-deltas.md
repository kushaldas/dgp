# ADR 0037: Complete structured CLI operations with atomic name-set deltas

Status: Accepted

## Context

Several supported operations were available only through raw HTTP commands.
Operators need structured session revocation, soft-lock recovery, feature toggles,
schema inspection and integration token commands. Read/merge/write wrappers for
the denied-name set would lose another administrator's concurrent changes because
the existing replacement endpoint has no revision precondition.

## Decision

Expose existing live-authority APIs through structured CLI commands and documented
aliases. Keep one implementation for each credential, service token, LDAP and mail
operation. Feature toggles read and update only their original domain/mail
configuration with its observed revision and preserve unrelated settings. They do
not enable outgoing mail implicitly. Graph class filters select visible entries
before emitting nodes and edges. Credentials and reset tokens continue to use the
existing private-input and explicit-output rules.

Add PATCH /api/v1/system/denied-names with explicit append/remove arrays. Validate
bounded ASCII names, fold case and reject overlapping operations. Under the
existing directory lock, recheck elevated domain authority and apply only those
names. Enforce the persisted 4096-name bound before commit; failure rolls back
both additions and removals. Existing GET and full-replacement PUT contracts stay
available. Intrinsic reserved identifiers remain enforced separately.

## Consequences

Independent append/remove calls commute when their names are disjoint and cannot
lose unrelated updates. A full PUT still intentionally replaces the whole list.
No CLI spelling grants additional authority or bypasses source ownership, token
ceilings, reauthentication, current revisions or protected-target rules.

## Validation

Container acceptance runs the real CLI against TLS/PostgreSQL for session
revocation, soft-lock reset, service-token issuance and revocation, independent
feature toggles, filtered graphs and schema/group setters. Concurrent HTTPS name
updates preserve all additions; overflow and invalid deltas leave the original
set intact. Existing CLI and authentication suites cover regressions.
