# ADR 0002: Stable person identity and transactional lifecycle

Status: Accepted

## Context

Feature 01 requires stable UUIDs, editable names, PII, ordered email aliases,
name history, validity windows, and recoverable deletion. Concurrent operator
requests must not silently overwrite each other or lose rename history.

## Decision

Use an immutable random UUID primary key. Normalize login names to lowercase
ASCII and enforce uniqueness in PostgreSQL, including recycled records. Store
ordered aliases and rename history as JSON arrays; use typed UTC timestamps
for validity and deletion. Return a separate API projection with derived status.

Create, update, recycle and revive each commit their audit metadata in the same
transaction. Existing-entry mutations lock the row and compare the caller's
revision. Exactly one mutation can advance a given revision. Audit events record
actor, entry UUID, operation, revision and time; they do not duplicate PII.

Deletion changes `deleted_at`, hiding the record from ordinary reads while
preserving all attributes. Revival clears it on the same UUID. No hard-delete
route or background purge exists yet; retention is explicitly indefinite in
this milestone. Old renamed names are not reserved. The optional keyed-hash
name memorial and configurable denied-name lists require subsequent migrations.

Lists use bounded UUID cursor pagination with an escaped literal name prefix.
They are not transaction snapshots across pages. Search policy by group is
pending; the preview has a fixed 100-record maximum per page.

## Alternatives and consequences

Name primary keys would break integrations on rename. Read-then-update without
a row lock and revision would lose concurrent edits. Hard deletion would violate
the documented recovery model. Reserving deleted names avoids takeover while a
record is recoverable, at the cost of denying reuse until revival or a future
explicit purge policy. Atomic audit is an application invariant, not protection
against a database superuser modifying history.

## Validation

Playwright tests cover create/read/replace, canonical-name conflicts, atomic
rollback, two concurrent writers, UTC offsets and expiry precedence, recovery,
PII authentication boundaries, pagination, and persistence across restart.
