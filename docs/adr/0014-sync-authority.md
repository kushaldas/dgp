# ADR 0014: Transactional source authority and directory synchronization

Status: accepted.

## Invariants and authority

An imported UUID belongs to exactly one active synchronization account. A source
can never adopt a local UUID, another source's entry, a built-in group, or a
recycled identity it did not create. Local writes may change only attributes
explicitly yielded by the source administrator. Credential and integration write
paths obey the same rule as ordinary profile updates.

| Decision | Authority | Credential and boundary |
| --- | --- | --- |
| Create/configure/end source | Elevated system administrator | Existing live Operator evaluation |
| Read source state/import batch | That source | Dedicated random `syn_` token, digest only, live revocation |
| Change imported attributes | Owning source, unless yielded | Transaction-local source identity plus database triggers |
| Change yielded attributes | Locally authorized caller | Existing capability checks plus database triggers |
| Advance source cookie | Successful complete batch | Same transaction as entries, membership and audit |
| Finalise/terminate | Elevated system administrator | Graph lock, explicit action confirmation, token retirement |

Sync tokens are accepted only by the SCIM import interface. They cannot authenticate
HTTP directory operations, LDAP, Unix, RADIUS, OAuth or browser sessions. Workers
are direct authenticated sources, not relays authorized to assert another source.

## Transitions and ordering

All batches and source configuration changes take the existing directory graph
transaction lock. Each request carries the exact preceding revision and a batch
UUID. Exact retries return the previous result; changed content with the same UUID
conflicts. Stale state, foreign references, duplicate identities, invalid values,
cycles and namespace collisions roll back the entire batch including its cookie.
New entries are created before membership references are resolved. Deletions are
soft and retain source provenance and namespace reservations.

Yielding preserves local values on subsequent imports, including force refresh.
Taking authority back affects the next accepted batch. Finalisation removes the
ownership references and permanently retires the source and tokens. Termination
soft-deletes its entries, retains provenance and permanently retires its tokens.
Neither transition permits a previously issued token to resume importing.

Database triggers cover person/group fields, membership, policy/delegation, POSIX,
SSH, password classes, application passwords, RADIUS and certificates. Authentication
bookkeeping (failure counters, last accepted TOTP step) is separate from changing
a credential. Trigger denials use a stable application SQLSTATE mapped to HTTP 403.
The transaction-local source setting is set only after authenticating the dedicated
source token; it is never supplied by a request field or retained in the pool.

## Verification

Container acceptance tests must cover successful imports and exact replay, foreign
UUID/reference rejection, duplicate/stale batches, rollback after an earlier valid
operation, group cycles, concurrent revisions, all local mutation families, yielded
attributes, force refresh, token rotation, finalisation and termination. Source
worker tests use actual TLS LDAP servers and never advance source state before DGP
commits the batch.

The worker uses python-ldap's [RFC 4533 consumer callbacks](https://www.python-ldap.org/en/latest/reference/ldap-syncrepl.html).
Native [389 content synchronization](https://www.port389.org/docs/389ds/design/openldap2ds)
uses nsUniqueId; its OpenLDAP compatibility mode uses entryUUID instead. The
operator chooses `uuid_attribute` explicitly, and that choice is included in the
source-configuration fingerprint. A changed choice requires a deliberate refresh.


Present-phase omission alone is not treated as sufficient evidence for deletion.
The worker confirms inferred absences by immutable source UUID in bounded LDAP
searches before submitting deletes. This preserves unchanged entries with native
389 refresh-only responses and still removes entries that leave the source scope.
Explicit delete controls retain their source authority. Any confirmation-query
error aborts the batch and leaves the cookie unchanged.

The test image runs with an init process so source-server daemon children are
reaped correctly. Tool installation precedes fixture copies, and the application
build copies only Rust/embedded-asset inputs; Python test edits do not force a new
Rust release build. Container checks still compile and lint every Rust target.

Native 389 change entries omit operational attributes such as `nsAccountLock`.
The worker reads account validity separately for changed people and verifies that
the DN still resolves to the same immutable source UUID before applying the lock.
Lock and unlock are both exercised against the real 389 server; an error or
identity mismatch leaves the checkpoint unchanged.
