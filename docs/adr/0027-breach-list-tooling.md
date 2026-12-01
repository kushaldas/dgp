# ADR 0027: Local breach-list preparation and bounded append-only imports

Status: accepted.

Extend the existing mandatory password blocklist with administrator-visible,
bounded digest pagination and local CLI preparation/upload commands. Reads require
current domain-admin authority; imports retain the transaction-time role/write
check. No delete, disable or plaintext API is added.

All plaintext handling stays in the CLI. Validate the entire bounded input into a
private temporary digest spool before uploading any batch. This avoids partial
server writes caused by a malformed late input line and prevents disclosure of
passwords in request bodies, diagnostics or command arguments. Preserve whitespace
and UTF-8 bytes exactly; remove only line endings. Prepared output is atomically
published with exclusive creation and mode 0600. Offline preparation/dry-run bypass
server configuration and local session-store creation.

Large imports use existing idempotent batches of at most 128 digests. Cross-request
atomicity is deliberately not implied: an interrupted upload reports how many
records were acknowledged and can be repeated safely. Pagination uses the digest
primary key, at most 256 records, and no global count or unbounded response.

Container tests cover network-disabled preprocessing, byte-exact hashing and file
permissions, overwrite prevention, private diagnostics, whole-input validation
before mutation, multiple real HTTPS batches, repeat imports, cursor bounds, live
read/write authority, and mandatory enrollment rejection of newly imported digests.
