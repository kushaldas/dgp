# ADR 0023: Structured policy administration over the canonical API

Status: accepted.

Expose group policy setters/resets, domain presentation, explicit denied-name
replacement and schema inspection through the existing Python CLI. Preserve
unmodified fields and use server revisions on policy/domain replacements. A
reset removes only that group's contribution; an explicit empty hardware trust
list continues to deny passkeys. All commands retain the server's live roles,
write windows, graph serialization and validation.

The denied-name API is an explicit unversioned replacement, so its CLI offers
only list/set rather than implementing a potentially lossy client-side add or
remove sequence. Schema inspection projects supported public request fields;
it does not imply support for arbitrary database schema changes.

Container tests exercise real CLI processes over verified HTTPS, preservation
of independent policy/domain fields, strict policy composition, invalid values,
restricted callers, reset semantics, schema discovery and branding uploads.
