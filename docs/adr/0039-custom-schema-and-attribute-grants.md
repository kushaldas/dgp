# ADR 0039: Typed auxiliary fields and live attribute grants

Status: Accepted

## Context

Organizations need custom directory data and narrower delegated access without
redefining credential, identity, synchronization or built-in role semantics.
Read-only sessions and issued service-token ceilings must still constrain grants.

## Decision

Store namespaced auxiliary definitions separately from fixed built-in schema.
Typed attribute definitions and auxiliary classes apply to existing person, group
and service entries. Schema authority does not imply access to values. Bound
schema sizes and field types; never turn operator input into SQL, expressions or
regular expressions. Existing and recycled values must validate before a schema
change; definition deletion refuses dependencies. GIN indexes maintain lookups.

Access-control administrators manage additive profiles with receiver group UUID,
target kind and optional entry/member-of filters, separate read/write field sets,
and independent class-assignment permission. Stable UUIDs prevent name reuse from
rebinding policies. Live membership and the service-token role ceiling determine
eligible profiles. Protected groups retain access-control administration; custom
grants cannot cross high-privilege target boundaries. Existing permitted managers
retain metadata authority. Built-in operations keep their established role checks.

One evaluator projects extension GET and mutation responses. A write-only field
is never echoed. Omitted hidden fields survive patches; removing a class does not
implicitly delete its data. Every patch uses the separate observed extension
revision, with schema, grants and source ownership checked inside the graph lock.
Reads also hold that lock so values cannot be assembled under withdrawn grants.
The canonical source trigger requires custom_attributes to be yielded for local
writes. Unknown SCIM input does not inject custom attributes.

## Validation

Container acceptance exercises types, bounds, required attributes, schema changes
against live and recycled data, deletion dependencies, field redaction, partial
patches, CAS races, live target/group/profile changes, protected targets, source
ownership, existing managers, service-token ceilings and structured CLI commands.
Acceptance passed 54 selected API/CLI tests, six Rust tests, strict Sphinx,
two real bind-mount tests, native clients on Ubuntu/Fedora/AlmaLinux, and the
monitoring, restart and outage checks.

## Consequences

Custom profiles authorize auxiliary attributes only. They cannot grant credential,
role, source or arbitrary integration operations. Values do not automatically
become OAuth/LDAP/public claims. Extension revisions and class membership are
administrative metadata visible to callers holding a grant. Schema changes can
scan affected records under the graph lock; they are infrequent administration
operations, not request-time dynamic compilation.
