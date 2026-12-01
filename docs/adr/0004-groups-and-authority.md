# ADR 0004: One membership graph and one mutation authority

Status: Accepted

## Invariants and authority

Account and group UUIDs share a directory namespace. Names cannot identify two
different kinds of entry. Deleted entries cannot supply membership or privileges.
Only authenticated principals with the relevant capability may mutate entries;
neither request-body actor fields nor forwarded identity headers grant authority.
Group membership and delegated ownership must be resolved from current database
state, including all transitive ancestors. Automatic groups cannot be edited.

The bootstrap operator initially owns administration. Named sessions and service
tokens will use the same graph, with capabilities evaluated at the transaction
that changes data. The graph is the authority for API, portal, LDAP, OIDC, Unix,
SSH and RADIUS consumers, not a cached `memberof` value supplied by clients.

## Transitions and ordering

Create, rename, recycle, membership replacement, manager changes and policy
replacement are distinct operations with explicit revision preconditions.
Membership writes serialize on a PostgreSQL transaction advisory lock, then check
the proposed graph for cycles before committing. Opposite concurrent edges cannot
both pass cycle checks. Registry triggers cover person and group writes so future
bulk/import paths cannot bypass the shared name namespace. Soft deletion removes
an entry from effective graph queries without destroying its identity.

Delegated managers may change only the entry they manage, and may not turn a
regular group into a route to privileged membership. Changing a manager requires
access-control administration. Privileged groups and all their nested children
are protected: granting control over a child would otherwise grant its parents.

## Policy and visibility

Effective policy uses the strictest setting from every ancestor: shorter session,
write and search limits; longer password floors; stronger credential classes;
intersection of explicit attestation allowlists. Unset fields contribute no
restriction. An explicit empty attestation set denies all attested devices.
PII is projected only for the subject or an appropriate reader, consistently in
lists, details, membership views and integrations. Public graph data never includes
credentials, legal names or mail without separate authorization.

## Validation

Container acceptance tests cover nested membership, automatic membership, cycles
including competing edge additions, duplicate names across entry kinds, revision
conflicts, policy composition, delegation/taint enforcement and role revocation.
Each rejection must leave the graph and revision unchanged; legitimate controls
must continue to work after the rejected operation.
