HTTP API conventions
====================

The versioned directory API is rooted at ``/api/v1``. Protocol routes such as
OAuth and SCIM have their own authentication and serialization contracts. TLS is
mandatory throughout. Responses use no-store caching, and ordinary JSON requests
have a 16 KiB limit unless a specific bounded upload/bulk route overrides it.

Authenticate the correct principal
----------------------------------

Directory requests accept supported session/service/bootstrap bearers or the
secure session cookie. Named sessions start read-only; mutations need the original
credential's reauthentication window. Client certificate identities are read-only.
An explicit invalid bearer never silently falls back to another identity or
anonymous access.

Public projection routes require a live anonymous reader or the documented host
reader exception. ``GET /api/v1/public/session`` is an explicit anonymous check:
do not send Authorization. Source SCIM requires its dedicated source token;
RADIUS and mail delivery each require their specific service-token class.

Browser cookies are host-only, Secure and HttpOnly. The named session uses
SameSite=Lax for top-level application redirects; authentication/flow cookies use
Strict, except the dedicated inbound-federation cookie, which uses Lax for the
external provider callback. Browser authentication ceremonies check the configured origin. Clients
must preserve challenge cookies through multi-step authentication and never invent
credential strength or subject claims.

A successful login returns the session bearer ``token`` in the JSON body only to
non-browser clients. A request that carries ``Origin`` or ``Sec-Fetch-Mode``,
which browsers always send and page scripts cannot remove, receives the HttpOnly
session cookie alone, so injected script cannot read a browser session's bearer.

Stable identities and representations
--------------------------------------

Use returned UUIDs as foreign keys. Canonical names are lowercase and mutable.
Most collections paginate by UUID with ``limit`` and exclusive ``after`` cursor,
returning ``items`` and nullable ``next``. Repeat the same query until next is null.
Pagination is not a snapshot of concurrent writes. Protocol or policy-specific
limits may be lower than a requested size.

Person search ``q`` is a literal case-insensitive login-name prefix; percent and
underscore are not wildcards. Personal-data projection depends on current roles
and subject. An unreadable field is not permission to overwrite its stored value.
Use PATCH when preserving unmentioned fields matters.

Mutation semantics
------------------

New records start at revision 1. Read the object, retain its revision, and submit
it in the route's documented query or body field. Exactly one competing mutation
at a revision can win. A stale or future version returns 409. Refresh and reconcile
the intended edit instead of retrying automatically with an unreviewed full object.

PUT replaces the documented editable representation, so omitted optional fields
can become null/empty. PATCH for people, groups and services accepts a nonempty
flat object containing only ordinary editable metadata. Omitted values survive;
arrays replace the full array; null clears nullable fields. Use an empty array to
clear mail. Ownership and policy have separate endpoints. Unknown keys and attempts
to set UUID/history/revision through metadata bodies are rejected.

PATCH preserves fields hidden from the caller by reading their internal values,
then calls the existing writer with the same revision. Both preservation and final
write checks must agree. Source ownership, current authority, audit and high-privilege
protection therefore apply identically to PUT and PATCH.

Credential capabilities
-----------------------

Credential enrollment/edit routes use ``X-DGP-Credential-Update`` with a server-issued
edit capability. The capability is kept in memory and expires; it is not a session
bearer. Reset/device invitation tokens have their own redemption lifecycle. Do not
log request bodies or copy capability-bearing fragments into shared bug reports.
Credential status never returns password hashes, authenticator secrets or recovery
code plaintext.

Errors
------

Ordinary directory failures use ``{"error":"message"}`` without SQL or secret
material. Common statuses are:

.. list-table::
   :header-rows: 1

   * - Status
     - Interpretation
   * - 400
     - Invalid fields, bounds or unsupported request shape.
   * - 401
     - Missing/invalid/expired authentication or proof.
   * - 403
     - Current role, write window, ownership or source authority does not permit the operation.
   * - 404
     - No visible entry/capability in the requested collection.
   * - 409
     - Revision, canonical-name or replay conflict.
   * - 429
     - Rate limit; follow Retry-After when supplied.
   * - 503
     - Directory/database unavailable.

OAuth uses protocol errors, public recovery intentionally uses indistinguishable
202 replies, and LDAP uses LDAP result codes. Do not apply generic retry logic to
secret proofs, write conflicts or consumed single-use tokens.

Discovery and tooling
---------------------

``/openapi.json`` is the complete downloadable OpenAPI 3.1 document. ``/docs`` serves
pinned local Swagger assets without remote validation or persistent credential
storage. Authenticated ``/api/v1/schema`` describes supported request fields, not
mutable database schema. The generated :doc:`http-api` includes all registered
contract routes and reusable request schemas.
