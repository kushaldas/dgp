# ADR 0006: Owned machine identities and shared administration clients

Status: Accepted

## Decision

Service accounts share the UUID/name registry and membership graph with people,
but have mandatory owners and no interactive credential enrollment. Owners can be
people or groups. High-privilege ownership changes require the access-control role.
Provisioning credentials cannot issue API tokens; a named manager must authenticate
and elevate first. Tokens are signed opaque identifiers, individually labelled and
revocable, with optional expiry and read-only defaults. Every verification intersects
the issuance role ceiling with current membership and rechecks account validity.

The Python 3.15 client uses verified HTTPS and a private, atomically replaced session
store per origin/instance. It shares the public JSON API with the portal. No CLI path
can bypass server authorization. Challenge cookies live only in the active client;
longer-lived session tokens are protected by mode 0600. Debug output omits secrets.

Publish OpenAPI 3.1 and self-host Swagger UI 5.36.0, including its license and asset
hashes. The documentation UI sends no schema or credentials to a remote validator.
The checked-in contract describes implemented routes; unsupported integrations are
not advertised as working API endpoints.

## Validation

Container tests cover explicit ownership, protected manager reassignment, compact
read-only/write tokens, issuance ceilings, immediate group revocation, expiry,
independent token revocation and service deletion. Separate CLI processes test
login, step-up, CRUD and private session persistence. Chromium verifies local
Swagger rendering without third-party requests.

OAuth exchanges and generated legacy passwords remain separate integration work.
