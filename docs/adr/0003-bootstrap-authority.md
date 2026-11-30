# ADR 0003: A restricted development bootstrap boundary

Status: Accepted for the first development milestone

## Context

Person administration is needed before implementing the full credential, role,
session and step-up model. An unauthenticated CRUD service, trusted username
header, or example profile chooser would expose the directory and establish the
wrong trust boundary.

## Decision

Require a generated 256-bit operator bearer secret on every directory route,
including reads and recycle inspection. Provision it as a file, compare it in
constant time, never persist it in browser storage, and never expose it from a
public endpoint. Public pages contain no directory data. This grants an explicit
bootstrap authority, recorded as `bootstrap` in audit events.

This is **not** feature 04 sessions or feature 07 service-account tokens. There
are no named-user sessions, delegated roles, self-service writes, token issuance,
or claims of step-up protection. Runtime configuration refuses protocol plugins
until a DGP authentication adapter exists. A later milestone must replace this
operator boundary with authenticated principal capabilities and disable the
bootstrap interface after enrollment; it must not infer roles from client input.

TLS is mandatory. Missing TLS, a non-HTTPS/path-bearing origin, insecure cookies,
or malformed secret provisioning prevents startup. Directory responses are not
cacheable. Error responses omit database diagnostics. The local Compose stack
only publishes on loopback. A token change requires restarting the app.

## Consequences and validation

This permits container-tested directory development while retaining an explicit,
auditable access boundary. It is not suitable for real user data or production
identity-provider operation. Tests exercise missing/invalid credentials on every
directory endpoint; downstream auth/roles work must retain these negative tests.
