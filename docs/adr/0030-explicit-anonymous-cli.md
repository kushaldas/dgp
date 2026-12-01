# ADR 0030: Explicit anonymous selection without session inheritance

Status: accepted.

`--name anonymous` (or `DGP_NAME=anonymous`) selects the credential-free public
reader before any local session store is opened. Use a fresh HTTPS client with
no bearer or cookies; ignore any configured API token and cached default account.
This prevents a public read from accidentally inheriting administrative PII
visibility, and allows anonymous use without a writable session directory.

A small public-session endpoint reports the anonymous identity and read-only,
unauthenticated status using the same current validity predicate as public
queries. It mints no token or cookie and rejects supplied Authorization headers.
It has no authenticated-reader override: disabling anonymous access must cause
this availability check to fail even for an operator. Existing Unix-reader
access to the public directory is unchanged.

Only login availability checks, self whoami, person/group reads, POSIX show and explicit raw
public GET are accepted by the anonymous CLI branch. Mutations and reauthentication
are rejected locally. Search uses the server's literal-prefix query; truncated
public group membership is never presented as a complete list. Anonymous login
does not change the default named session or create a synthetic cached session.
Each command selects it explicitly. Named authentication failures never silently
fall back to anonymous access.

Container tests exercise the real CLI with cached and environment credentials,
invalid tokens, disabled anonymous validity, unreadable/unusable session-store
paths, PII filtering, literal search, group members and denied write operations.
