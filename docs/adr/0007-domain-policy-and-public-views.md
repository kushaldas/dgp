# ADR 0007: Domain policy, public views and explicit origin changes

Status: Accepted

## Decision

Public directory routes have their own fixed projection. They select only UUID,
name, display name and live membership, with bounded search and an explicit
truncation marker for large group membership. They never inherit a caller's PII
rights. A credential-less built-in anonymous service controls this surface through
its validity window; an authorized Unix reader can replace anonymous access.

Domain administrators manage denied names and an optional HMAC name memorial.
Reservations happen in the same serialized transaction as account creation or
rename. Enabling the feature reserves current names. Old reservations remain valid
when recording is disabled; memorials retain only the keyed digest and immutable
owner UUID. Service accounts now retain rename history like people.

Password enrollment checks a mandatory exposed-password digest table in addition
to strength estimation. Administrators may append digests, but there is no disable
switch. The small built-in seed is not represented as a complete breach corpus;
operators can import their approved corpus in bounded batches.

The portal reads a public display name and optional image. Images are limited to
less than 256 KiB and 1024 by 1024 pixels. Raster input is decoded with memory and
dimension limits. SVG is limited to static artwork with no entities, scripts,
external resources or stylesheets. Images are MIME-pinned and served with an inert
CSP. A local operator-provided CSS override loads after the default white design.

Persist the public origin at first startup. A later origin mismatch stops startup;
`dgp domain rename --invalidate-passkeys` explicitly revokes passkeys, invitations
and sessions before updating it. This prevents accidental configuration edits from
silently changing the WebAuthn relying party. Database verification, upgrade checks,
reindex and vacuum are explicit server commands operating through verified TLS.

## Validation

Container acceptance tests exercise anonymous PII isolation and disablement,
reserved old names, owner reclamation, denied-name enforcement, service history,
mandatory breach imports, role separation, text-safe branding, validated raster/SVG
uploads, and the unchanged white portal. The packaged verification and upgrade-check
commands run against the same isolated PostgreSQL instance as the acceptance suite.
