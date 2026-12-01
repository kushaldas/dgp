# ADR 0001: Embed Tunnelbana with PostgreSQL storage

Status: Accepted

## Context

The plan requests a new DGP application based on `../tunnelbana`, PostgreSQL 18,
the latest SeaORM, Docker Compose, uv/Playwright tests, and local commits.
Tunnelbana already exports `ServerBuilder`, Actix, core configuration, TLS
handling, and application route hooks. The sibling's application-extension work
and follow-up passive-consent fix are now committed upstream in the local checkout.

## Decision

Use the sibling path dependency and the runtime's route hook. Do not copy the
unsafe example login or rebuild the HTTP/TLS stack. Keep the upstream checkout
untouched. Mirror its root-only Pythonize patch in DGP. The container's named
build context preserves the same sibling layout. Cargo.lock pins registry
dependencies, but **does not pin path dependency content**. Preserve the sibling
checkout with this preview. Its exact commit is
`4acc538ada14b289b4c29006dc3d94368baf8987`; the checked-in
`docs/tunnelbana-source.sha256` records the actual source, manifests and embedded
assets. Builds and checks verify those hashes and fail on upstream drift.
Integration-test files that are not compiled as dependencies are excluded.
A portable release should fetch this immutable upstream revision instead of
requiring a preexisting sibling checkout.

Use SeaORM 2.0.4, the latest published release verified on 2026-11-30 against
[upstream releases](https://github.com/SeaQL/sea-orm/releases), with only PostgreSQL
as a storage backend. Use explicit versioned migrations, not startup schema sync.
A separate Compose migration job precedes the app; serving refuses pending
migrations. Operators must serialize migration jobs. Destructive down migrations
are refused. PostgreSQL transactions remain the authority for directory writes.

The development topology uses one database and one application, with verified
TLS on both network paths. Certificates/secrets are generated in a volume, not
committed. The runtime image runs as UID 10001, is read-only, drops capabilities,
and publishes only a loopback HTTPS port. The CA is development-only.

All tests run in containers. Rust checks use the same Debian toolchain as the
build. Python 3.15 and uv run Playwright API and Chromium acceptance tests against
PostgreSQL 18. The browser and HTTP client trust the generated CA. No SQLite
substitution and no disabled certificate checks are allowed.

## Consequences

This gives a runnable foundation without making claims about the full feature
catalog. In particular, the leaderless replication described in feature 14 is
not supplied by this single PostgreSQL primary. Its consistency and conflict
semantics need a separate design before implementation. The upstream embedded
Python library remains Python 3.13; test-client support for Python 3.15 is
independent. Image tags resolve current container releases and should be pinned
by digest before a release process is introduced.

## Validation

`scripts/test.sh` runs formatting, Clippy, unit tests, rustdoc, real API/browser
tests, database invariants, and a process-restart persistence check in containers.
