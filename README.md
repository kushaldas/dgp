# DGP

DGP is an identity directory built on the sibling `../tunnelbana` application
runtime, SeaORM 2.0.4, and PostgreSQL 18. This is the first implementation
milestone: a protected person directory, not yet a production identity provider.

Implemented: account creation, UUID lookup, bounded search/listing, full attribute
replacement, name history, ordered email aliases, validity windows, optimistic
concurrency, transactional audit metadata, and recycling/revival. The public page
uses a simple white background. Named-user authentication, groups, fine-grained
roles, credentials, self-service and protocol integrations are still pending.

The files in [features/](features/README.md) describe the target platform. They
are specifications, **not claims of implemented functionality**. See the
[implementation status](docs/implementation.md), [API contract](docs/api.md), and
[architecture decisions](docs/adr/README.md).

Features 14, 17, 18, 24 and 25 are deferred for separate work. The existing
recoverable person-delete operation and baseline TLS/container setup remain part
of this foundation; the deferred chapters will not be expanded for now.

## Local development

Prerequisites: Docker with Compose, and the existing Tunnelbana checkout beside
this repository. Nothing needs to be installed in host Python or Rust.
Tunnelbana must provide its reusable `ServerBuilder` library. This milestone uses
commit `fdbc512dfca5ab25e0be92082954959d71d197d8`; DGP does not modify it. Cargo uses this path
explicitly and mirrors its Pythonize patch. Builds verify the recorded upstream
source hashes in `docs/tunnelbana-source.sha256`. See [ADR 0001](docs/adr/0001-foundation.md).

```sh
docker compose build
docker compose up -d --wait app
```

Open `https://localhost:8443`. Compose creates a local CA, separate app/database
certificates, and random secrets in its `secrets` volume. Certificates last 30
days. Export the CA to trust it in your browser:

```sh
docker compose cp app:/run/dgp/ca.crt ./dgp-local-ca.crt
```

Import **only this CA certificate**, never the private CA key. Use your own trusted
certificate and protected secrets for any nonlocal deployment. The Compose setup
is for development, binds the app to localhost, and does not publish PostgreSQL.
The PostgreSQL 18 data volume mounts at `/var/lib/postgresql`.

All directory endpoints require the generated operator bearer token from
`/run/dgp/bootstrap-token`. Retrieve it only into a protected secret manager or
trusted terminal using `docker compose exec app cat /run/dgp/bootstrap-token`.
It grants full directory read/write access. It is an initial bootstrap mechanism,
not an implementation of user sessions, reauthentication, roles, or service tokens.
Do not put real personal data in this preview.

`GET /status` returns JSON `true` (200) or `false` (503) after a database query.
Tunnelbana's inherited `/health` is only process liveness. Use `/status` for
readiness. Both the API and PostgreSQL client connections verify TLS.

Schema migrations run in the separate `migrate` service before the app starts.
Run only one migration job at a time. Restarting the app preserves data and does
not reapply migrations. An unmigrated schema prevents the app from serving.

## Tests and checks

Every test runs in a container, including Rust unit tests, Playwright API/browser
tests, PostgreSQL assertions, and the restart check:

```sh
sh scripts/test.sh
```

This uses an isolated `dgp-test` Compose project on port 18443. It runs formatting,
Clippy with warnings denied, Rust tests, and rustdoc checks; builds the application
and Python 3.15/uv/Chromium test images; tests against PostgreSQL 18; restarts the
application and checks persistence; then tests database outage and recovery.
Its exit trap removes test containers and
test data/secrets, retaining compilation caches. Do not run two copies at once.
Override `DGP_TEST_PORT` if needed. No test disables HTTPS verification.

For individual checks, use the same tooling service:

```sh
docker compose build init
docker compose --profile test run --rm --no-deps checks cargo fmt
docker compose --profile test run --rm --no-deps checks cargo test --locked
```

Python dependencies are pinned in `uv.lock`; Rust dependencies in `Cargo.lock`.
The Python 3.13 library in the app image is for Tunnelbana's embedded Python
runtime, independent of the Python 3.15 test client.

## Runtime configuration

| Setting | Meaning |
| --- | --- |
| `DGP_CONFIG` | Tunnelbana-compatible TOML, default `/app/config/server.toml` |
| `DGP_BIND` | Listener, default `0.0.0.0:8443` |
| `DGP_DB_HOST` | PostgreSQL TLS hostname, default `db` |
| `DGP_DB_PASSWORD_FILE` | PostgreSQL password file; database and user are `dgp` |
| `DGP_DB_CA_FILE` | CA certificate used with `sslmode=verify-full` |
| `DGP_BOOTSTRAP_TOKEN_FILE` | File containing a 64-character hexadecimal operator secret |
| `DGP_STATE_KEY_FILE` | Container entrypoint reads this into `DGP_STATE_KEY` for TOML interpolation |

The app requires an HTTPS origin, inbound TLS and secure cookies. Protocol plugins
are refused until DGP has its own authentication adapter. Secret values and SQL
diagnostics are never deliberately logged by DGP. The API does not expose audit
history yet; operators can inspect the `audit_event` table directly.

Development data survives `docker compose down`. `docker compose down -v`
permanently deletes that project's directory and secrets; it is not an upgrade or
certificate renewal command. Backup/restore and automatic recycle expiry remain
future milestones.
