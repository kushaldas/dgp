# DGP

DGP is an identity directory built on the sibling `../tunnelbana` application
runtime, SeaORM 2.0.4, and PostgreSQL 18.

Implemented areas include people and service accounts, nested groups and delegated
management, inherited policies, staged passkeys and password/TOTP credentials,
read-only sessions with reauthentication for writes, PII projections and revocable
API tokens. The account portal uses simple white pages; advanced administration
is available through the Python CLI and documented HTTP API.

Integrations include OAuth/OIDC code, device and service grants, explicit inbound
OIDC federation, a standalone HTTPS registration tester, TLS LDAP, RADIUS, source
synchronization and POSIX/SSH host access. Typed custom schema and field access
profiles, declarative metadata, maintenance commands, monitoring, branding and
queued email with opt-in recovery/signup are also implemented. The status manual
records each area's supported behavior and limits.

The files in [features/](features/README.md) describe the target platform. They
are specifications, **not claims of implemented functionality**. See the
[implementation status](docs/implementation.md), [API contract](docs/api.md), and
[architecture decisions](docs/adr/README.md).

Features 14, 17, 18, 24 and 25 are deferred for separate work. The existing
recoverable person-delete operation and baseline TLS/container setup remain part
of this foundation; the deferred chapters will not be expanded for now.

## Documentation

The full user, administrator and developer manual is written in reStructuredText
under [docs/](docs/README.rst), using Sphinx and `sphinx_rtd_theme`.
Its Python 3.15 dependencies are managed by a separate uv project and lockfile.
Build it with:

```sh
sh docs/build.sh
```

This runs `uv run --locked --no-sync sphinx-build` in an isolated container with
warnings treated as errors. Open `docs/_build/html/index.html` afterward.
The manual covers implemented workflows and records remaining and deferred work.

## Local development

Prerequisites: Docker with Compose, and the existing Tunnelbana checkout beside
this repository. Nothing needs to be installed in host Python or Rust.
Tunnelbana must provide its reusable `ServerBuilder` library. This milestone uses
commit `4acc538ada14b289b4c29006dc3d94368baf8987`; DGP does not modify it. Cargo uses this path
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

Provision the first named people and platform administrators with the generated
bootstrap bearer from `/run/dgp/bootstrap-token`. Retrieve it into a protected
terminal using `docker compose exec app cat /run/dgp/bootstrap-token`. Create their
person records, assign `idm_admins` or `system_admins`, and issue credential-reset
invitations so they enroll their own credentials. Named sessions and service tokens
then use the same directory API. `POST /api/v1/bootstrap/complete` persistently
retires the bootstrap credential once both administrative roles have enrolled.

The schema also creates `admin` (platform) and `idm_admin` (people) as emergency
accounts with stable UUIDs and **no default passwords or credentials**. Enroll
these through the same credential-reset ceremonies before retiring bootstrap, or
later through an authorized people administrator. Keep their credentials offline
and use named accounts for everyday work. Their names, identities and respective
role memberships are protected; account validity and authentication policies still
apply. Merely creating these accounts does not satisfy bootstrap retirement.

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
and Python 3.15/uv/Playwright test images; tests against PostgreSQL 18; restarts the
application and checks persistence and declarative SIGHUP reloads; tests real
OTLP export over HTTPS and separate denial logs; then checks collector and
database outages and recovery.
Its exit trap removes test containers and
test data/secrets, retaining compilation caches. Do not run two copies at once.
Override `DGP_TEST_PORT` if needed. No test disables HTTPS verification.

Run the browser workflows, accessibility scans and visual comparisons separately:

```sh
sh scripts/test-ui.sh
```

This uses Chromium, Firefox and WebKit in an isolated `dgp-ui-test` project.
Virtual passkey tests require Chromium. Screenshot differences are retained in
`test-results/ui/visual/`; see [the testing guide](docs/development/testing.rst)
for coverage, focused selection and explicit baseline updates.

Native FreeBSD NSS/OpenPAM and rc.d acceptance runs in a QEMU/KVM guest inside
a separate Docker runner:

```sh
sh scripts/test-freebsd.sh
```

This requires amd64 `/dev/kvm`. Each run uses a fresh guest overlay and retains
only the downloaded image/build environment in `dgp-freebsd-cache`. See
[the FreeBSD guide](docs/integrations/freebsd.rst) for setup and coverage.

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
| `DGP_ORIGIN` | Exact public HTTPS origin for WebAuthn and browser writes |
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

Named users can enroll through `/ui/reset`, then use `/ui` for passkey or
password/TOTP sign-in. Sessions start read-only; **Enable changes** reauthenticates
with the original credential. Credential edits have explicit commit/cancel controls.
Set `DGP_ORIGIN` to the exact HTTPS origin users visit before enrolling passkeys.

The Python 3.12+ client lives in `client/` (`uv tool install ./client`). Python 3.15
remains supported. Linux packages use distribution Python and cryptography.
Build tested DEB/RPM packages with `just deb`, `just deb ubuntu24.04`, `just rpm`,
or `just rpm almalinux10`; artifacts appear under `dist/<distribution>/`.
See [Linux packaging](docs/development/packages.rst) for installation and checks.
Configure
`~/.config/dgp/client.toml` with `uri` and `ca_path`, or use `DGP_URL` and `DGP_CA`.
`dgpctl login --name alice`, `dgpctl reauth`, and `dgpctl person list -o json` share
the portal's session and authorization rules. Service automation can set
`DGP_API_TOKEN`. Interactive API documentation is available at `/docs`; download
the versioned specification from `/openapi.json`.

OIDC applications use per-client issuers, code/S256 PKCE, a white consent page,
live directory scopes and persisted single-use refresh tokens. Configure them
with `dgpctl system oauth2`; see [the API contract](docs/api.md#openid-connect)
and [ADR 0010](docs/adr/0010-directory-owned-oidc.md).

The application image also includes an independent OIDC registration tester:
`docker run --rm dgp:dev oidc-test --help`. Configure trusted callback TLS and
provider registration using `config/oidc-test.toml.example`; the complete guide
is in `docs/integrations/oidc.rst`.
