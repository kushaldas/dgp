Container builds and acceptance tests
=====================================

All application tests, builds and checks run in containers. Host Python/Rust
installation is unnecessary. Do not run two copies of the integrated harness or
mutate a shared test image while another run depends on it.

Full harness
------------

From the repository root::

    sh scripts/test.sh

The harness creates the isolated ``dgp-test`` project with PostgreSQL 18, a local
CA and disposable secrets. HTTPS uses host port 18443 and LDAPS 13636 by default;
``DGP_TEST_PORT`` and ``DGP_TEST_LDAP_PORT`` override these. Its cleanup removes
its test data/secrets and retains compilation caches. Existing developer data and
unrelated containers are not test fixtures.

The sequence covers:

1. Upstream source-fingerprint check, rustfmt, Clippy with warnings denied, Rust
   tests and rustdoc with warnings denied.
2. Application release image, followed by Python 3.15/uv/Chromium acceptance
   images that copy its exact ``dgp-oidc-test`` binary.
3. API, browser, PostgreSQL and real protocol integration tests.
4. A separate disposable mount-capable home-test client.
5. Native Ubuntu, Fedora and AlmaLinux NSS/PAM clients.
6. Separate authentication stdout and diagnostic stderr inspection, actual verified
   OTLP export and collector outage.
7. Database verification, declarative SIGHUP/startup reconciliation, application
   restart persistence, database outage and connection-pool recovery.

No test disables HTTPS verification. LDAP, SMTP, RADIUS, SSH and source-directory
fixtures run real local processes inside test containers, not host services.
The OAuth tester runs against both DGP and an independent TLS provider with real
ECDSA signatures and deliberately invalid claims. Its callback/browser traffic
uses the same generated CA.
Software-TPM tests use isolated TPM instances and do not expose the host TPM.
Privileged bind-mount tests mount no host homes and expose no Docker socket.

Focused Rust checks
-------------------

Use the existing tooling service after building it::

    docker compose build init
    docker compose --profile test run --rm --no-deps --entrypoint cargo checks fmt --all --check
    docker compose --profile test run --rm --no-deps --entrypoint cargo checks test --locked

``scripts/checks.sh`` is the authoritative full Rust check sequence. The tools
mount the DGP checkout and read-only sibling Tunnelbana tree with named Cargo and
target caches. Rust and Python dependency versions are recorded in ``Cargo.lock``
and ``uv.lock``. Python 3.13 inside the application image serves Tunnelbana's
embedded runtime; it is independent of the Python 3.15 client/test environment.

Focused acceptance work
-----------------------

The test entrypoint selects scenarios by environment; arbitrary arguments appended
to the Compose service do not replace its selection logic. Use ``PYTEST_ADDOPTS``
for pytest selection within the isolated test lifecycle, and retain required
monitoring/restart-sentinel setup if running the harness's post-test phases.
Do not omit database or protocol verification for a feature that depends on them.

Coverage boundaries
-------------------

Native Linux containers exercise real NSS/PAM libraries, local-account fallback,
revocation, offline behavior and collisions. They do not boot systemd. The suite
covers inactive SELinux handling, not enforcing host-policy correctness. Non-Linux
NSS/PAM adapters remain pending. A passing container test is evidence for its
scenario, not a claim that every target feature or production deployment is complete.

Documentation validation
------------------------

The manual has its own uv project and isolated image::

    sh docs/build.sh

It runs Sphinx with warnings as errors and checks generated HTML links. See
:doc:`documentation`; it does not start application or database containers.

Inbound federation acceptance
-----------------------------

``tests/test_federation.py`` uses an independent signed TLS provider reachable
through the test service alias. The main Compose test invocation uses
``--use-aliases`` and the disposable CA covers that hostname. Cases exercise
subject/cookie binding, invalid claims and signatures, concurrent callbacks, live
authority withdrawal during outbound calls, fresh step-up, source ownership,
persistent limits, private CLI inputs, experimental enrollment and downstream
browser OAuth continuation. No provider token or user secret is a test artifact.

Custom directory acceptance
---------------------------

``tests/test_extensions.py`` covers typed auxiliary fields, class dependencies,
transactional revisions, live field projections, separated schema/profile/data
authority, protected groups, source-owned fields, service-token ceilings,
recycled-record validation and structured CLI operations against PostgreSQL.

Native FreeBSD
--------------

``sh scripts/test-freebsd.sh`` runs a separate Compose project and a FreeBSD
15.1 QEMU/KVM guest inside its Docker runner. It requires ``/dev/kvm`` on amd64;
all native builds and tests remain inside the container/guest. The first run
prepares stable Python 3.15.2 and native dependencies. Later runs retain the
provisioning cache but create a fresh test overlay. See :doc:`../integrations/freebsd`
for coverage, cache handling and the Linux/native split.
