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
2. Application release image, followed by Python 3.15/uv/Playwright acceptance
   images that copy its exact ``dgp-oidc-test`` binary.
3. API, browser, PostgreSQL and real protocol integration tests.
4. A separate disposable mount-capable home-test client.
5. Native Debian, Ubuntu, Fedora and AlmaLinux NSS/PAM clients using system Python.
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
embedded runtime; it is independent of the Python 3.15 acceptance-test environment
and the Python 3.12+ client support range. Distribution clients deliberately use
their OS Python and cryptography packages rather than the acceptance lock.

Focused acceptance work
-----------------------

The test entrypoint selects scenarios by environment; arbitrary arguments appended
to the Compose service do not replace its selection logic. Use ``PYTEST_ADDOPTS``
for pytest selection within the isolated test lifecycle, and retain required
monitoring/restart-sentinel setup if running the harness's post-test phases.
Do not omit database or protocol verification for a feature that depends on them.

Coverage boundaries
-------------------

Browser workflows and presentation
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Run all browser scenarios without the native protocol and outage phases::

    sh scripts/test-ui.sh

This creates and removes the isolated ``dgp-ui-test`` database and secrets.
The disposable Linux/browser harnesses use ``https://app.test:8443`` inside
Docker, with a matching certificate and network alias. A qualified test hostname
allows all three engines to import real session cookies consistently.
It uses the same port overrides as the full harness. All browser tests run in
Chromium, Firefox and WebKit by default, both here and in ``scripts/test.sh``.
The three virtual WebAuthn authenticator scenarios use Chromium's DevTools API;
they are explicitly skipped in Firefox and WebKit. Real hardware/browser
authenticator interoperability still requires manual testing.

``--ui-only`` selects tests with a browser/page fixture, including indirectly
requested fixtures, so newly added browser tests join the focused harness
automatically. To narrow a run::

    DGP_UI_PYTEST_ADDOPTS='-k test_sessions_revoke_other_then_current' sh scripts/test-ui.sh

The browser suite covers profile permissions, saves and revision conflicts;
remote/current session revocation; initial password/TOTP enrollment, login and
step-up; recovery-code changes; application launching and live membership
withdrawal; credentials, SSH/machine passwords, application passwords and
network secrets; admin CRUD; identity verification; signup/recovery; and OAuth
consent, device authorization and federation. Setup may use authenticated APIs;
the behavior under test uses browser controls and checks persisted outcomes.
A delayed-authorization regression checks that sign-in stays disabled until the
OAuth continuation is ready, including keyboard submission.

``tests/test_ui_presentation.py`` checks public forms, account views, credential
editing, admin create forms and OAuth screens at 320px and 1280px widths. It runs
the pinned local axe-core WCAG A/AA rules through WCAG 2.2, checks horizontal
overflow/control bounds, and exercises keyboard focus, form validation and
navigation. Automated checks supplement manual screen-reader and usability
review; they do not establish complete WCAG conformance.

Visual regression baselines live in ``tests/snapshots/<browser>/``. The tests
compare actual rendered PNGs and fail on missing baselines, changed dimensions,
or more than 0.1% changed pixels beyond a small antialiasing tolerance. Baselines
are specific to the locked Playwright browsers and container fonts. Only
synthetic, secret-free screens are captured. Fixture names are stable; device
codes are checked against the real response, normalized only during capture,
and masked. Session timestamps are hidden during capture using CSSOM, preserving
the application's CSP. Hardware-model availability is explicitly provisioned so
focused and integrated runs render the same controls.
Authentication workflows do not record traces, videos or
screenshots. Failure comparisons are retained in ``test-results/ui/visual/`` by
the focused harness. Review expected/actual/diff images before updating::

    DGP_UPDATE_SNAPSHOTS=1 DGP_UI_PYTEST_ADDOPTS='-k test_ui_presentation' sh scripts/test-ui.sh

Inspect changed PNGs, then rerun without ``DGP_UPDATE_SNAPSHOTS`` to verify the
comparison. Do not use baseline regeneration to resolve unexplained failures.
Chromium trusts the test CA through NSS, Firefox through its certificate-install
policy, and WebKit through the system trust store. HTTPS verification stays on.

Native integration
~~~~~~~~~~~~~~~~~~

Run the four system-Python clients independently with ``just test-client`` or
``sh scripts/test-client.sh``. This creates an isolated ``dgp-client-test``
directory server, builds the native clients, and runs verified HTTPS CLI requests,
NSS/PAM, local fallback, revocation, offline cache and home preparation checks.
Python/cryptography versions appear in each result. Builds disable pip dependency
resolution and build isolation, so no downloaded interpreter or dependency can
hide incompatibility with the distribution packages.

``just packages`` additionally checks install, runtime, upgrade, modified config
preservation and removal of each DEB/RPM in a fresh distribution image. These
checks load the packaged native modules and start the installed daemon commands.
See :doc:`packages` for targets and artifacts.

Native Linux containers exercise real NSS/PAM libraries, local-account fallback,
revocation, offline behavior and collisions. They do not boot systemd. The suite
covers inactive SELinux handling, not enforcing host-policy correctness. Non-Linux
NSS/PAM adapters other than the separately tested FreeBSD adapter remain pending. A passing container test is evidence for its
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

These providers, and the trust anchor in ``tests/test_oidc_federation_op.py``,
are on the private Compose network. The application refuses non-public
outbound destinations by default, so ``scripts/test.sh`` and
``scripts/test-ui.sh`` export ``DGP_OUTBOUND_ALLOW_PRIVATE_NETWORKS=true`` for
the disposable stack. Set it yourself if you start the test stack by hand.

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
