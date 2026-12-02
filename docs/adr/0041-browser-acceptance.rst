ADR 0041: Browser workflows and reproducible presentation checks
======================================================================

Status: Accepted

Context
-------

API acceptance does not prove that a person can finish a workflow through the
portal. Chromium-only execution also misses differences in certificate trust,
rendering, focus behavior and navigation across browser engines.

Decision
--------

Run Python/pytest Playwright browser fixtures in Chromium, Firefox and WebKit.
Keep API-only scenarios single-run. Mark the three DevTools virtual WebAuthn
scenarios Chromium-only, with explicit skips in the other engines. Reuse the
real HTTPS server, PostgreSQL and ordinary authorization/session boundaries.
Trust the disposable CA through each browser's supported trust mechanism; do
not turn off certificate verification or the application's CSP.

Provide a separate container-only UI harness selected by browser/page fixture
usage. It owns an isolated Compose database and secrets. Keep the integrated
harness authoritative for protocol, native-client and restart/outage coverage.

Exercise the previously missing profile, session, password/TOTP enrollment,
application-launch and recovery-code-revocation workflows through browser
controls. Verify both visible outcomes and persisted server state, including
permissions, stale writes, live membership withdrawal and revoked sessions.
Delay OAuth sign-in submission until the authorization request establishes its
continuation. A browser test holds that request pending and checks both keyboard
submission and the eventual consent flow.

Use a locally installed, lockfile-pinned axe-core scanner for automated WCAG
A/AA checks, alongside keyboard tests and mobile/desktop reflow assertions.
Store engine-specific PNG baselines for synthetic, secret-free screens. Mask
variable identifiers and authorization codes. Missing baselines, image-size
changes and significant pixel differences fail ordinary runs. Regeneration is
explicit and requires visual review followed by a comparison run. Retain visual
failure artifacts; keep authentication traces, videos and screenshots off.

Consequences
------------

The tests catch browser-specific workflow failures and presentation regressions
without changing the simple white portal design. Narrow layouts must wrap action
buttons and long identifiers instead of introducing horizontal scrolling.
Browser/font upgrades can require intentional baseline updates. Pixel comparisons
and automated accessibility scans supplement manual hardware-authenticator,
screen-reader and usability testing; they do not prove complete accessibility
or support for every browser/operating-system combination.
