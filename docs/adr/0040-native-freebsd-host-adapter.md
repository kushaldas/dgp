# ADR 0040: Native FreeBSD host adapter and isolated VM acceptance

Status: Accepted

## Context

The host integration includes FreeBSD. Its nsswitch registration ABI, passwd
metadata, OpenPAM control syntax, peer credentials and filesystem APIs differ
from Linux. A Linux container cannot validate those native contracts.

## Decision

Use a small FreeBSD registration wrapper around the existing bounded NSS JSON
transport and caller-buffer parsers. Local passwd records fall through to the
native files backend to retain login class, expiry and password-change metadata;
synthetic zero-expiry local records would bypass account policy. Native group
membership callbacks preserve buffer sizing and retry behavior.

Keep the DGP OpenPAM account module required. Its explicit local_fallback option
ignores the directory gate only for a locally resolved account; if the daemon is
unavailable, recognize only actual /etc/passwd names. The following required
pam_unix check enforces native expiry. Directory denial never falls through to a
successful local account check, and only directory authorization marks a PAM
session for privileged home preparation.

Use getpeereid for socket authority, native rc.d/daemon supervision, and nullfs
for bind-style homes. Mount paths have root-controlled ancestors and must match
opened final entries. Existing kernel mounts are checked for repeated sessions.
FreeBSD home publication atomically reserves the destination before replacing
that owned reservation with the private staged directory. Failure leaves a
root-owned reservation; no user-controlled directory can replace it.

Run native acceptance in a checksum-pinned FreeBSD 15.1 QEMU/KVM guest inside a
Docker runner. Private SSH and guest ports remain within the runner. Cache the
base and build environment, but create a new overlay for every test run. Build
stable Python 3.15.2 when the package branch does not provide it. Client runtime
dependencies remain constrained by the repository uv lock. Use a separate
PostgreSQL 18/HTTPS Compose project; never modify host PAM, NSS, accounts or homes.

## Validation

Native FreeBSD 15.1-RELEASE-p7 acceptance passed 11 scenarios under Python 3.15.2:
lookup/enumeration and buffer retries; supplementary groups; directory/local PAM;
native local expiry; live membership denial; offline limits; collisions; nonroot
peer rejection; symlink/nullfs homes, stale mounts and conflicting publication;
and rc.d startup/health/restart/stop. The fresh-overlay runner verifies installed
client bytes against the current source, even when reusing compiled dependencies.

The full Linux/server harness passed 364 API/browser cases, six Rust tests, two
real bind-mount cases, native Ubuntu/Fedora/AlmaLinux clients and all monitoring,
restart and outage checks. Strict uv/Sphinx validation covers 35 HTML pages.
No result from QEMU is substituted for Linux coverage. The guest emitted an
optional OpenSSL legacy-provider warning; the required AES-GCM and scrypt cache
operations passed. The Linux suite retains its existing aiosmtpd deprecation
warning. Neither warning is a compiler or Sphinx diagnostic.

Native acceptance caught two rc.d integration details: reserve the rc framework
`*_program` variable for its own command override, and use `daemon -f` so a supervised
child cannot retain the service caller's standard streams. The configurable Python
entrypoint setting is therefore `*_executable`; the supervisor owns its PID file.

## Consequences

The supported non-Linux adapter is FreeBSD, not every Unix ABI. FreeBSD tests use
the encrypted software key backend; Linux retains tested TPM support. The runner
requires amd64 KVM and has a substantial first-run download/build cost. Native
package repositories can change; the cached environment is explicitly disposable.
Linux systemd boot and enforcing-SELinux deployment validation remain separate
from the native library/container acceptance performed here.
