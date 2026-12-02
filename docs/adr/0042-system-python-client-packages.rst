ADR 0042: System Python clients and distribution packages
======================================================================

Status: Accepted; supersedes the Python-version/dependency selection in ADR 0031.

Context
-------

Ubuntu 24.04 and AlmaLinux 10 provide Python 3.12; Debian 13 provides Python 3.13
and Fedora 44 provides Python 3.14. Requiring Python 3.15 for the clients forced
an unnecessary separate runtime. The client uses Python 3.12-compatible APIs and
the Unix cache only needs AES-GCM from cryptography, available in the supported
distribution packages.

Decision
--------

Support Python 3.12+ and cryptography 41+ in the client package, retaining stable
Python 3.15 support. Use distribution Python, cryptography and build dependencies
in the native acceptance matrix. Add Debian 13 to that matrix and execute the
installed CLI as well as native NSS/PAM. Keep the independent uv/Playwright and
uv/Sphinx environments at Python 3.15.

Build a native-architecture dgp-client DEB/RPM per target distribution in Docker.
Include the existing client entrypoints, native NSS/PAM/TPM tools, systemd units,
configuration and PAM examples. Use /usr paths and OS-managed runtime dependencies;
never download an interpreter or Python dependencies during installation.
Declare Kushal Das <mail@kushaldas.in> as maintainer/packager.

Do not enable services or edit local NSS/PAM policy on installation. Preserve
modified configuration on upgrade and cache keys/homes on removal. Validate package
installation, runtime, upgrade and removal in clean containers before exporting
artifacts through just targets. Validate real HTTPS/native behavior separately
against an isolated directory server on all four distributions.

Consequences
------------

Operators can install clients with their normal package manager and receive Python
and cryptography security fixes from their distribution. Native libraries and
RPM Python ABI dependencies require rebuilding for each distribution release.
Container checks cover runtime and package transactions, but do not prove systemd
or enforcing SELinux behavior on a booted host. Source-license metadata remains
unspecified until the author declares a license.
