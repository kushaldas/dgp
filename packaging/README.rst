DGP Linux client packages
=========================

The dgp-client package provides dgpctl, dgp-unixd, dgp-unixd-tasks,
dgp-authorized-keys, dgp-mail-sender, NSS/PAM modules and the TPM helper.
It uses the operating system's Python 3.12+ and python3-cryptography 41+;
it does not bundle an interpreter or download Python dependencies on installation.
Packager: Kushal Das <mail@kushaldas.in>.

Build from the repository root with Docker and just::

    just deb                 # Debian 13
    just deb ubuntu24.04
    just rpm                 # Fedora 44
    just rpm almalinux10
    just packages            # all four
    just test-client         # native tests against a real HTTPS directory

The equivalent commands without just are ``sh scripts/build-package.sh deb
debian13`` and ``sh scripts/build-package.sh rpm fedora44``. Artifacts are exported
under ``dist/<distribution>/`` only after clean-container installation, runtime,
upgrade, configuration-preservation and removal checks pass. Packages are unsigned.
The build uses the Docker target architecture; each distribution needs its own
package build. Newer distribution releases require rebuilding against their
Python ABI and native libraries; they are not covered by the baseline matrix.

Install the matching artifact using apt or dnf so dependencies are resolved::

    sudo apt install ./dist/debian13/dgp-client_*.deb
    sudo dnf install ./dist/fedora44/dgp-client-*.rpm

Executables are in /usr/bin, Python modules in the distribution's module path,
NSS/PAM modules in its native library path, and dgp-tpm in /usr/libexec.
Configure /etc/dgp/unixd.toml, install the trusted CA, and select allowed POSIX
login groups before enabling services::

    sudo systemctl enable --now dgp-unixd-tasks.service dgp-unixd.service

Installation never enables services or edits NSS/PAM login policy. Examples are
under /usr/share/doc/dgp-client/pam. Active services are restarted on upgrade;
locally edited configuration is preserved. Removal stops/disables services and
leaves cache keys and home directories intact. DEB removal retains configuration
until purge; RPM retains modified configuration as .rpmsave. The mail sender is
provided as a command, without installing or enabling a worker service.

Systemd lifecycle hooks are included, but container checks do not boot systemd
or validate enforcing SELinux policy. Consult docs/integrations/unix.rst for
directory provisioning, login-policy integration and host validation.

The repository does not currently declare a source license. RPM metadata uses
LicenseRef-Unspecified; packaging does not grant additional license rights.
