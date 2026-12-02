# Build and test packages inside Docker, then export them under dist/.
default:
    @just --list

# Debian 13+ (default) or Ubuntu 24.04+, using distribution Python.
deb distro="debian13":
    sh scripts/build-package.sh deb {{quote(distro)}}

# Fedora 44+ (default) or AlmaLinux 10+, using distribution Python.
rpm distro="fedora44":
    sh scripts/build-package.sh rpm {{quote(distro)}}

# All four supported distribution baselines, including package lifecycle tests.
packages: (deb "debian13") (deb "ubuntu24.04") (rpm "fedora44") (rpm "almalinux10")

# Real directory/NSS/PAM acceptance with each distribution's system Python.
test-client:
    sh scripts/test-client.sh

docs:
    sh docs/build.sh
