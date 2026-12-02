# Each adapter is compiled and loaded by its distribution's real libc and PAM.
ARG DGP_BASE=ubuntu
FROM debian:13 AS debian
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends gcc make libjson-c-dev libpam0g-dev libpam-modules libpam-runtime python3 python3-cryptography python3-pip python3-setuptools python3-wheel passwd util-linux ca-certificates && rm -rf /var/lib/apt/lists/*
FROM ubuntu:24.04 AS ubuntu
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends gcc make libjson-c-dev libpam0g-dev libpam-modules libpam-runtime python3 python3-cryptography python3-pip python3-setuptools python3-wheel passwd util-linux ca-certificates && rm -rf /var/lib/apt/lists/*
FROM fedora:44 AS fedora
RUN dnf install -y gcc make json-c-devel pam-devel python3 python3-cryptography python3-pip python3-setuptools python3-wheel shadow-utils util-linux authselect && dnf clean all && authselect select local --force
FROM almalinux:10 AS almalinux
RUN dnf install -y gcc make json-c-devel pam-devel python3 python3-cryptography python3-pip python3-setuptools python3-wheel shadow-utils util-linux authselect && dnf clean all && authselect select local --force

FROM ${DGP_BASE} AS test
ARG DGP_DISTRO=ubuntu
ENV DGP_TEST_DISTRO=${DGP_DISTRO}
COPY client/ /opt/dgp/client/
# This disposable container deliberately uses distribution Python/cryptography.
# No dependency resolution, downloaded interpreter or build isolation can mask
# incompatibilities with the OS packages.
RUN python3 -m pip install --break-system-packages --no-deps --no-build-isolation '/opt/dgp/client[unix]'
COPY unix/ /opt/dgp/unix/
COPY unix/pam/ /opt/dgp/pam/
COPY tests/unix-distros/pam_probe.c tests/unix-distros/smoke.py /opt/dgp/
RUN make -C /opt/dgp/unix libnss_dgp.so.2 pam_dgp.so CPPFLAGS='-DDGP_SOCKET=\"/run/dgp-host-test/unixd.sock\"' \
    && if [ "$DGP_TEST_DISTRO" = ubuntu ] || [ "$DGP_TEST_DISTRO" = debian ]; then libdir=/usr/lib/$(gcc -dumpmachine); else libdir=/usr/lib64; fi \
    && cp /opt/dgp/unix/libnss_dgp.so.2 "$libdir/" && cp /opt/dgp/unix/pam_dgp.so "$libdir/security/" \
    && gcc -O2 -Wall -Wextra -Werror -fstack-protector-strong /opt/dgp/pam_probe.c -lpam -o /usr/local/bin/dgp-pam-probe
ENTRYPOINT ["/usr/bin/python3", "/opt/dgp/smoke.py"]
