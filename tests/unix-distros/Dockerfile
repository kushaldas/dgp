# Each adapter is compiled and loaded by its distribution's real libc and PAM.
ARG DGP_BASE=ubuntu
FROM ubuntu:24.04 AS ubuntu
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends gcc make libjson-c-dev libpam0g-dev libpam-modules libpam-runtime python3 python3-cryptography passwd util-linux ca-certificates && rm -rf /var/lib/apt/lists/*
FROM fedora:44 AS fedora
RUN dnf install -y gcc make json-c-devel pam-devel python3 python3-cryptography shadow-utils util-linux authselect && dnf clean all && authselect select local --force
FROM almalinux:10 AS almalinux
RUN dnf install -y gcc make json-c-devel pam-devel python3 python3-cryptography shadow-utils util-linux authselect && dnf clean all && authselect select local --force

FROM ${DGP_BASE} AS test
ARG DGP_DISTRO=ubuntu
ENV DGP_TEST_DISTRO=${DGP_DISTRO}
COPY --from=ghcr.io/astral-sh/uv:latest /uv /usr/local/bin/uv
COPY client/ /opt/dgp/client/
COPY pyproject.toml uv.lock /opt/dgp/locked/
# Install the actual client package under its supported Python version; constrain
# optional runtime dependencies to the same lock used by the acceptance suite.
RUN uv venv --python 3.15 /opt/dgp/venv \
    && uv export --directory /opt/dgp/locked --locked --no-hashes --no-emit-project --format requirements-txt --output-file /tmp/dgp-constraints.txt \
    && uv pip install --python /opt/dgp/venv/bin/python --constraint /tmp/dgp-constraints.txt "/opt/dgp/client[unix]"
COPY unix/ /opt/dgp/unix/
COPY unix/pam/ /opt/dgp/pam/
COPY tests/unix-distros/pam_probe.c tests/unix-distros/smoke.py /opt/dgp/
RUN make -C /opt/dgp/unix libnss_dgp.so.2 pam_dgp.so CPPFLAGS='-DDGP_SOCKET=\"/run/dgp-host-test/unixd.sock\"' \
    && if [ "$DGP_TEST_DISTRO" = ubuntu ]; then libdir=/usr/lib/$(gcc -dumpmachine); else libdir=/usr/lib64; fi \
    && cp /opt/dgp/unix/libnss_dgp.so.2 "$libdir/" && cp /opt/dgp/unix/pam_dgp.so "$libdir/security/" \
    && gcc -O2 -Wall -Wextra -Werror -fstack-protector-strong /opt/dgp/pam_probe.c -lpam -o /usr/local/bin/dgp-pam-probe
ENTRYPOINT ["/opt/dgp/venv/bin/python", "/opt/dgp/smoke.py"]
