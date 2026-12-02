FROM node:24-trixie-slim AS accessibility
WORKDIR /axe
COPY tests/browser-tools/package*.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund

FROM python:3.15-trixie
COPY --from=ghcr.io/astral-sh/uv:latest /uv /usr/local/bin/uv
WORKDIR /tests
COPY pyproject.toml uv.lock ./
RUN uv sync --locked \
 && uv run playwright install --with-deps chromium firefox webkit \
    && apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
       libargon2-1 libtss2-dev pkg-config tpm2-tools swtpm libnss3-tools build-essential libjson-c-dev libpam0g-dev pamtester ldap-utils openssh-server openssh-client \
       freeradius freeradius-rest freeradius-utils eapoltest slapd python3-ldap 389-ds-base \
    && rm -rf /var/lib/apt/lists/*
# Native NSS/PAM adapters and real RADIUS/LDAP source processes remain container-only.
COPY unix/ ./unix/
RUN make -C unix CPPFLAGS='-DDGP_SOCKET=\"/tmp/dgp-unixd.sock\"' \
    && cp unix/libnss_dgp.so.2 /lib/$(gcc -dumpmachine)/libnss_dgp.so.2 \
    && mkdir -p /usr/local/libexec && cp unix/dgp-tpm /usr/local/libexec/dgp-tpm \
    && cp unix/pam_dgp.so /lib/$(gcc -dumpmachine)/security/pam_dgp.so
COPY --from=dgp:dev /usr/local/bin/dgp-oidc-test /usr/local/bin/dgp-oidc-test
# Test edits must not reinstall distribution packages or rebuild native adapters.
COPY tests/ ./tests/
COPY --from=accessibility /axe/node_modules/axe-core/axe.min.js /tests/axe.min.js
COPY client/ ./client/
COPY migrations/ ./migrations/
COPY radius/ ./radius/
COPY sync/ ./sync/
ENTRYPOINT ["sh", "/tests/tests/entrypoint.sh"]
