FROM python:3.15-trixie
COPY --from=ghcr.io/astral-sh/uv:latest /uv /usr/local/bin/uv
WORKDIR /tests
COPY pyproject.toml uv.lock ./
RUN uv sync --locked \
    && uv run playwright install --with-deps chromium \
    && apt-get update && apt-get install -y --no-install-recommends libnss3-tools build-essential libjson-c-dev libpam0g-dev pamtester ldap-utils openssh-server openssh-client \
    && rm -rf /var/lib/apt/lists/*
COPY tests/ ./tests/
COPY client/ ./client/
COPY migrations/ ./migrations/
ENTRYPOINT ["sh", "/tests/tests/entrypoint.sh"]

COPY unix/ ./unix/
RUN make -C unix CPPFLAGS='-DDGP_SOCKET=\"/tmp/dgp-unixd.sock\"' \
    && cp unix/libnss_dgp.so.2 /lib/$(gcc -dumpmachine)/libnss_dgp.so.2 \
    && cp unix/pam_dgp.so /lib/$(gcc -dumpmachine)/security/pam_dgp.so

# Real RADIUS and EAP clients run inside this test image, never on the host.
RUN apt-get update && apt-get install -y --no-install-recommends \
    freeradius freeradius-rest freeradius-utils eapoltest \
    && rm -rf /var/lib/apt/lists/*
COPY radius/ ./radius/
