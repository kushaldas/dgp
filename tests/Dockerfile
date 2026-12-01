FROM python:3.15-trixie
COPY --from=ghcr.io/astral-sh/uv:latest /uv /usr/local/bin/uv
WORKDIR /tests
COPY pyproject.toml uv.lock ./
RUN uv sync --locked \
    && uv run playwright install --with-deps chromium \
    && apt-get update && apt-get install -y --no-install-recommends libnss3-tools \
    && rm -rf /var/lib/apt/lists/*
COPY tests/ ./tests/
COPY client/ ./client/
COPY migrations/ ./migrations/
ENTRYPOINT ["sh", "/tests/tests/entrypoint.sh"]
