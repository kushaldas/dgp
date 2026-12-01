# Independent documentation tooling; no application/database/test containers.
FROM python:3.15-slim-trixie
COPY --from=ghcr.io/astral-sh/uv:latest /uv /usr/local/bin/uv
ENV UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
WORKDIR /docs
COPY docs/pyproject.toml docs/uv.lock ./
RUN uv sync --locked --no-dev
COPY docs/ ./
RUN uv run --locked --no-sync python tools/generate_reference.py --check
ENTRYPOINT ["uv", "run", "--locked", "--no-sync", "sphinx-build", "-n", "-W", "--keep-going"]
CMD ["-b", "html", ".", "_build/html"]
