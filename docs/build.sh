#!/bin/sh
# Build the uv-managed Sphinx manual entirely inside an isolated container.
set -eu
cd "$(dirname "$0")/.."
image=${DGP_DOCS_IMAGE:-dgp-docs:dev}
docker build -f docs/Dockerfile -t "$image" .
mkdir -p docs/_build
docker run --rm --network none \
    --user "$(id -u):$(id -g)" \
    -e HOME=/tmp -e UV_CACHE_DIR=/tmp/uv-cache \
    -v "$PWD/docs/_build:/docs/_build" \
    "$image" -E -a -b html . _build/html
docker run --rm --network none \
    --user "$(id -u):$(id -g)" \
    -e HOME=/tmp -e UV_CACHE_DIR=/tmp/uv-cache \
    -v "$PWD/docs/_build:/docs/_build:ro" \
    --entrypoint uv "$image" run --locked --no-sync python tools/check_html.py _build/html
