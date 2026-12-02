# syntax=docker/dockerfile:1
FROM rust:1-trixie AS tools
RUN rustup component add rustfmt clippy
RUN apt-get update && apt-get install -y --no-install-recommends \
    python3.13-dev openssl ca-certificates curl clang mold \
    && rm -rf /var/lib/apt/lists/*
# Match the repository's compiler wrapper without depending on a host install.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    cargo install sccache --version 0.20.1 --locked --no-default-features
ENV PYO3_PYTHON=/usr/bin/python3.13
WORKDIR /workspace/dgp

FROM tools AS build
# The named context preserves the sibling paths used in Cargo.toml.
COPY --from=tunnelbana . /workspace/tunnelbana
# Only compile inputs invalidate the Rust layer; Python test/source fixtures do not.
COPY Cargo.toml Cargo.lock ./
COPY .cargo/ ./.cargo/
COPY src/ ./src/
COPY migrations/ ./migrations/
COPY docs/openapi.json docs/tunnelbana-source.sha256 ./docs/
COPY web/ ./web/
RUN sha256sum --quiet -c docs/tunnelbana-source.sha256
# Copied source timestamps can precede cached artifacts from another build.
# Refresh local source mtimes so Cargo cannot mistake an older snapshot for
# the current checkout; registry dependencies remain cached.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/workspace/dgp/target,sharing=locked \
    --mount=type=cache,target=/workspace/dgp/.build-cache/sccache,sharing=locked \
    find src ../tunnelbana/crates ../tunnelbana/vendor -type f -name '*.rs' -exec touch {} + \
    && cargo build --locked --release && cp target/release/dgp target/release/dgp-oidc-test /usr/local/bin/

FROM debian:trixie-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl python3.13 libpython3.13 \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 dgp \
    && useradd --uid 10001 --gid dgp --no-create-home dgp
WORKDIR /app
COPY --from=build /usr/local/bin/dgp /usr/local/bin/dgp-oidc-test /usr/local/bin/
COPY config/ /app/config/
COPY web/ /app/web/
COPY deploy/entrypoint.sh /usr/local/bin/dgp-entrypoint
USER 10001:10001
EXPOSE 8443 3636
ENTRYPOINT ["sh", "/usr/local/bin/dgp-entrypoint"]
