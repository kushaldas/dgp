# The upstream verifier and query tool are pinned to the server's WebAuthn version.
FROM rust:1-trixie AS build
COPY tooling/vendor /build
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/tmp/fido-build \
    CARGO_TARGET_DIR=/tmp/fido-build cargo build --locked --release --manifest-path /build/fido-mds-tool-0.6.2/Cargo.toml \
    && cp /tmp/fido-build/release/fido-mds-tool /usr/local/cargo/bin/fido-mds-tool
FROM python:3.15-slim-trixie
COPY --from=build /usr/local/cargo/bin/fido-mds-tool /usr/local/bin/fido-mds-tool
COPY tooling/mds.blob.jwt /usr/share/dgp/mds.blob.jwt
COPY tooling/dgp-mds.py /usr/local/bin/dgp-mds
# A successful exit from fido-mds-tool alone does not establish successful parsing.
RUN python /usr/local/bin/dgp-mds query --bundled 'status gte valid' > /tmp/roots.json \
    && rm /tmp/roots.json
USER 10001:10001
ENTRYPOINT ["python", "/usr/local/bin/dgp-mds"]
