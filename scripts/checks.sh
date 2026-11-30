#!/bin/sh
# Run only inside the Rust tooling container; fail immediately on any check.
set -eu
sha256sum --quiet -c docs/tunnelbana-source.sha256
cargo fmt --check
cargo clippy --locked --all-targets --no-deps -- -D warnings
cargo test --locked
RUSTDOCFLAGS='-D warnings' cargo doc --locked --no-deps
