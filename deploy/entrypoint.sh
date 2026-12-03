#!/bin/sh
# Read the runtime state secret from its mounted file without logging its value.
set -eu
# The standalone relying-party tool has no application database or state secret.
if [ "${1:-}" = oidc-test ]; then
    shift
    exec dgp-oidc-test "$@"
fi
# Tunnelbana's TOML only interpolates ${ENV}, so the key must reach `dgp` through
# its environment. It is set here, not in the container configuration, so
# `docker inspect` does not show it, and `exec` leaves no shell holding a copy.
DGP_STATE_KEY=$(cat "${DGP_STATE_KEY_FILE:?}")
export DGP_STATE_KEY
# Optionally add a mounted Valkey password to a credential-free DGP_VALKEY_URL.
if [ -n "${DGP_VALKEY_PASSWORD_FILE:-}" ]; then
    password=$(cat "$DGP_VALKEY_PASSWORD_FILE")
    url=${DGP_VALKEY_URL:-redis://valkey/}
    case $url in
        *://*@*) echo 'DGP_VALKEY_URL already has credentials' >&2; exit 1 ;;
    esac
    # Development passwords are hexadecimal; percent-encode anything else first.
    DGP_VALKEY_URL="${url%%://*}://:${password}@${url#*://}"
    export DGP_VALKEY_URL
    unset password url
fi
exec dgp "$@"
