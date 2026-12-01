#!/bin/sh
# Read the runtime state secret from its mounted file without logging its value.
set -eu
# The standalone relying-party tool has no application database or state secret.
if [ "${1:-}" = oidc-test ]; then
    shift
    exec dgp-oidc-test "$@"
fi
DGP_STATE_KEY=$(cat "${DGP_STATE_KEY_FILE:?}")
export DGP_STATE_KEY
exec dgp "$@"
