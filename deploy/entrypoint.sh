#!/bin/sh
# Read the runtime state secret from its mounted file without logging its value.
set -eu
DGP_STATE_KEY=$(cat "${DGP_STATE_KEY_FILE:?}")
export DGP_STATE_KEY
exec dgp "$@"
