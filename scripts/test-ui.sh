#!/bin/sh
# Browser-only acceptance in an isolated database, with verified TLS throughout.
set -eu
cd "$(dirname "$0")/.."
export COMPOSE_PROJECT_NAME=dgp-ui-test
export DGP_TEST_URL=https://app.test:8443
export DGP_ORIGIN=$DGP_TEST_URL
# Fixture trust anchors and upstream providers run on the private Compose network.
export DGP_OUTBOUND_ALLOW_PRIVATE_NETWORKS=true
export DGP_PORT=${DGP_TEST_PORT:-18443}
export DGP_LDAP_PORT=${DGP_TEST_LDAP_PORT:-13636}
DGP_ENTRY_MIGRATIONS=$(mktemp -d /tmp/dgp-ui-tests.XXXXXX)
export DGP_ENTRY_MIGRATIONS
chmod 755 "$DGP_ENTRY_MIGRATIONS"
cleanup() {
    result=$?
    trap - EXIT INT TERM
    if [ "$result" -ne 0 ]; then docker compose logs --tail=80 app migrate db; fi
    docker compose --profile test down --remove-orphans
    docker volume rm dgp-ui-test_postgres dgp-ui-test_secrets dgp-ui-test_valkey dgp-ui-test_dev-ca dgp-ui-test_telemetry-secrets dgp-ui-test_valkey-secrets >/dev/null 2>&1 || true
    rm -rf "$DGP_ENTRY_MIGRATIONS"
    exit "$result"
}
trap cleanup EXIT INT TERM
mkdir -p tests/snapshots test-results/ui
snapshot_mode=ro
if [ "${DGP_UPDATE_SNAPSHOTS:-0}" = 1 ]; then snapshot_mode=rw; fi
docker compose build init app
docker compose build tests
docker compose up -d --wait app
docker compose --profile test run --rm --no-deps --use-aliases \
    -e DGP_UI_ONLY=1 -e DGP_UPDATE_SNAPSHOTS="${DGP_UPDATE_SNAPSHOTS:-0}" \
    -e PYTEST_ADDOPTS="${DGP_UI_PYTEST_ADDOPTS:-}" \
    -v "$PWD/tests/snapshots:/tests/tests/snapshots:$snapshot_mode" \
    -v "$PWD/test-results/ui:/tests/test-results" tests
