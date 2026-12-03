#!/bin/sh
# Native compatibility acceptance against an isolated, real HTTPS directory.
set -eu
cd "$(dirname "$0")/.."
export COMPOSE_PROJECT_NAME=dgp-client-test
export DGP_TEST_URL=https://app.test:8443
export DGP_ORIGIN=$DGP_TEST_URL
export DGP_PORT=${DGP_TEST_PORT:-18443}
export DGP_LDAP_PORT=${DGP_TEST_LDAP_PORT:-13636}
DGP_ENTRY_MIGRATIONS=$(mktemp -d /tmp/dgp-client-tests.XXXXXX)
export DGP_ENTRY_MIGRATIONS
chmod 755 "$DGP_ENTRY_MIGRATIONS"
cleanup() {
    result=$?
    trap - EXIT INT TERM
    if [ "$result" -ne 0 ]; then docker compose logs --tail=80 app migrate db; fi
    docker compose --profile test down --remove-orphans
    docker volume rm dgp-client-test_postgres dgp-client-test_secrets dgp-client-test_valkey dgp-client-test_dev-ca dgp-client-test_telemetry-secrets dgp-client-test_valkey-secrets >/dev/null 2>&1 || true
    rm -rf "$DGP_ENTRY_MIGRATIONS"
    exit "$result"
}
trap cleanup EXIT INT TERM
docker compose build init app
docker compose build unix-debian-tests unix-ubuntu-tests unix-fedora-tests unix-almalinux-tests
docker compose up -d --wait app
for distro in debian ubuntu fedora almalinux; do
    docker compose --profile test run --rm "unix-$distro-tests"
done
