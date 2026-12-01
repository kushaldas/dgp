#!/bin/sh
# A separate Compose project prevents tests from touching a developer's database.
# No tests run on the host. Preserve cache volumes but always remove test data.
set -eu
cd "$(dirname "$0")/.."
export COMPOSE_PROJECT_NAME=dgp-test
export DGP_ORIGIN=https://app:8443
export DGP_PORT=${DGP_TEST_PORT:-18443}
export DGP_LDAP_PORT=${DGP_TEST_LDAP_PORT:-13636}
# This host directory only carries fixture files; all assertions run in containers.
DGP_ENTRY_MIGRATIONS=$(mktemp -d /tmp/dgp-entry-tests.XXXXXX)
export DGP_ENTRY_MIGRATIONS
chmod 755 "$DGP_ENTRY_MIGRATIONS"
cleanup() {
    result=$?
    trap - EXIT INT TERM
    if [ "$result" -ne 0 ]; then docker compose logs --tail=80 app migrate db; fi
    docker compose --profile test down --remove-orphans
    docker volume rm dgp-test_postgres dgp-test_secrets >/dev/null 2>&1 || true
    rm -rf "$DGP_ENTRY_MIGRATIONS"
    exit "$result"
}
trap cleanup EXIT INT TERM
docker compose build init
docker compose --profile test run --rm --no-deps checks
docker compose build app tests
docker compose up -d --wait app
docker compose --profile test run --rm tests
# Exercise the packaged offline diagnostic against the same isolated database.
docker compose run --rm migrate database verify
docker compose run --rm migrate domain upgrade-check
# File fixtures are written and checked by the test container around real signals.
docker compose --profile test run --rm -e DGP_TEST_DECL_RELOAD=prepare tests
docker compose kill -s HUP app
docker compose --profile test run --rm -e DGP_TEST_DECL_RELOAD=hup tests
# A real process restart proves records and migrations survive application startup.
docker compose restart app
docker compose up -d --wait app
docker compose --profile test run --rm -e DGP_TEST_RESTART=1 tests
docker compose --profile test run --rm -e DGP_TEST_DECL_RELOAD=restart tests
# Check failure responses against a real outage, then verify pool recovery.
docker compose stop db
docker compose --profile test run --rm --no-deps -e DGP_TEST_OUTAGE=1 tests
docker compose start db
docker compose up -d --wait app
docker compose --profile test run --rm -e DGP_TEST_RESTART=1 tests
