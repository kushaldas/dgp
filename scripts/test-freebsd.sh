#!/bin/sh
# All native assertions execute inside a FreeBSD VM contained by Docker.
set -eu
cd "$(dirname "$0")/.."
export COMPOSE_PROJECT_NAME=dgp-freebsd-test
export DGP_ORIGIN=https://app:8443
export DGP_PORT=${DGP_FREEBSD_TEST_PORT:-19443}
export DGP_LDAP_PORT=${DGP_FREEBSD_TEST_LDAP_PORT:-14636}
cleanup() {
    result=$?
    trap - EXIT INT TERM
    if [ "$result" -ne 0 ]; then docker compose logs --tail=80 app migrate db; fi
    docker compose --profile test down --remove-orphans
    docker volume rm dgp-freebsd-test_postgres dgp-freebsd-test_secrets dgp-freebsd-test_valkey dgp-freebsd-test_dev-ca dgp-freebsd-test_telemetry-secrets dgp-freebsd-test_valkey-secrets >/dev/null 2>&1 || true
    exit "$result"
}
trap cleanup EXIT INT TERM
docker compose build init app freebsd-tests
docker compose up -d --wait app
docker compose --profile test run --rm freebsd-tests
