#!/bin/sh
# A separate Compose project prevents tests from touching a developer's database.
# No tests run on the host. Preserve cache volumes but always remove test data.
set -eu
cd "$(dirname "$0")/.."
export COMPOSE_PROJECT_NAME=dgp-test
export DGP_TEST_URL=https://app.test:8443
export DGP_ORIGIN=$DGP_TEST_URL
# Fixture trust anchors and upstream providers run on the private Compose network.
export DGP_OUTBOUND_ALLOW_PRIVATE_NETWORKS=true
export DGP_OTEL_EXPORTER_OTLP_ENDPOINT=https://telemetry:4317
export DGP_OTEL_EXPORTER_OTLP_CERTIFICATE=/run/dgp/ca.crt
export DGP_OTEL_EXPORTER_OTLP_HEADERS=x-dgp-telemetry-test=encoded%20header
export DGP_OTEL_SERVICE_NAME=dgp-container-tests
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
    docker volume rm dgp-test_postgres dgp-test_secrets dgp-test_valkey dgp-test_dev-ca dgp-test_telemetry-secrets dgp-test_valkey-secrets >/dev/null 2>&1 || true
    rm -rf "$DGP_ENTRY_MIGRATIONS"
    exit "$result"
}
trap cleanup EXIT INT TERM
# Valkey requires a password; read it inside the container, never on the host.
valkey_cli() {
    docker compose exec -T valkey sh -c 'valkey-cli --no-auth-warning -a "$(cat /run/dgp-valkey/password)" "$@"' valkey-cli "$@"
}
docker compose build init
docker compose --profile test run --rm --no-deps checks
# Tests copy the release tester binary, so the application image must exist first.
docker compose build app
docker compose build tests home-tests unix-debian-tests unix-ubuntu-tests unix-fedora-tests unix-almalinux-tests
docker compose up -d --wait app
# Precreate only the collector's output file with its container UID.
docker compose --profile test run --rm --no-deps --entrypoint sh tests -c 'touch /data/migrations.d/otel-traces.jsonl && chown 10002:10002 /data/migrations.d/otel-traces.jsonl'
docker compose --profile test up -d telemetry
docker compose --profile test run --rm --use-aliases tests
docker compose --profile test run --rm home-tests
for distro in debian ubuntu fedora almalinux; do
    docker compose --profile test run --rm "unix-$distro-tests"
done
# Docker preserves the application's distinct stdout/stderr streams here.
docker logs "$(docker compose ps -q app)" > "$DGP_ENTRY_MIGRATIONS/auth-audit.jsonl" 2> "$DGP_ENTRY_MIGRATIONS/server.log"
docker compose --profile test run --rm -e DGP_TEST_MONITORING_LOGS=1 tests
docker compose stop telemetry
docker compose --profile test run --rm -e DGP_TEST_TELEMETRY_OUTAGE=1 tests
# A failed replay-store write must not consume the durable authorization code.
docker compose --profile test run --rm -e DGP_TEST_VALKEY_OUTAGE=prepare tests
docker compose stop valkey
docker compose --profile test run --rm --no-deps -e DGP_TEST_VALKEY_OUTAGE=outage tests
docker compose start valkey
docker compose up -d --wait valkey app
docker compose --profile test run --rm -e DGP_TEST_VALKEY_OUTAGE=recover tests
# An acknowledged replay marker must survive an unclean process restart.
[ "$(valkey_cli --raw CONFIG GET appendfsync | tail -n 1)" = always ]
[ "$(valkey_cli SET dgp:test:durability 1 NX EX 120)" = OK ]
docker compose kill -s KILL valkey
docker compose start valkey
docker compose up -d --wait valkey app
[ "$(valkey_cli GET dgp:test:durability)" = 1 ]
valkey_cli DEL dgp:test:durability >/dev/null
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
