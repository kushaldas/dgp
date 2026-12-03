#!/bin/sh
# Trust the generated development CA in Chromium's certificate database.
# Node's request client trusts the same CA through NODE_EXTRA_CA_CERTS.
set -eu
mkdir -p /root/.pki/nssdb
certutil -N --empty-password -d sql:/root/.pki/nssdb
certutil -A -d sql:/root/.pki/nssdb -n dgp-dev -t 'C,,' -i /run/dgp/ca.crt
# WebKit uses system roots; Firefox imports this CA into each fresh profile.
cp /run/dgp/ca.crt /usr/local/share/ca-certificates/dgp-dev.crt
update-ca-certificates >/dev/null
export PLAYWRIGHT_FIREFOX_POLICIES_JSON=/tmp/dgp-firefox-policies.json
cat > "$PLAYWRIGHT_FIREFOX_POLICIES_JSON" <<'EOF'
{"policies":{"Certificates":{"Install":["/run/dgp/ca.crt"]}}}
EOF
if [ "${DGP_UI_ONLY:-0}" = 1 ]; then
    exec uv run --locked pytest --ui-only
fi
if [ "${DGP_TEST_HOME_MOUNT:-0}" = 1 ]; then
    exec uv run --locked pytest tests/test_unix_home_mount.py
fi
if [ "${DGP_TEST_TELEMETRY_OUTAGE:-0}" = 1 ]; then
    exec uv run --locked pytest tests/test_telemetry_outage.py
fi
if [ -n "${DGP_TEST_VALKEY_OUTAGE:-}" ]; then
    exec uv run --locked pytest tests/test_valkey_outage.py
fi
if [ "${DGP_TEST_MONITORING_LOGS:-0}" = 1 ]; then
    exec uv run --locked pytest tests/test_monitoring_logs.py
fi
if [ -n "${DGP_TEST_DECL_RELOAD:-}" ]; then
    exec uv run --locked pytest tests/test_declarative_reload.py
fi
if [ "${DGP_TEST_OUTAGE:-0}" = 1 ]; then
    exec uv run --locked pytest tests/test_outage.py
fi
if [ "${DGP_TEST_RESTART:-0}" = 1 ]; then
    exec uv run --locked pytest tests/test_restart.py
fi
exec uv run --locked pytest --ignore=tests/test_unix_home_mount.py --ignore=tests/test_telemetry_outage.py --ignore=tests/test_monitoring_logs.py --ignore=tests/test_declarative_reload.py --ignore=tests/test_restart.py --ignore=tests/test_outage.py
