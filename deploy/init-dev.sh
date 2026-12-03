#!/bin/sh
# Development-only provisioning. Persist secrets across restarts; never overwrite
# an existing CA or database password, which would invalidate stored state.
#
# Volumes, each mounted only where needed:
#   /run/dgp            runtime secrets for app, db and native test clients
#   /run/dgp-ca         development CA private key (init and test runner only)
#   /run/dgp-telemetry  collector certificate, owned by the collector's UID
#   /run/dgp-valkey     Valkey requirepass configuration, owned by Valkey's UID
set -eu
umask 077
CA=/run/dgp-ca
TELEMETRY=/run/dgp-telemetry
VALKEY=/run/dgp-valkey
cd /run/dgp

# Issue a server certificate: issue NAME DIRECTORY SUBJECT_ALT_NAMES
issue() {
    openssl req -new -newkey rsa:3072 -nodes -keyout "$2/$1.key" \
        -out "$2/$1.csr" -subj "/CN=$1" >/dev/null 2>&1
    cat > "$2/$1.ext" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=$3
EOF
    openssl x509 -req -in "$2/$1.csr" -CA ca.crt -CAkey "$CA/ca.key" \
        -CAserial "$CA/ca.srl" -CAcreateserial -out "$2/$1.crt" -days 30 \
        -extfile "$2/$1.ext" >/dev/null 2>&1
    rm "$2/$1.csr" "$2/$1.ext"
}

# The collector gets its own key and UID instead of the application's.
provision_telemetry() {
    if [ -f "$TELEMETRY/telemetry.crt" ]; then return 0; fi
    if [ ! -f "$CA/ca.key" ]; then
        echo 'No development CA key; recreate the volumes to enable telemetry.' >&2
        return 0
    fi
    issue telemetry "$TELEMETRY" DNS:telemetry
    chmod 644 "$TELEMETRY/telemetry.crt"
    chown 10002:10002 "$TELEMETRY/telemetry.key"
    chmod 400 "$TELEMETRY/telemetry.key"
}

# Valkey reads requirepass from a config file so it never appears in argv.
provision_valkey() {
    if [ -f "$VALKEY/valkey.conf" ] && [ -f valkey-password ]; then return 0; fi
    openssl rand -hex 32 > valkey-password
    cp valkey-password "$VALKEY/password"
    printf 'requirepass %s\n' "$(cat valkey-password)" > "$VALKEY/valkey.conf"
    chown 10001:10001 valkey-password
    chmod 400 valkey-password
    # The Valkey image's unprivileged account, as set in compose.yaml.
    chown 999:1000 "$VALKEY/password" "$VALKEY/valkey.conf"
    chmod 400 "$VALKEY/password" "$VALKEY/valkey.conf"
}

if [ -f initialized ]; then
    # Volumes created before the CA key had its own volume: move it out of the
    # runtime secrets that every service mounts.
    if [ -f ca.key ] && [ ! -f "$CA/ca.key" ]; then
        cp ca.key "$CA/ca.key"
        rm ca.key
    fi
    rm -f ca.srl
    provision_telemetry
    provision_valkey
    exit 0
fi
if [ -f ca.key ] || [ -f "$CA/ca.key" ]; then
    echo 'Incomplete development initialization; inspect the secrets volumes.' >&2
    exit 1
fi
openssl req -x509 -newkey rsa:3072 -nodes -days 30 \
    -keyout "$CA/ca.key" -out ca.crt -subj '/CN=DGP local development CA' \
    -addext 'basicConstraints=critical,CA:TRUE' \
    -addext 'keyUsage=critical,keyCertSign,cRLSign' >/dev/null 2>&1
issue server /run/dgp 'DNS:app,DNS:app.test,DNS:tests,DNS:localhost,IP:127.0.0.1'
issue db /run/dgp 'DNS:db'
openssl rand -hex 32 > bootstrap-token
openssl rand -hex 32 > state-key
openssl rand -hex 32 > db-password
chmod 644 ca.crt server.crt db.crt
chown 10001:10001 server.key bootstrap-token state-key db-password
chmod 400 server.key bootstrap-token state-key
# PostgreSQL's alpine image uses UID 70. Group 10001 permits only the app
# identity to read the shared database password.
chown 70:10001 db-password
chmod 440 db-password
chown 70:70 db.key
chmod 400 db.key
provision_telemetry
provision_valkey
touch initialized
