#!/bin/sh
# Development-only provisioning. Persist secrets across restarts; never overwrite
# an existing CA or database password, which would invalidate stored state.
set -eu
umask 077
cd /run/dgp
if [ -f initialized ]; then exit 0; fi
if [ -f ca.key ]; then
    echo 'Incomplete development initialization; inspect the secrets volume.' >&2
    exit 1
fi
openssl req -x509 -newkey rsa:3072 -nodes -days 30 \
    -keyout ca.key -out ca.crt -subj '/CN=DGP local development CA' \
    -addext 'basicConstraints=critical,CA:TRUE' \
    -addext 'keyUsage=critical,keyCertSign,cRLSign' >/dev/null 2>&1
for service in server db; do
    if [ "$service" = server ]; then
        names='DNS:app,DNS:app.test,DNS:telemetry,DNS:tests,DNS:localhost,IP:127.0.0.1'
    else
        names='DNS:db'
    fi
    openssl req -new -newkey rsa:3072 -nodes -keyout "$service.key" \
        -out "$service.csr" -subj "/CN=$service" >/dev/null 2>&1
    cat > "$service.ext" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=$names
EOF
    openssl x509 -req -in "$service.csr" -CA ca.crt -CAkey ca.key \
        -CAcreateserial -out "$service.crt" -days 30 \
        -extfile "$service.ext" >/dev/null 2>&1
    rm "$service.csr" "$service.ext"
done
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
touch initialized
