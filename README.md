# DGP

DGP is a PostgreSQL-backed identity directory.

It provides accounts and groups, access policy, passkey and password/TOTP
authentication, OAuth/OIDC, LDAPS, and command-line and Unix clients.

Read the documentation at <https://dgp-op.readthedocs.io>.

## Development

DGP requires Docker Compose and the pinned Tunnelbana source checked out as
`../tunnelbana`.

```sh
docker compose build
docker compose up -d --wait app
```

Run the local test suite with:

```sh
sh scripts/test.sh
```
