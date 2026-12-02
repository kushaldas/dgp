Runtime deployment and configuration
====================================

The packaged application runs as UID/GID 10001 with a read-only filesystem, a
writable temporary directory and mounted secrets. PostgreSQL 18 is the durable
directory store. Valkey is the shared, expiring OAuth replay store. Outgoing
mail, RADIUS and source synchronization have separate worker
images. Replication, production sizing and comprehensive hardening remain deferred;
review :doc:`../reference/status` when assessing deployment readiness.

Startup contract
----------------

The server refuses insecure or ambiguous origins, missing inbound TLS, insecure
cookies, pending database migrations and an origin that conflicts with the stored
domain. Configure the final externally used origin before passkey enrollment.
A reverse proxy does not remove DGP's requirement for TLS on the application
listener. Built-in Tunnelbana frontend/backend/microservice plugins are disabled
until integrated with DGP's own authentication adapter.

The database connection uses user/database ``dgp`` and ``sslmode=verify-full``.
The configured database hostname must match its certificate. Compose does not
publish the database port, and PostgreSQL 18 data is mounted at
``/var/lib/postgresql``.

The application refuses startup when Valkey is unavailable. Compose keeps
Valkey private to the application network and enables AOF persistence on its
dedicated volume so a container restart cannot reopen a live replay window.
Production deployments may supply a managed Redis-compatible endpoint; preserve
its expiring keys across ordinary service restarts.

Environment reference
---------------------

.. list-table::
   :header-rows: 1
   :widths: 38 62

   * - Setting
     - Behavior
   * - ``DGP_CONFIG``
     - Tunnelbana-compatible TOML; default ``/app/config/server.toml``.
   * - ``DGP_ORIGIN``
     - Exact public HTTPS origin; overrides TOML ``base_url`` for DGP identities and WebAuthn.
   * - ``DGP_BIND``
     - HTTPS listener; default ``0.0.0.0:8443``.
   * - ``DGP_LDAP_BIND``
     - Optional TLS-only LDAP listener; unset or empty disables it. Compose enables ``0.0.0.0:3636``.
   * - ``DGP_DB_HOST``
     - PostgreSQL TLS hostname; default ``db``.
   * - ``DGP_DB_PASSWORD_FILE``
     - Mounted PostgreSQL password file.
   * - ``DGP_DB_CA_FILE``
     - PEM trust anchor for PostgreSQL hostname-verified TLS.
   * - ``DGP_VALKEY_URL``
     - Redis-compatible replay-store URL; default ``redis://valkey/``. Treat embedded credentials as secrets.
   * - ``DGP_BOOTSTRAP_TOKEN_FILE``
     - File containing the 64-hexadecimal-character bootstrap bearer.
   * - ``DGP_STATE_KEY_FILE``
     - Persistent high-entropy encryption/signing key file; at least 32 bytes.
   * - ``DGP_STATE_KEY``
     - Entrypoint supplies this for TOML state-key interpolation from the mounted key file.
   * - ``DGP_CSS_OVERRIDE``
     - Optional mounted CSS file, at most 64 KiB; read at startup.
   * - ``DGP_MIGRATION_PATH``
     - Declarative entry directory; overrides TOML ``migration_path``.
   * - ``DGP_LOG_LEVEL``
     - Operational logging level override.
   * - ``DGP_OTEL_*``
     - Trace exporter settings; see :doc:`monitoring`.

Compose-only settings include ``DGP_PORT`` (host HTTPS port), ``DGP_LDAP_PORT``
(host LDAPS port) and ``DGP_ENTRY_MIGRATIONS`` (host directory mounted as
``/data/migrations.d``). Test port overrides are separate.

TOML example
------------

.. code-block:: toml

   base_url = "https://identity.example.com"
   state_encryption_key = "${DGP_STATE_KEY}"
   cookie_name = "__Host-dgp-flow"
   cookie_secure = true
   cookie_same_site = "Strict"
   migration_path = "/data/migrations.d"

   [tls]
   cert_path = "/run/dgp/server.crt"
   key_path = "/run/dgp/server.key"

   [tls.client_auth]
   ca_paths = ["/run/dgp/client-ca.crt"]
   required = false

Optional client authentication validates the certificate chain at TLS handshake;
account enrollment is still required. An arbitrary certificate signed by a trusted
CA does not select an account. Optional CRL paths follow Tunnelbana's TLS settings.
See :doc:`../integrations/radius` for the shared certificate mapping.

Persistent secrets and certificates
-----------------------------------

Preserve the state key with the database. Encrypted credentials, mail content,
RADIUS secrets and OIDC keys depend on it. Replacing it does not reset those records
into a usable state. Mount secret files read-only, with permissions that permit
only the intended container identity to read them.

The local initializer creates a development CA and separate application/database
certificates. Use managed trusted certificates for nonlocal deployments. SIGHUP
retains Tunnelbana TLS reload behavior and also reconciles declarative entries;
the LDAP listener requires restart after replacing its certificate/key material.
CA/CRL changes affect new client handshakes, while account mapping validity is
checked on requests.

Migrations and upgrade ordering
-------------------------------

Run only one migration job at a time. Compose's ``migrate`` service completes
before ``app`` starts. The application does not silently migrate a live schema.
Use :doc:`maintenance` to inspect database/domain state and plan origin changes.
Keep the checked-out source, lock files and application image associated with each
release so the migration and running code are reviewable together.

Health checks
-------------

Use ``GET /status`` for readiness and verify the HTTPS certificate. It checks
PostgreSQL and Valkey and returns 200/``true`` or 503/``false``. The inherited ``/health``
endpoint only confirms the process is alive. Collector availability is not a
readiness dependency: trace export failure must not stop directory requests.
