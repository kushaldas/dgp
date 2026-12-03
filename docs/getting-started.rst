Run a local instance
====================

The repository's Compose configuration is a development environment. It creates
its own short-lived CA and certificates, binds application ports to localhost,
and leaves PostgreSQL unpublished. It is not a production deployment template.

Prerequisites
-------------

Install Docker with Compose. Keep the existing Tunnelbana checkout beside DGP::

    parent/
      dgp/
      tunnelbana/

The build checks Tunnelbana source fingerprints against
``docs/tunnelbana-source.sha256``. The recorded upstream revision is
``96c2898a4e71599863d7df41f0eb07f4a202f912``. DGP uses Tunnelbana's reusable
``ServerBuilder`` and its vendored Pythonize patch. Do not silently substitute
another checkout when a fingerprint check fails; inspect the upstream changes
and update the integration deliberately.

No Rust, Python or database installation is required on the host for application
builds and tests.

Start the services
------------------

From the DGP checkout::

    docker compose build
    docker compose up -d --wait app

Compose runs initialization, starts PostgreSQL 18, runs the schema migration job,
and starts the application. Open ``https://localhost:8443``. Export and trust the
local CA certificate in your browser::

    docker compose cp app:/run/dgp/ca.crt ./dgp-local-ca.crt

Trust only the certificate, never distribute the private CA key. The generated
certificates last 30 days. Changing or deleting the secrets volume is not a
certificate renewal procedure: it also changes database and encryption secrets.

Check readiness without disabling TLS verification::

    curl --cacert dgp-local-ca.crt https://localhost:8443/status

The response is JSON ``true`` with status 200 when PostgreSQL is reachable.
``/health`` reports process liveness only.

Provision administrators
------------------------

The bootstrap bearer can initially manage the directory. Retrieve it in a
protected terminal::

    docker compose exec app cat /run/dgp/bootstrap-token

Use this bearer with the API or as ``DGP_API_TOKEN`` for the CLI. Keep it out of
shell history, screenshots and shared logs. The instance contains two protected
emergency identities:

.. list-table::
   :header-rows: 1

   * - Account
     - Assigned silo
     - Initial credentials
   * - ``admin``
     - ``system_admins``: platform and integrations
     - None
   * - ``idm_admin``
     - ``idm_admins``: people and groups
     - None

Neither account has a default password or authentication bypass. Create named
administrators for daily use, assign the appropriate groups, then issue reset
invitations so each person can enroll a passkey or password/authenticator pair.
See :doc:`admin/directory` and :doc:`admin/credentials` for concrete commands.
Protect enrolled emergency credentials separately from daily credentials.

After both administration silos have valid enrolled administrators, call
``POST /api/v1/bootstrap/complete`` using the bootstrap bearer. Successful
retirement is persistent. The empty built-in accounts alone cannot satisfy it.
Retirement also discards unused invitations issued by the bootstrap bearer; any
that remain stop working. Confirm named administrator login before retiring
bootstrap.

First user and application
--------------------------

Create a person, issue an enrollment invitation and let the recipient open the
link at ``/ui/reset``. They can then sign in at ``/ui``. Sessions initially permit
reads. **Enable changes** asks for the original credential again and creates a
short write window.

For an application, follow :doc:`integrations/oidc`; for a Linux host, follow
:doc:`integrations/unix`. These integrations have distinct credentials and
permissions. A Unix password is not a portal password.

Stop and preserve data
----------------------

Stop the development stack with::

    docker compose down

The database and secrets remain in named volumes. ``docker compose down -v``
permanently deletes those volumes; do not use it as an upgrade, repair or renewal
command. Backup/restore automation and replication remain deferred work.

Run the acceptance suite
------------------------

All verification runs in isolated containers::

    sh scripts/test.sh

The harness uses the separate ``dgp-test`` project, HTTPS port 18443 and LDAPS
port 13636, and removes only its disposable data. Do not run two copies at once.
See :doc:`development/testing` for coverage and focused checks.
