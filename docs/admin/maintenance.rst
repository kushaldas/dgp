Database and domain maintenance
===============================

Maintenance commands run in the application image with the same database TLS and
secret configuration. They are separate from HTTP administration. Run only one
migration job at a time.

Inspect state
-------------

For the supplied Compose environment::

    docker compose run --rm migrate database verify
    docker compose run --rm migrate domain upgrade-check

``database verify`` checks database invariants. ``domain upgrade-check`` currently
runs the same invariant report; origin consistency is separately enforced at
application startup. These checks do not replace
backup/restore verification or replication; those features remain deferred.

Schema upgrades
---------------

Build the intended application image, stop normal application traffic as required
for the upgrade, and run ``dgp migrate`` through the migration service. Startup
refuses a schema with pending migrations. Applied migration identities are durable;
renaming historical migration identities would incorrectly make old migrations
appear new and is not a supported maintenance operation.

The unreleased development history was consolidated into
``m20261202_000001_initial``. A database created by an earlier checkout must be
recreated before using this baseline; it is not an upgrade path for the former
pre-release migration identities. From the first release onward, keep the baseline
immutable and add a new numbered migration for every schema change.

The source checkout, ``Cargo.lock``, upstream fingerprints and migration set form
a release unit. Keep them associated with the deployed image. The local Compose
initializer is not a secret-rotation or production-upgrade tool.

Reindex and vacuum
------------------

During a planned maintenance window, stop the application and use::

    docker compose stop app
    docker compose run --rm migrate database reindex
    docker compose run --rm migrate database vacuum
    docker compose up -d --wait app

Check readiness and relevant authentication/integration flows afterward. Do not
remove data or secrets volumes to repair a migration or index problem.

Expired OAuth state
-------------------

Each application process deletes expired OAuth pending flows, codes, tokens and
grants at most once a minute, an hour after they expire. Consumed refresh
tokens stay until their grant expires, so a replay can still be detected. To
prune on demand, for example after a long outage, run::

    docker compose run --rm migrate database prune

The command deletes in bounded batches until nothing expired remains. It does
not take the directory lock and is safe while the application is running.

Changing the public origin
--------------------------

The stored domain pins its HTTPS origin. A different hostname affects WebAuthn
relying-party binding, SPNs, cookies and application configuration. Configure the
new exact ``DGP_ORIGIN`` and deliberately run the offline rename operation with
the application stopped::

    docker compose run --rm migrate domain rename --invalidate-passkeys

This explicit operation revokes passkeys and sessions; users must re-enroll
passkeys for the new relying party. Update certificates, client configuration and
application issuer/redirect expectations as part of the same reviewed migration.
An ordinary restart with a mismatched origin fails instead of silently adopting it.

Recovery boundaries
-------------------

The current application has a recoverable person-delete operation, but complete
recycle retention/purge and backup/restore workflows are deferred. Preserve the
database and its state key together. A lost encryption key cannot be reconstructed
from encrypted credential records. Do not describe a PostgreSQL volume copy alone
as an application-tested restore procedure.
