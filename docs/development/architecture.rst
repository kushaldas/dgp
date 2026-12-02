Architecture and source layout
===============================

Runtime and persistence
-----------------------

DGP is a Rust 2024 application using the sibling Tunnelbana runtime's ServerBuilder
and Actix re-exports. SeaORM/SeaORM Migration 2.0.4 connects to PostgreSQL 18 over
verified TLS. The application adds its own live directory authorization and
protocol integration instead of enabling unrelated runtime proxy plugins.

``src/main.rs`` validates transport, initializes observability, connects the database,
checks migration/origin state, prepares WebAuthn and application state, reconciles
declarative entries and starts HTTPS plus optional LDAPS. The separate maintenance
command path handles migrations and offline operations.

Important modules
-----------------

.. list-table::
   :header-rows: 1
   :widths: 35 65

   * - Path
     - Responsibility
   * - ``src/api.rs``, ``src/domain.rs``
     - Routes, shared state and validated account metadata.
   * - ``src/auth.rs``, ``src/login.rs``
     - Principal extraction, live access and stepped sign-in/session lifecycle.
   * - ``src/groups.rs``, ``src/policy.rs``
     - Group graph, delegation and conservative policy composition.
   * - ``src/credentials.rs``, ``src/credentials/``
     - Staged changes, shared password strength checks and invitations.
   * - ``src/security.rs``, ``src/security/``
     - Purpose-bound encryption, opaque capabilities, password verification/imports.
   * - ``src/services.rs``, ``src/oidc*``
     - Service identities and directory-bound OAuth grants.
   * - ``src/ldap*``, ``src/unix.rs``
     - Read-only LDAP and canonical host-facing identity/credential APIs.
   * - ``src/sync*``, ``src/declarative.rs``
     - Source authority and local declarative reconciliation.
   * - ``src/observability.rs``
     - Separate denial audits and metadata-only tracing.
   * - ``migrations/``, ``src/migration.rs``
     - Complete initial SQL baseline followed by ordered schema changes with stable registered names.
   * - ``web/``
     - Embedded local portal and administration assets.
   * - ``client/``, ``unix/``
     - Python CLI/workers/host daemon and native NSS/PAM/TPM helper.
   * - ``radius/``, ``sync/``, ``deploy/``
     - Integration images, examples and service packaging.
   * - ``tests/``
     - Container acceptance, real protocol processes and browser tests.

Authority boundaries
--------------------

Account/group mutations share a PostgreSQL advisory graph lock, so role and
membership changes serialize with sensitive operations. Live permissions are
rechecked inside the transaction. Service-token access is current membership
intersected with its issuance ceiling. Protocol artifacts keep their source
session/token identity, so later refresh and reads can revalidate authority.

Source ownership has canonical database triggers. Transaction-local verified
source/proof markers permit only narrow authorized writes or authentication
bookkeeping. They are not general ownership bypasses. Credential edits merge
into current locked authenticator material so concurrent counter/recovery-code
consumption is not restored from an old staged snapshot.

Secret storage
--------------

Recoverable private material uses AES-256-GCM with purpose-bound associated data
and independent keys derived from the state secret. Random capabilities use
operating-system entropy and digest lookup. Native passwords use fixed Argon2id
parameters. Imported legacy formats are bounded before expensive verification and
upgraded only after a successful proof. Offline host cache keys are local to the
host, optionally TPM-sealed, and offline password verifiers use scrypt.

Do not serialize secret-bearing structs into diagnostic Debug output, SQL logs,
API responses or spans. Public metadata and encrypted internal representations
are deliberately separate.

Changes and documentation
-------------------------

Keep ``0001_initial.sql`` and its registered identity immutable after the first
release. Add later migrations without renaming applied history, and register each
stable name in the migrator. Update the API generator/contract, the relevant
workflow documentation and implementation status when behavior changes. Record
significant design and trust-boundary decisions in an ADR. Keep Rust
documentation/comments explanatory, and verify formatting, Clippy, tests and
rustdoc inside containers.
