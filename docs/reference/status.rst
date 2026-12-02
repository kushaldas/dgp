Implementation status and boundaries
====================================

The feature specifications describe the target platform. This manual describes
implemented behavior and names remaining work explicitly. A foundation or passing
slice does not make an entire feature chapter complete.

Implemented feature areas
-------------------------

.. list-table::
   :header-rows: 1
   :widths: 23 52 25

   * - Area
     - Implemented
     - Remaining / boundary
   * - 00 Platform
     - Tunnelbana runtime, HTTPS, PostgreSQL 18, Compose and container verification.
     - The deferred chapters below remain outside the active scope.
   * - 01 Accounts
     - People/service CRUD, UUIDs, revisions, name history, PII projections, validity, anonymous reads and protected emergency administrators.
     - Recycle expansion is deferred.
   * - 02 Groups
     - Nested/automatic groups, cycle checks, roles, delegation and protected privileged ancestry.
     - Auxiliary data grants follow live membership.
   * - 03 Credentials
     - Staged passkeys/MFA, edits/recovery, attestation, application/Unix/RADIUS/SSH/certificate credentials, breach tooling and portable machine hash imports.
     - Primary legacy import and source transfer retain single-factor assurance; portable TPM-hash transfer is not supported.
   * - 04 Authentication
     - Read-only sessions, same-credential write windows, live revocation, signup/recovery, reciprocal identity verification and explicit inbound federation.
     - External proofs satisfy only the Any credential class.
   * - 05 Policy
     - Strict composition, credential floors, expiry/search limits, explicit fallback and live manufacturer/model restrictions.
     - Policy does not imply unimplemented credential types.
   * - 06 Access
     - Built-in capabilities, PII/mail projections and separate administration silos.
     - Typed auxiliary schema and field profiles are implemented; built-in operations retain fixed capabilities.
   * - 07 Services
     - Owned accounts, issued role ceilings, revocable tokens, generated HTTP passwords and service OAuth grants.
     - No interactive service login.
   * - 08 Portal
     - White profile/credential/session/application/verification views and experimental people/group/OAuth forms.
     - Advanced operations remain CLI/API.
   * - 09 OAuth/OIDC
     - Per-client issuers, code/PKCE, consent, refresh/revocation, claims, keys, service grants and session-bound device authorization.
     - Explicit inbound trust and HTTPS OAuth tester available; external logout does not end local sessions.
   * - 10 LDAP
     - TLS-only read/search/compare/bind, application passwords and reduced live views.
     - No writes, StartTLS, SASL or paged-search control.
   * - 11 Unix/Linux
     - POSIX identity, NSS/PAM, offline cache, local group maps, TPM keys and privileged homes; Linux distribution containers and native FreeBSD 15.1 acceptance.
     - Other Unix ABIs, booted Linux systemd, enforcing SELinux and native FreeBSD TPM hardware are outside current acceptance coverage.
   * - 12 SSH
     - Validated keys, direct/cached host helpers and protocol publication.
     - Disconnected hosts honor configured offline deadlines.
   * - 13 RADIUS
     - Network secrets, live groups/VLANs, FreeRADIUS PAP/PEAP/EAP-TLS and shared certificate bindings.
     - Does not disconnect existing NAS sessions.
   * - 15 Sync
     - Atomic source-scoped SCIM, authority guards, checkpoints and real OpenLDAP/389 worker.
     - POSIX/SSH/machine-hash transfer implemented and tested against OpenLDAP/389; primary password transfer retains single-factor assurance.
   * - 16 Declarative
     - Ordered JSON/Hjson metadata, per-file transactions/digests, startup/SIGHUP/API reload.
     - Secrets and POSIX enrollment are not declarative assertions.
   * - 19 Maintenance
     - Schema migration, verify, upgrade check, reindex, vacuum and explicit origin rename.
     - Not a backup/restore workflow.
   * - 20 Monitoring
     - Readiness, separate denials, metadata-only tracing and verified OTLP export.
     - Bounded trace queues can drop during outages.
   * - 21 Mail
     - Encrypted queue, leases/retries, verified SMTP worker and opt-in mailbox workflows.
     - SMTP delivery is at least once.
   * - 22 Branding
     - Domain display/image/CSS, seasonal setting and application images.
     - Branding does not change authority.
   * - 23 Tooling
     - Python 3.12+ CLI, sessions, structured setters, raw API, schema inspection, graphs and OpenAPI/Swagger. Distribution DEB/RPM packages use system Python.
     - HTTPS OAuth tester and structured integration commands available.

Explicitly deferred chapters
----------------------------

Features 14 (replication/HA), 17 (backup/restore), 18 (recycle-bin expansion),
24 (hardening expansion) and 25 (planning/sizing) are deferred for separate work.
Existing TLS/container defaults and basic recoverable person deletion remain in
place, but do not constitute completion of those chapters. PostgreSQL primary
storage is not leaderless peer replication.

Validation interpretation
-------------------------

The repository's implementation status and local acceptance logs record each
slice's evidence. Container tests cover protocol behavior and specific supported
OS clients. They do not prove unrelated production deployment properties or
hardware arrangements. Review current source and the running OpenAPI contract
when evaluating a newly added slice before its acceptance run has completed.

Completed active acceptance
---------------------------

The active feature areas have completed their implementation slices. Final
container verification passed 364 API/browser cases, six Rust tests, Linux bind
mounts, native Ubuntu/Fedora/AlmaLinux clients, and restart/outage checks. A separate
container-hosted FreeBSD 15.1 guest passed 11 native scenarios under stable
Python 3.15.2. The uv/Sphinx manual builds 35 HTML pages with warnings treated as
errors and checks internal links, downloads and theme/search assets.
