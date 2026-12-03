Architecture decision catalog
=============================

The canonical decisions are maintained in ``docs/adr``. Each download below
contains the original Markdown decision, including its context and tradeoffs.
The workflow chapters in this manual describe current behavior; a historical
interim decision is not a claim that later functionality is absent.

Decisions
---------

* :download:`ADR 0001: Embed Tunnelbana with PostgreSQL storage <../adr/0001-foundation.md>`
* :download:`ADR 0002: Stable person identity and transactional lifecycle <../adr/0002-person-lifecycle.md>`
* :download:`ADR 0003: A restricted development bootstrap boundary <../adr/0003-bootstrap-authority.md>`
* :download:`ADR 0004: One membership graph and one mutation authority <../adr/0004-groups-and-authority.md>`
* :download:`ADR 0005: Staged credentials and live session authority <../adr/0005-credentials-and-sessions.md>`
* :download:`ADR 0006: Owned machine identities and shared administration clients <../adr/0006-service-identities-and-clients.md>`
* :download:`ADR 0007: Domain policy, public views and explicit origin changes <../adr/0007-domain-policy-and-public-views.md>`
* :download:`ADR 0008: POSIX identities, SSH distribution and isolated host authentication <../adr/0008-unix-identities-and-host-clients.md>`
* :download:`ADR 0009: Transactional outgoing mail and explicit mailbox proof <../adr/0009-outgoing-mail-and-mailbox-proof.md>`
* :download:`ADR 0010: Directory-owned OpenID Connect <../adr/0010-directory-owned-oidc.md>`
* :download:`ADR 0011: Service credentials and machine OAuth grants <../adr/0011-service-oauth-grants.md>`
* :download:`ADR 0012: Read-only LDAPS and application-scoped passwords <../adr/0012-ldaps-gateway.md>`
* :download:`ADR 0013: Network-only secrets and verified certificate identities <../adr/0013-radius-and-certificates.md>`
* :download:`ADR 0014: Transactional source authority and directory synchronization <../adr/0014-sync-authority.md>`
* :download:`ADR 0015: Transactional entry assertions at startup and reload <../adr/0015-declarative-entries.md>`
* :download:`ADR 0016: Separate denial auditing and bounded OTLP request tracing <../adr/0016-observability.md>`
* :download:`ADR 0017: Self-issued capabilities for adding another device <../adr/0017-device-enrollment.md>`
* :download:`ADR 0018: Merge staged credential edits into current authentication state <../adr/0018-credential-edits.md>`
* :download:`ADR 0019: Reciprocal proof between two live account sessions <../adr/0019-identity-verification.md>`
* :download:`ADR 0020: Experimental administration over existing directory APIs <../adr/0020-experimental-admin-ui.md>`
* :download:`ADR 0021: Manufacturer trust and live attested passkeys <../adr/0021-attested-passkeys.md>`
* :download:`ADR 0022: One password evaluator for guidance and enrollment <../adr/0022-password-feedback.md>`
* :download:`ADR 0023: Structured policy administration over the canonical API <../adr/0023-structured-policy-cli.md>`
* :download:`ADR 0024: Host presentation and explicit local-group membership <../adr/0024-unix-names-and-local-groups.md>`
* :download:`ADR 0025: Immutable software or TPM-bound Unix cache keys <../adr/0025-tpm-cache-keys.md>`
* :download:`ADR 0026: Authorized home preparation through a root tasks service <../adr/0026-privileged-home-tasks.md>`
* :download:`ADR 0027: Local breach-list preparation and bounded append-only imports <../adr/0027-breach-list-tooling.md>`
* :download:`ADR 0028: Partial metadata over existing revision-checked writers <../adr/0028-partial-entry-metadata.md>`
* :download:`ADR 0029: Protected emergency identities with ordinary authentication <../adr/0029-builtin-administrators.md>`
* :download:`ADR 0030: Explicit anonymous selection without session inheritance <../adr/0030-explicit-anonymous-cli.md>`
* :download:`ADR 0031: Native distribution acceptance and explicit local PAM fallback <../adr/0031-distribution-pam-stacks.md>`
* :download:`ADR 0032: Bounded legacy machine-password imports and verification upgrades <../adr/0032-portable-legacy-machine-passwords.md>`
* :download:`ADR 0033: Atomic source-owned host attribute transfers <../adr/0033-source-owned-host-attribute-transfer.md>`

* :download:`ADR 0034: Single-factor primary-password migration <../adr/0034-single-factor-primary-password-migration.md>`

* :download:`0035: Session-bound OAuth device authorization <../adr/0035-session-bound-oauth-device-authorization.md>`

* :download:`0036: Standalone OIDC registration tester <../adr/0036-standalone-oidc-registration-tester.md>`

* :download:`0037: Structured CLI operations and atomic name deltas <../adr/0037-structured-cli-and-atomic-name-deltas.md>`

* :download:`0038: Explicit inbound federation <../adr/0038-inbound-federation.md>`

* :download:`0039: Custom schema and attribute grants <../adr/0039-custom-schema-and-attribute-grants.md>`
* :download:`0040: Native FreeBSD host adapter <../adr/0040-native-freebsd-host-adapter.md>`
* :download:`0041: Browser workflows and reproducible presentation checks <../adr/0041-browser-acceptance.rst>`
* :download:`0042: System Python clients and distribution packages <../adr/0042-system-python-client-packages.rst>`
* :download:`0043: OpenID Federation OP and shared replay arbitration <../adr/0043-federation-op-and-replay.md>`

.. toctree::
   :hidden:

   ../adr/0041-browser-acceptance
   ../adr/0042-system-python-client-packages
