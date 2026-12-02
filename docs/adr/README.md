# Architecture decisions

| ADR | Decision | Status |
| --- | --- | --- |
| [0001](0001-foundation.md) | Tunnelbana runtime, PostgreSQL 18, and container-only verification | Accepted |
| [0002](0002-person-lifecycle.md) | Person identity, concurrent mutations, and recycling | Accepted |
| [0003](0003-bootstrap-authority.md) | Explicit interim operator authentication | Accepted for the development milestone |
| [0004](0004-groups-and-authority.md) | Shared group graph, authorization authority and inherited policy | Accepted |
| [0005](0005-credentials-and-sessions.md) | Staged credentials, named sessions and live authorization | Accepted |
| [0006](0006-service-identities-and-clients.md) | Owned service identities, scoped API tokens and shared clients | Accepted |
| [0007](0007-domain-policy-and-public-views.md) | Domain policy, anonymous projections, branding and explicit origin changes | Accepted |
| [0008](0008-unix-identities-and-host-clients.md) | Shared POSIX IDs, isolated passwords, SSH distribution and host clients | Accepted |
| [0009](0009-outgoing-mail-and-mailbox-proof.md) | Transactional mail queue, lease-bound sender and mailbox verification | Accepted |
| [0010](0010-directory-owned-oidc.md) | Directory-owned OIDC authorization and consent | Accepted |
| [0011](0011-service-oauth-grants.md) | Source-bound machine OAuth grants | Accepted |
| [0012](0012-ldaps-gateway.md) | TLS-only LDAP and scoped application passwords | Accepted |
| [0013](0013-radius-and-certificates.md) | RADIUS integration and shared certificate bindings | Accepted |
| [0014](0014-sync-authority.md) | Source-scoped imports and canonical write guards | Accepted |
| [0015](0015-declarative-entries.md) | Transactional declarative entry reconciliation | Accepted |
| [0016](0016-observability.md) | Separate authentication audit and metadata-only telemetry | Accepted |
| [0017](0017-device-enrollment.md) | Self-issued addition-only device enrollment | Accepted |
| [0018](0018-credential-edits.md) | Transactional edits merged into current authentication state | Accepted |
| [0019](0019-identity-verification.md) | Reciprocal proof bound to two live account sessions | Accepted |
| [0020](0020-experimental-admin-ui.md) | Experimental forms over existing directory authority and revisions | Accepted |
| [0021](0021-attested-passkeys.md) | Manufacturer trust and live attested-passkey policy | Accepted |
| [0022](0022-password-feedback.md) | Shared password enforcement and private live guidance | Accepted |
| [0023](0023-structured-policy-cli.md) | Structured policy, domain and schema CLI commands | Accepted |
| [0024](0024-unix-names-and-local-groups.md) | Unix name presentation and explicit local-group membership | Accepted |
| [0025](0025-tpm-cache-keys.md) | Immutable software or TPM-bound Unix cache keys | Accepted |
| [0026](0026-privileged-home-tasks.md) | Authorized host home preparation through a separate root service | Accepted |
| [0027](0027-breach-list-tooling.md) | Private local preparation and bounded append-only breach imports | Accepted |
| [0028](0028-partial-entry-metadata.md) | Partial metadata preserving hidden fields and existing mutation authority | Accepted |
| [0029](0029-builtin-administrators.md) | Protected emergency identities with ordinary authentication | Accepted |
| [0030](0030-explicit-anonymous-cli.md) | Explicit public CLI selection without credential inheritance | Accepted |
| [0031](0031-distribution-pam-stacks.md) | Native Linux distribution acceptance and local PAM fallback | Accepted |
| [0032](0032-portable-legacy-machine-passwords.md) | Bounded portable machine-password imports with verified upgrades | Accepted |
| [0033](0033-source-owned-host-attribute-transfer.md) | Atomic source-owned POSIX, SSH and machine-password transfer | Accepted |
| [0034](0034-single-factor-primary-password-migration.md) | Primary password migration with honest single-factor assurance | Accepted |

- [0035: Session-bound OAuth device authorization](0035-session-bound-oauth-device-authorization.md) - accepted.

- [0038: Explicit inbound federation](0038-inbound-federation.md) - accepted.

- [0039: Custom schema and attribute grants](0039-custom-schema-and-attribute-grants.md) - accepted.
- [0040: Native FreeBSD host adapter](0040-native-freebsd-host-adapter.md) - accepted.
- [0041: Browser acceptance](0041-browser-acceptance.rst) - accepted.
- [0042: System Python client packages](0042-system-python-client-packages.rst) - accepted.
