# Implementation status

The feature documents are the target specification. All non-deferred feature
areas now have implemented workflows and container acceptance. This table records
the supported behavior and explicit boundaries; it does not claim coverage of
every operating system or production deployment arrangement.

| Feature | Current status and remaining work |
| --- | --- |
| 00 Platform | Tunnelbana runtime, mandatory HTTPS, PostgreSQL 18, Compose, container tests; the active feature areas below are implemented |
| 01 Accounts | Person CRUD/search, UUIDs, aliases, PII projection, history, validity, revisions, recycling and controlled self-service; service accounts implemented; anonymous, configurable denied names and keyed name memorials implemented |
| 02 Groups | Group CRUD, shared namespace, nested/automatic membership, concurrent cycle rejection, built-in roles, live delegation and privileged-descendant protection implemented; CLI graph export available |
| 03 Credentials | Staged passkeys/password-TOTP, credential renaming, password replacement, recovery-code rotation/revocation, single-use enrollment, encrypted material, soft locks and revocation implemented; application/device passwords implemented; network-only RADIUS secrets and shared HTTP mTLS/EAP-TLS key mappings implemented; manufacturer/model attestation with live trust withdrawal implemented; portable legacy machine-password imports and HTTP/LDAPS upgrades implemented; source-worker POSIX/SSH/machine-password transfer implemented; single-factor primary legacy imports, live policy enforcement and source transfer implemented; mandatory breach-list imports, live account-aware strength feedback and separate machine passwords implemented |
| 04 Authentication | Named read-only sessions, same-credential step-up, live policy/validity checks, revocation, domain epoch and bootstrap retirement implemented; verified public signup and email recovery implemented; reciprocal identity verification implemented; explicit inbound OIDC trust, exact subject enrollment and browser-bound authentication implemented |
| 05 Account policy | Validated strict composition; session/privilege expiry, credential strength, password floors and result limits enforced; LDAP primary fallback is explicit opt-in; manufacturer trust, model checks and ordinary-passkey exclusion enforced at enrollment/commit/login/session use |
| 06 Roles/access | Built-in capability evaluation, transaction-time rechecks, PII/mail projections and high-privilege delegation/recovery protection implemented; protected credential-free `admin`/`idm_admin` emergency identities with separate roles implemented; typed auxiliary attributes/classes and live field-scoped profiles implemented; inbound provider and account enrollment roles implemented |
| 07 Service accounts | Owned service CRUD, compact signed read-only/write tokens, issuance ceilings, live membership, expiry and individual revocation implemented; generated HTTP passwords, OAuth token exchange and client-credentials bindings implemented |
| 08 User portal | Simple white portal with real passkey/MFA sign-in, step-up, profile editing, credential staging/commit/cancel and sessions; staged SSH/machine credentials and mailbox recovery/signup implemented; application launch/consent and per-device application-password management implemented; 15-minute device invitations with locally generated QR codes and source-aware controls implemented; existing-credential editing and interactive CLI implemented; reciprocal identity verification implemented; experimental people/group/OAuth administration with original-revision checks and preserved unexposed settings implemented; optional or policy-required attested enrollment and live password-strength guidance implemented |
| 09 OIDC | Per-client registration/issuers/keys, confidential and public code+PKCE flows, browser login/consent, persistent replay, live scope/claim maps, refresh rotation, introspection/revocation, scheduled key rotation and compatibility settings implemented; service grants implemented; explicit session-bound device authorization with per-client opt-in, persistent polling controls and white confirmation UI implemented; standalone HTTPS registration tester implemented; inbound trust and exact subject authentication implemented |
| 10 LDAP | TLS-only read-only bind/search/filter/compare/whoami, live API-token authority, reduced password views, scoped application passwords, attribute mappings, flattened membership, SSH/password-change publication, configurable base/limits and OpenLDAP container tests implemented |
| 11 Unix/Linux | POSIX identities/private groups, isolated passwords, encrypted bounded offline cache, local-file precedence, native glibc NSS/PAM adapters and Debian container tests implemented; local group grafts, SPN presentation and cached local-file resolution implemented; TPM-bound cache keys, optional PINs and real software-TPM container tests implemented; root-only home tasks, skeleton copies, stable homes, symlink/bind aliases and SELinux labeling implemented; Ubuntu 24.04, Fedora 44 and AlmaLinux 10 native NSS/PAM stacks and local-account fallback covered by container acceptance; FreeBSD 15.1 native NSS/OpenPAM, kernel peer credentials, rc.d services and nullfs homes implemented and tested in a container-hosted native guest; other Unix ABIs are not covered |
| 12 SSH | Validated labeled person/service keys, owner/self management, direct/cached host helpers, validity and revocation implemented; OIDC publication implemented; LDAP publication implemented |
| 13 RADIUS | Dedicated encrypted secrets, self-service/administrative lifecycle, live read-only integration authority, transitive allow groups, ordered VLAN rules, packaged FreeRADIUS PAP/PEAP-MSCHAPv2/EAP-TLS and real packet tests implemented |
| 14 Replication/HA | Deferred by request; PostgreSQL primary does not implement leaderless peer replication |
| 15 Directory sync | Source-scoped SCIM transactions, dedicated tokens, replay/checkpoints, database-enforced attribute authority, yielded credentials, source portal, refresh/finalise/terminate, and verified RFC 4533 OpenLDAP/389 worker implemented; opt-in POSIX, SSH and portable machine-password transfers with upgrade-preserving reimports implemented; primary password transfer with single-factor assurance implemented |
| 16 Declarative entries | Ordered JSON/Hjson person/group/service/OAuth assertions, content hashes, atomic files, source ownership, credential rejection, CLI/API reload, startup and SIGHUP implemented |
| 17 Backup/restore | Deferred by request |
| 18 Recycle bin | Deferred by request; retain the existing person recycle/inspect/revive behavior needed by account deletion, with no further expansion or automatic purge for now |
| 19 Maintenance | Explicit schema migration, startup origin/schema checks, database verification, upgrade check, reindex, vacuum and explicit domain rename implemented |
| 20 Monitoring | Public DB readiness, configurable diagnostics, separate JSON HTTPS/LDAPS denial audit, metadata-only request/database spans, W3C correlation and OTLP gRPC/verified HTTPS export with collector-outage tests implemented |
| 21 Email | Encrypted transactional queue, dedicated sender leases, metadata administration, retry/retention, verified SMTP/STARTTLS worker, reset delivery, public recovery and verified signup implemented and tested against a real container SMTP sink |
| 22 Branding | Simple white portal, domain display name, validated static image, local CSS overrides and seasonal preference implemented; per-application images implemented |
| 23 CLI/API | Python 3.12+ client/CLI with distribution DEB/RPM packages and system-Python acceptance; instance/session stores, structured account/group/service operations, raw mode, graph output, OpenAPI and local Swagger UI implemented; OIDC administration, group policy setters/resets, domain branding and schema inspection commands implemented; private breach-list preparation, dry-run, batch uploads and digest inspection implemented; partial metadata, validity and manager setters preserve hidden fields and original revisions; explicit anonymous CLI reads without cached credential inheritance implemented; standalone HTTPS OAuth tester implemented; structured remote-session, soft-lock, feature, graph and integration commands implemented |
| 24 Hardening | Deferred by request; retain the foundation's TLS, secret handling, bounded requests and container defaults |
| 25 Planning | Deferred by request; local Compose environment remains available for development/tests |

## Active scope completed

All active feature areas have completed their implementation slices. The final
acceptance run passed 364 API/browser tests, six Rust tests, real bind mounts,
native Ubuntu/Fedora/AlmaLinux clients, and the monitoring/restart/outage checks.
A separate container-hosted FreeBSD 15.1 guest passed 11 native scenarios using
Python 3.15.2. The uv/Sphinx manual contains 35 validated HTML pages.

Linux systemd boot, enforcing SELinux deployments, other Unix ABIs and native
FreeBSD TPM hardware are outside this acceptance coverage. These boundaries are
documented in the host integration guides.

Features 14, 17, 18, 24 and 25 will be handled separately at the user's request.
Their descriptions remain as reference specifications, not active implementation
work. Existing account deletion and baseline transport/container behavior remain
in place; this does not imply completing the deferred feature chapters.

Each slice needs an ADR, updated API/status documentation, container acceptance
tests and a local commit. The broad feature catalog needs multiple slices; each milestone records its remaining work rather than claiming the whole catalog.
