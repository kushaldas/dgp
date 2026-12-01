Directory concepts
==================

Identity and names
------------------

A person, service account or group has an immutable UUID. Names are convenient
lookup keys in one shared namespace and can change. Integrations should retain
UUIDs, not assume a display name or old login name permanently identifies someone.
A service principal name (SPN) combines the canonical name and directory host.

People have display names, optional legal names, ordered email addresses and an
optional validity window. Legal names and history are personal data; ordinary
readers do not receive them. Email exposure has its own role checks. The first
email address is the primary one.

Groups contain people, service accounts or other groups. Membership is transitive;
cycles are rejected. Automatic groups track live people without editable member
lists. A role is a capability granted by membership in a built-in group.

Authority and authentication
----------------------------

Authentication proves which identity controls a request. Authorization checks
what that identity may do now. DGP rechecks current account validity, credential
revocation, groups, policy and session deadlines on requests and again inside
write transactions.

Interactive sessions begin read-only. Reauthentication with the same credential
opens a bounded write window. Service tokens instead carry an explicit read/write
flag and an issuance-time role ceiling; effective privileges are the intersection
of that ceiling and current roles. Removing a role takes effect immediately, while
adding a role does not broaden an old service token.

A credential is scoped to its purpose. Passkeys and password/TOTP credentials sign
into the portal. Unix passwords authenticate machine logins and LDAP binds.
Application passwords work only in a registered LDAP application subtree. RADIUS
secrets work only for network access. Service API tokens are machine credentials,
and generated service HTTP passwords are a narrower read-only alternative.

Policies and ownership
----------------------

Account policies compose from all applicable groups. Stronger credential and
password requirements win; shorter session and search limits win. Attestation
allowlists intersect. A policy cannot be weakened merely by adding another group.

Entry management delegates one entry to an account or group without granting
all-directory administration. Changing the manager is a separate operation.
High-privilege groups and their ancestors have additional delegation protections.

A synchronization source owns its imported entries. Local operators may change
only attributes that source has yielded, and still need normal local permissions.
Yielding is not a role grant. Source ownership is checked in PostgreSQL triggers
as well as application code.

Transactions and revisions
--------------------------

Directory mutations carry an expected revision. A stale revision yields HTTP 409
instead of overwriting somebody else's change. Full PUT replacement and partial
PATCH have different omission semantics; see :doc:`reference/api-conventions`.

Credential changes are staged behind a short-lived edit capability. Commit applies
the entire edit atomically; cancel discards it. A reset invitation grants enrollment
capability, not an authenticated user session. Reciprocal identity verification
proves control of two sessions without granting recovery or administrative rights.

Deletion and validity
---------------------

Expiring an account denies authentication while preserving its identity and data.
Use expiry to suspend access. Deletion removes the account from live directory
views and preserves its UUID and records for the existing recoverable-person
workflow. Automatic recycle expiry, broad recycle management and backup/restore
are not complete features.

POSIX IDs stay allocated after deletion so a later account cannot accidentally
inherit ownership of files through an ID reuse. Optional keyed name memorials
similarly reserve account names without publishing a plain name history.
