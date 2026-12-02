# ADR 0012: Read-only LDAPS and application-scoped passwords

Status: accepted.

## Decision

DGP provides an optional LDAPv3 listener using `ldap3_proto` for BER framing and
Rustls for mandatory TLS. `DGP_LDAP_BIND` selects the address; an unset value
turns the listener off. Compose enables port 3636. The listener loads the same
certificate and private key as HTTP. A bad identity or bind address prevents
startup. Restart DGP after rotating its LDAP certificate; HTTP retains the
Tunnelbana reload behavior. There is no plaintext listener or StartTLS upgrade.

The supported operations are simple bind, search, compare, unbind and Who Am I.
All modification operations are refused regardless of caller privilege. Unsupported
critical controls are rejected; unknown noncritical controls can be ignored.
Connection count, TLS handshake time, idle time, BER bytes/depth, search duration,
filter evaluations, results, requested attributes and group fanout are bounded.
The 64-connection global ceiling is partitioned by a maximum of eight active
connections per source address. A client must send its first LDAP message within
five seconds; anonymous connections then have a 30-second idle deadline while
successfully bound connections retain 120 seconds. Peer counters contain active
connections only and are removed on every disconnect or timeout path.

## Identity and authorization

| Proof | Connection identity | Directory visibility | Rechecked on each operation |
| --- | --- | --- | --- |
| No credentials | Anonymous | Public attributes | Anonymous account validity and policy |
| Signed service API token | Token digest | Current roles intersected with issuance ceiling | Token/epoch/account validity and current groups |
| Unix password | Person UUID and password-change timestamp | Public attributes | Account validity, password presence/generation, password-bind setting |
| Explicit primary fallback | Person and credential reference/generation | Public attributes | Account, credential, policy opt-in, absence of Unix password |
| Application password | Person and application-password UUID | Public attributes | Account, password, application, allow-group membership and password-bind setting |

A successful password bind does not inherit the person's administrative or PII
rights. It can read public data even when the anonymous reader is disabled. A new
bind clears the old identity before validating either credentials or controls.
Service HTTP passwords, interactive session tokens and application passwords are
not accepted as LDAP API tokens. Submitted plaintext credentials are never kept
on the connection or logged.

Search and compare use the same attribute projection. Filtering happens only on
that projection, including private mail/legal-name attributes. A repeatable-read
transaction covers proof validation, attributes and memberships, preventing an
operation from mixing authorization from one graph snapshot with data from another.
Credential mutations and bind verification share the existing graph write lock.
Password binds also share the replica-wide global, peer and peer/account admission
buckets used by HTTP authentication. Failed Unix/primary password proofs persist
only a fixed two-second soft lock before returning.

## Application credentials

Application administrators register a stable name, display name and live allow-group
UUID. A named, elevated person can generate a random 256-bit password for
one application/device label. The password is shown once; only its digest is
stored. Management responses contain metadata, never that digest. The portal
keeps the displayed password in memory and clears it when dismissed or navigating.
Changing an application's allow group or deleting the application permanently
revokes existing passwords. Group removal immediately blocks use without requiring
a credential sweep. Users can revoke old passwords even after losing group access.

Application subtrees `app=NAME,BASE` expose the same authorized flat directory,
with subtree-relative DNs. Application-password binds must name that subtree and
cannot fall back to Unix or primary passwords. POSIX enrollment is not needed for
application passwords.

## Compatibility

The default naming context is derived from the domain host. A domain administrator
can set an alphanumeric `dc`, `ou` or `o` base; this takes effect at restart.
Wildcard `*` selects native attributes; `+` includes compatibility mappings, and
explicit mapped names also work. UID and private GID share the directory's single
POSIX number. Group `member` values are DNs; `memberof` contains flattened nested
membership. Password change time and active-account SSH public keys are published.

The gateway does not support LDAP writes, SASL, referrals, paged search, arbitrary
matching rules or synchronization controls. Unsupported matching rules evaluate
as undefined, including beneath NOT. APIs remain the management interface.

## Verification

Container acceptance tests use OpenLDAP `ldapsearch`, `ldapwhoami`, `ldapcompare`
and `ldapmodify`, plus persistent libldap connections for revocation checks.
They exercise normal CA/hostname validation, rejected untrusted TLS, real BER
traffic, scope/filter/mapping behavior, write refusal, visibility boundaries,
failed rebinds, credential revocation, Unix soft locks, primary fallback,
application/group scoping and live configuration limits. HTTP/browser and CLI
checks cover credential generation and one-time display. Rust checks and the
full existing regression suite run only in containers.
