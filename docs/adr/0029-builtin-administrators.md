# ADR 0029: Protected emergency identities with ordinary authentication

Status: accepted.

Create stable `admin` and `idm_admin` person identities in a one-time schema
migration and assign only their respective `system_admins` and `idm_admins` roles.
These are emergency accounts, not an alternative authentication authority. They
have no initial credential, token or shared password. Existing authorized reset
ceremonies enroll them; normal read-only sessions, same-credential step-up,
credential revocation, account validity, high-privilege protection and current
policy govern every use. The bootstrap retirement gate still requires enrolled,
currently valid administrators in both roles. Named daily administrators remain
the preferred operating model.

The identity UUID, reserved name and liveness are protected by database triggers,
covering HTTP, declarative files and future writers. A deferred constraint checks
the mandatory role edge at commit, allowing ordinary delete/reinsert membership
replacement when the final graph preserves the emergency member. Reserved names
are accepted by metadata validation only for the corresponding existing fixed
UUID. New entries cannot claim them. Synchronization cannot adopt local entries.
A dedicated SQLSTATE maps these guards to the ordinary forbidden response; failed
transactions leave revisions, audit records and configuration ledgers unchanged.

The migration fails on any preexisting UUID/name collision instead of converting
another account into an administrator. It never resets credentials or reassigns
members on process restart. Operators can expire an emergency account, revoke its
credentials and apply stronger policy normally. Built-in status conveys identity
protection, not an exception to least privilege or an availability guarantee when
all credentials or policies have been deliberately disabled.

Container tests cover credential-free creation, two real TOTP/password enrollment
and step-up ceremonies, separated capabilities, help-desk rejection, bootstrap
retirement, immutable identity, direct SQL and declarative protections, membership
replacement and rollback, synchronization takeover rejection and restart identity.
