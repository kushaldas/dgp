Credential administration
=========================

Enrollment and recovery
-----------------------

Prefer an invitation so the recipient enrolls their own secret::

    dgpctl person create-reset-token alice
    dgpctl person create-reset-token alice --ttl 7200
    dgpctl person send-reset-token alice
    dgpctl person send-reset-token alice --mail backup@example.com

Reset invitations last one hour by default and at most 24 hours. An alternate mail
address must already belong to the account. The emailed route returns a message
UUID, not the enrollment capability. Removing the destination address invalidates
an unused email capability, including an edit already started from it.

People administrators, onboarding operators and service-desk roles have the
implemented reset permissions. Only people administrators may reset a protected
high-privilege person. Resetting a member of ``system_admins`` or ``idm_admins``
requires membership of that silo; silo members can reset each other without a
people-administration role (see :doc:`access-policy`). Source-owned credentials additionally require the relevant
attribute to be yielded. Invitations do not sign a person in and are consumed
atomically when their credential edit commits.

For a direct assisted edit, ``dgpctl person credential update PERSON`` uses the
same staged transaction and normal permissions. Do not use reset or credential
removal as an account-locking mechanism; expire the account instead.

Soft locks and sessions
-----------------------

Each failed password, TOTP, recovery-code or passkey proof (HTTP login, LDAP bind
and Unix authentication alike) holds that credential for the failing peer only:
2 seconds after the first consecutive failure, doubling with each further one up
to 5 minutes. Other peers are unaffected, so a stranger cannot lock anyone out.

For MFA credentials the TOTP or recovery-code step always continues to the password
step, and both factors are judged together there; the response never reveals which
one was wrong. A wrong code submitted with the correct password additionally holds
the credential for every peer, on the same 2-second-doubling, 5-minute-capped
schedule. This bounds online TOTP guessing against a known password however many
addresses it uses, and can only be triggered by someone who holds the password.
Successful authentication clears both holds. Per-peer holds expire from storage
after an hour without failures.

Durable buckets limit repeated ceremonies for one minute across HTTP and LDAP:
1,000 from one peer and 20 for one peer/account pair. IPv6 peers are grouped by
/64. The larger peer budget accommodates shared gateways and NATs. A domain-wide
count of 5,000 per minute and 100 per minute against one account only log
warnings; they never refuse authentication, so they cannot be used for lockout.

A support operator can clear holds and the failure count through
``POST /api/v1/persons/{uuid}/softlock-reset``. The operation includes separate
Unix soft locks and does not change passwords or bypass policy.

Deleting a credential invalidates its sessions. Replacing an MFA password revokes
bound sessions and outstanding login challenges; renames and recovery-code
rotation preserve sessions. Domain-wide session revocation advances the signing
epoch through ``POST /api/v1/system/revoke-sessions`` and requires elevated domain
administration.

Attested authenticator trust
----------------------------

System administrators import named manufacturer/model profiles from canonical
FIDO metadata-tool CA-root JSON. Prepare a reviewed profile using the packaged
verifier::

    docker build -f tooling/Dockerfile -t dgp-mds:dev .
    docker run --rm --read-only --tmpfs /tmp dgp-mds:dev query --bundled 'desc cnt yubikey' > trusted-authenticators.json
    dgpctl system attestation create approved_hardware trusted-authenticators.json
    dgpctl system attestation get approved_hardware
    dgpctl group account-policy webauthn-attestation-ca-list engineering approved_hardware

The bundled signed metadata is a release snapshot, not a live revocation feed.
Review its freshness and manufacturer status. A live ``fetch`` verifies the feed
before replacing the cache; failure never silently substitutes bundled data or
changes server policy. ``tooling/README.md`` describes the pinned verifier and
cache workflow.

Updates and deletion require the revision originally inspected::

    dgpctl system attestation update approved_hardware trust.json --revision 2
    dgpctl system attestation delete approved_hardware --revision 3

Profiles allow at most 64 CAs and 4096 models within a 1 MiB document; at most 64
profiles are active. The server validates root fingerprints, CA constraints and
model maps. Enrollment, commit, login and existing sessions all check current
trust. Withdrawing a model can immediately invalidate existing sessions without
deleting the enrolled credential. Removed profile names are not reusable.

Breach-list operations
----------------------

The mandatory breach list stores SHA-256 digests and has no disable/delete
operation. The shipped seed is intentionally small; it is not a comprehensive
leaked-password corpus. Prepare an approved local list privately::

    dgpctl system badlist prepare words.txt digests.txt
    dgpctl system badlist upload digests.txt --pre-hashed --dry-run
    dgpctl system badlist upload digests.txt --pre-hashed
    dgpctl system badlist show --limit 100

Preparation and dry-run need no server configuration, credentials or session
store. Input is UTF-8 lines or hexadecimal digests with ``--pre-hashed``. Only
line endings are stripped, preserving password spaces and Unicode. Blank lines
are ignored. Input is bounded to one million lines and 128 MiB; password lines
are at most 128 characters. Output is a new mode-0600 file and never overwrites an
existing file or symlink.

The whole input is validated before any network write. Upload uses batches of 128
digests and reports submitted/acknowledged records, including duplicates. Earlier
successful batches remain if a later request fails; repeating the upload is safe.
Listing is ordered keyset pagination, with an exclusive ``after`` digest and
``next_after`` cursor. Domain administration and a write window are required for
upload; preprocessing alone proves no server permission.

Portable legacy machine-password imports
----------------------------------------

An elevated Unix administrator can migrate an existing encoded machine password
for a POSIX person or service account::

    dgpctl person posix import-password alice legacy.hash
    dgpctl service-account posix import-password appliance legacy.hash

Use ``-`` instead of a filename for stdin. The hash is never a command-line value
or success output. The API accepts a write-only ``hash`` field at
``POST /api/v1/entries/{uuid}/unix-password/import``.

Supported portable encodings include Argon2id PHC/LDAP, PBKDF2 LDAP/Django/passlib,
LDAP SHA/SSHA-1/256/512, Samba/IPA NT hashes and modular crypt MD5/SHA-256/SHA-512.
Encoded size, decoded sizes and KDF work factors are bounded before verification.
Malformed, excessive or unsupported encodings are rejected without replacing the
current credential. TPM-bound hashes cannot be copied as portable values; their
original hardware/key context is required and is not accepted by this endpoint.

Imports bypass plaintext strength assessment only through this explicit migration
authority; ordinary password setters retain every mandatory check. Imported
material is encrypted and never returned. A successful HTTP machine login or LDAP
bind upgrades it to native Argon2id without changing password age or source
ownership. Repeating the exact import preserves that upgrade and soft-lock evidence.
Different imported material changes the generation and invalidates old LDAP binds.
A normal password replacement forgets the import fingerprint.

These imports affect machine passwords only. Interactive migration uses the
separate operation and assurance rules below.

Primary-password migration
--------------------------

Use a separate, elevated people-administration operation for interactive migration::

    dgpctl person credential import-password alice legacy.hash

The endpoint is ``POST /api/v1/persons/{uuid}/credentials/import-password`` with
write-only ``hash`` input. It creates or replaces one migration-only ``password``
credential, preserving other MFA/passkeys. Self-service and help-desk reset rights
alone do not permit hash imports, service tokens cannot import, and the
administration-silo boundary applies as for resets. The accepted formats and work limits are the
same as machine imports; copied TPM-bound values remain unsupported.

This is single-factor authentication. Its assurance stays ``any`` after an
Argon2id upgrade, and an MFA/passkey policy blocks login and existing sessions.
The server selects a direct password challenge for this credential while retaining
TOTP-first ordering for MFA. Sessions still start read-only; same-credential
reauthentication opens the ordinary write window.

Repeated identical imports preserve upgrades, age, soft locks and sessions.
Changed imports revoke the credential's sessions and outstanding challenges.
The normal staged editor can rename, remove or replace its password, with all
mandatory checks and the 15-character single-factor floor. Password replacement
clears the import fingerprint and revokes sessions. Recovery codes require MFA.

The SCIM ``primary_password`` attribute and independent LDAP-worker
``primary_password_attribute`` mapping support source-owned migration. Null or
absence of a configured source attribute retires the imported credential, while
yielded/omitted attributes preserve local state. See :doc:`../integrations/sync`.
