Troubleshooting
===============

Use the response status, current account state and the relevant worker's metadata
logs together. Avoid including secrets, tokens, private keys or full request bodies
in diagnostic reports.

Server will not start
---------------------

Check that the configured public origin is HTTPS, contains no path/query/userinfo,
and matches the stored domain. Confirm inbound TLS and secure cookies are enabled.
An origin change requires the explicit maintenance procedure, not a bypass flag.

Check the migration service result and run ``database verify`` or
``domain upgrade-check`` with the same image/configuration. Pending migrations
prevent serving. Verify database hostname/CA and mounted password permissions;
do not disable TLS verification to diagnose a certificate mismatch.

``/status`` false with a live process means the database readiness query failed.
``/health`` alone does not establish database readiness. Inspect stderr diagnostics
without enabling SQL parameter logging.

Login or write fails
--------------------

401 can indicate an expired account/session, revoked credential, soft lock or
stronger current policy. An attested passkey also depends on current model trust.
Confirm the exact WebAuthn origin and use the credential's enrolled relying party.

403 on a write can mean the session is read-only, lacks the role, does not own the
entry or is blocked by source authority. Reauthenticate with the original session
credential, then inspect current groups and yielded fields. A service token cannot
elevate itself or gain a role added after its issuance.

409 means a revision, name or replay conflict. Fetch the current object, compare
changes and submit the intended mutation with its revision. Do not retry a stale
full replacement silently. A hidden personal-data field should be preserved with
PATCH rather than copied as an empty value into PUT.

Credential changes seem missing
-------------------------------

Check whether the edit was committed. Staged enrollments, removals and host-password
changes are inactive until commit. A cancelled/expired capability cannot resume.
Device invitations only add credentials and cannot expose prior inventory. A
source-owned family must be yielded before local editing; a write window alone
is insufficient.

Repeated legacy imports intentionally preserve an already upgraded machine hash
when the exact source encoding is unchanged. This is expected idempotence, not a
failed import. Use the supported setter/import contract for a real password change.

LDAP or host login denied
-------------------------

Confirm LDAPS CA/hostname, configured base and enabled password binds. Generated
service HTTP passwords do not bind to LDAP. Application passwords require their
matching app subtree; Unix binds require POSIX and the separate machine password
unless explicit primary fallback applies.

On Linux, use ``dgp-unixd status`` and check both provider and tasks health. Verify
POSIX group membership and ``pam_allowed_login_groups``; an empty list denies all.
Local account/name/ID precedence can intentionally hide a conflicting directory
entry. Local-group mappings do not themselves authorize login.

Offline login requires a still-valid original online proof. A live denial purges
authorization and is not treated as an outage. A missing/corrupt cache key or wrong
TPM/PIN fails startup; it does not silently reset or downgrade the cache. Restore
the correct hardware/key context or perform an explicit complete cache reset.

Home creation fails
-------------------

Confirm the root tasks service is running and PAM account authorization succeeded.
Check that prefix ancestors are real root-owned directories without group/other
write permission. Existing data, conflicting aliases or incorrectly owned targets
are not overwritten. Bind mode needs the host mount namespace; mount-isolating
systemd options can hide mounts from login sessions.

For SELinux, install restorecon and configure file contexts for nonstandard paths.
Inspect an incomplete root-owned new home after a labeling/ownership interruption;
the service will not recursively repair arbitrary existing user content.

Mail not delivered
------------------

Check server mail enablement, a live writable sender token in
``idm_message_senders``, verified SMTP/STARTTLS connectivity and private mounted
credential paths. Inspect queue metadata for attempts and lease/retry timing.
Do not treat the public recovery form's 202 as evidence that an eligible account
or queue message existed. Test delivery through the administrative test-message
command instead.

Sync stops advancing
--------------------

A rejected batch keeps the prior checkpoint. Inspect the worker's exit status and
source/DGP metadata errors, then fix the source conflict or mapping and retry.
Configuration fingerprint changes require force-refresh. Check that group members
are in scope and source UUIDs are available. For native 389, confirm content-sync,
retro changelog and targetUniqueId configuration.

Yielded attributes remaining unchanged is expected. Another source cannot adopt
existing local/foreign entries, even if names match. Finalised/terminated sources
cannot resume. Configured password/SSH mappings require read access: an absent
attribute has removal semantics, so verify ACL changes deliberately.

Tracing absent
--------------

Check endpoint precedence, TLS CA/hostname, service name and metadata configuration.
No endpoint means no exporter. Collector outages leave the directory healthy and
may drop spans from the bounded queue. Confirm collector ingestion separately;
stdout denial audit and stderr diagnostics do not depend on exporter availability.
