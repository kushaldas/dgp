Service accounts and automation
===============================

Service accounts represent applications and background jobs. They have immutable
UUIDs, names, display names, validity and a required live owner, but cannot enroll
interactive person credentials or sign into the portal.

Create and delegate
-------------------

An elevated service-account administrator can create a record::

    dgpctl service-account create build_worker 'Build integration' build_managers
    dgpctl service-account get build_worker
    dgpctl service-account validity expire-at build_worker clear
    dgpctl service-account manager show build_worker

The owner may be a person, service account or group, subject to normal delegation
rules. Live group ownership changes take effect immediately. Ordinary record
administration does not authorize token minting: only a live entry manager can
issue the service's credentials. Bootstrap cannot mint service tokens.

Issue one token per consumer
----------------------------

As a named elevated owner::

    dgpctl service-account token-generate build_worker 'CI reader'
    dgpctl service-account token-generate build_worker 'CI provisioner' --readwrite
    dgpctl service-account token-list build_worker
    dgpctl service-account token-destroy build_worker TOKEN_UUID

Supply ``--expires-at`` for a bounded lifetime and ``--compact`` when a compact
representation is useful. Both supported formats fit within 120 characters. The
full token is returned once; later listing exposes safe metadata only. Store it
in the consumer's private secret file or secret manager.

Tokens are read-only unless explicitly issued with ``--readwrite``. A token's
roles cannot exceed the roles held at issuance, and every request also checks
current service membership, validity, expiry, revocation and signing epoch.
Adding a role requires issuing a new token to use that authority. The same
applies to direct ownership: a token can act as the direct manager only of
entries the service already managed when the token was issued. Issue a new token
after making the service the manager of another group or service account. Removing a role
or revoking a token takes effect without waiting for token expiry.

Use a normal service token as an HTTP bearer, as a token-based LDAPS bind, or for
the supported OAuth exchange/binding paths. Individual integrations may impose
additional restrictions; RADIUS specifically requires a read-only token, while the
mail sender requires a writable token.

Generated HTTP passwords
------------------------

For clients that only support HTTP Basic, an elevated live owner can generate a
separate read-only credential::

    dgpctl service-account credential generate build_worker
    dgpctl service-account credential status build_worker
    dgpctl service-account credential delete build_worker

Use the current service name as the Basic username and the generated value as its
password, or use that value as an HTTP bearer. Regeneration revokes the previous
password. This does not revoke ordinary API tokens.

Generated HTTP passwords do not work for portal sign-in, Unix/PAM, LDAP, OAuth
token exchange or OAuth service binding. They retain live role checks and their
issued role ceiling; they cannot open a write window.

OAuth and host credentials
--------------------------

A confidential OAuth client may be bound to a normal service API token. The
binding's authority remains tied to that exact token and current service groups.
See :doc:`../integrations/oidc` for token exchange and client credentials.

Services may have POSIX identities, separate machine passwords, SSH public keys
and enrolled client certificate mappings. These do not convert the service into
an interactive person. Use dedicated tokens/credentials per integration so
retirement can revoke one consumer without disrupting unrelated workers.
