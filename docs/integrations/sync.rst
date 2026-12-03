Incoming directory synchronization
==================================

A sync source owns its imported entries and commits changes through a bounded,
atomic SCIM-based bulk interface. The supplied RFC 4533 worker reads OpenLDAP
syncprov or native 389 Directory Server/FreeIPA content synchronization over LDAPS.
It stores its checkpoint only in DGP.

Create a source and token
-------------------------

All source administration requires current elevated ``system_admins`` authority::

    dgpctl system sync create legacy_directory
    dgpctl system sync generate-token legacy_directory 'Import worker'
    dgpctl system sync get legacy_directory

The dedicated ``syn_`` token is shown once and only its digest is stored. Keep it
in a private file. It cannot call ordinary directory APIs. ``destroy-token SOURCE``
revokes all source tokens without deleting the checkpoint, allowing replacement
credentials to resume the same import.

Attribute ownership
-------------------

By default local writes to imported attributes are denied. Yield selected
attributes to permit normal locally authorized operations::

    dgpctl system sync set-yield-attributes legacy_directory passkeys
    dgpctl system sync get-yield-attributes legacy_directory
    dgpctl system sync set-credential-portal legacy_directory https://legacy.example.com/credentials

The yielded list is a full replacement. Yielding does not grant local roles and
cannot give a source authority over somebody else's entry. A source group that
becomes privileged locally, for example because it is made the owner of a
privileged service account, keeps reconciling while its member set is unchanged,
but a batch that changes its members is rejected; such changes need local
access-control administration. The portal displays
the configured source credential link. PostgreSQL guards cover metadata,
membership, policy, POSIX, SSH and credential families, including writers outside
the normal profile handler.

Supported names are name, display_name, legal_name, mail, valid_from, expires_at,
description, entry_managed_by, policy, member, posix, ssh_public_keys, passkeys,
primary_password, unix_password, application_passwords, radius_secret and
certificates. Not every owned family has a corresponding source import mapping;
see the supported bulk contract below.

Configure the LDAP worker
-------------------------

Copy ``sync/example.toml`` into the worker's read-only data directory::

    [dgp]
    uri = "https://identity.example.com"
    ca = "/data/dgp-ca.crt"
    token_file = "/data/sync-token"

    [source]
    uri = "ldaps://ldap.example.com:636"
    ca = "/data/source-ca.crt"
    bind_dn = "cn=dgp-sync,dc=example,dc=com"
    password_file = "/data/source-password"
    base = "dc=example,dc=com"
    filter = "(|(objectClass=inetOrgPerson)(objectClass=groupOfNames))"
    max_entry_bytes = 1048576
    uuid_attribute = "entryUUID"

The container runs as UID/GID 10001, which must be able to read private token and
bind-password files (0400/0600). It verifies both TLS peers, disables referrals,
and bounds decoded source entries. Start the supplied periodic worker with::

    docker compose -f sync/compose.yaml up -d --build

The script also supports a single run, or ``--interval SECONDS`` with at least
10 seconds. Configuration changes require
``dgpctl system sync force-refresh SOURCE`` before continuing, because the saved
cookie is bound to the source configuration.

Source preparation
------------------

OpenLDAP needs the syncprov overlay and sufficient read/search access for the
selected tree. Native 389/FreeIPA uses ``uuid_attribute = "nsUniqueId"`` and needs
both content synchronization and the retro changelog with deletion identity
retained. A source-host configuration example is::

    dsconf INSTANCE plugin contentsync enable
    dsconf INSTANCE plugin retro-changelog enable
    dsconf INSTANCE plugin retro-changelog set --attribute nsuniqueid:targetUniqueId

Restart/reload according to the source's plugin requirements. FreeIPA typically
uses the accounts subtree. The worker namespaces immutable source UUIDs by DGP
source UUID; names are not persistent identity keys. DN-valued member/uniqueMember
groups are supported, while memberUid-only groups are rejected as ambiguous.
Operational account-lock lookups verify the immutable UUID so a changed DN cannot
transfer validity to another identity.

Bulk/checkpoint semantics
-------------------------

``GET /scim/v2/SyncState`` returns source UUID, revision, opaque state and retained
entry identities. ``POST /scim/v2/Bulk`` accepts a batch UUID, exact ``from_state``
revision, new opaque ``to_state`` and PUT/DELETE operations under ``/Users/UUID``
or ``/Groups/UUID``. Limits are 1000 operations, 2 MiB request, 64 KiB state and
10000 retained entries per source, including tombstones.

User fields include userName, displayName, ordered emails and active. The DGP
Account extension supplies legal_name and validity. Groups supply displayName,
member UUIDs and the DGP Group description extension. Supplied metadata replaces
its value; omitted metadata survives. Existing yielded attributes remain local.

All operations, audit records and the checkpoint commit together. Membership may
refer to entries created later in the same batch, but only within this source.
Foreign/local UUID adoption, cycles, collisions and malformed entries roll back
the entire batch. An exact batch-UUID retry returns the prior committed result;
a different body with that UUID conflicts. Tokens are revalidated on replay.
Partial-success SCIM bulk mode is unsupported. Replay digests for new batches
are keyed, so password-bearing requests do not create an offline verifier in the
replay ledger. Historical metadata-only replay records remain readable.

Host attribute transfers
------------------------

The source host-transfer implementation adds Account extension fields
``posix``, ``ssh_public_keys`` and ``unix_password``; Group accepts ``posix``.
Container acceptance includes real OpenLDAP and 389 sources plus restart and
outage checks; see
:doc:`../reference/status`.
Include the extension URN in ``schemas``. For example:

.. code-block:: json

   {
     "urn:dgp:params:scim:schemas:extension:1.0:Account": {
       "posix": {"gidnumber": 10042, "shell": "/bin/bash"},
       "ssh_public_keys": {"workstation": "ssh-ed25519 ..."},
       "unix_password": "{SSHA512}..."
     }
   }

Omitted values preserve current state. POSIX null is rejected so number allocations
remain reserved. A source-supplied number must be 1000..2147483647, so a source
cannot assign host system IDs such as a local ``docker`` or ``shadow`` group. SSH is a complete map of at most 64 labels; an empty object
removes keys. A machine-password hash uses the bounded portable import formats;
null removes it. Proof upgrades remain intact when unchanged source material is
resubmitted. Yielded host fields are ignored even on initial creation. A bad key,
hash or numeric collision rejects the entire batch and checkpoint.

Worker mappings are explicit and off by default::

    import_posix = true
    ssh_attribute = "sshPublicKey"
    unix_password_attribute = "userPassword"

``ssh_attribute`` also accepts ``ipaSshPubKey``. Password mapping also accepts
``sambaNTPassword`` or a 16-byte binary ``ipaNTHash``. Configured attributes must
be readable: an absent password removes the source-owned machine password and an
absent SSH attribute removes source-owned keys. Unconfigured mappings preserve
state. Missing POSIX attributes preserve allocated IDs. Distinct uidNumber and
gidNumber are rejected because DGP uses one UID/private GID; review an explicit
remapping before import. These mappings do not import interactive passwords.

Finish or abandon migration
---------------------------

``force-refresh`` clears the cookie and advances revision without releasing entry
ownership. To end the relationship irreversibly::

    dgpctl system sync finalise legacy_directory --confirm legacy_directory
    dgpctl system sync terminate legacy_directory --confirm legacy_directory

Choose one operation, not both. Finalise releases imported entries into local
management. Terminate soft-deletes them and retains provenance. Both retire the
source/tokens permanently; a replacement source cannot adopt retained local or
foreign tombstones. Test representative account access before finalising migration.

Primary password mapping
------------------------

Set ``primary_password_attribute`` independently to ``userPassword``,
``sambaNTPassword`` or ``ipaNTHash`` to migrate interactive passwords. The SCIM
Account extension uses ``primary_password`` with an encoded hash or null. This
creates a migration-only single-factor credential; it never creates MFA or
removes other enrolled authenticators. Source replacement/removal revokes its
sessions and challenges. Identical retransfers preserve native upgrades.

Yielding ``primary_password`` preserves local changes, including at initial
creation. An absent configured source attribute revokes the imported credential;
an omitted mapping leaves it unchanged. Primary and machine passwords are never
copied implicitly. Configuring both mappings deliberately imports into both
scopes. Review source read permissions and require force-refresh after changing
mapping configuration. MFA/passkey policy still blocks this single-factor
credential, and ordinary local password edits enforce a 15-character floor and
mandatory breach/strength checks.

Custom auxiliary fields
-----------------------

Source-owned entries require an explicit ``custom_attributes`` yield before local
auxiliary classes or values can be changed. The database enforces this alongside
other source-owned fields. Current SCIM worker mappings do not import custom
extension values. See :doc:`../admin/custom-schema` for the separate typed API.
