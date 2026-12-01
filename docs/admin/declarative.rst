Declarative entries
===================

Use declarative files for reviewed local metadata assertions. They do not enroll
credentials or accept secrets. Synchronization sources remain authoritative over
attributes they have not yielded.

Configure and reload
--------------------

Set TOML ``migration_path`` or ``DGP_MIGRATION_PATH`` to an operator-controlled
directory. Relative paths resolve against the configuration file's directory.
Compose mounts ``DGP_ENTRY_MIGRATIONS`` at ``/data/migrations.d`` read-only.

Reconciliation runs before HTTPS/LDAPS startup, on SIGHUP, or through an elevated
system administrator command::

    dgpctl system entries reload

The API is ``POST /api/v1/system/entries/reload`` and returns ``{"applied": N}``.
A request cannot choose a filesystem path or submit its own assertions. SIGHUP
also retains the runtime's TLS certificate reload behavior.

File contract
-------------

Files must be regular nonsymlink ``<digits>-<name>.json`` or ``.hjson`` files.
They are processed in lexical order. Limits are 1000 files, 2 MiB per file, 32 MiB
total and 1000 assertions per file. Each file has an immutable UUID and assertion
list:

.. code-block:: json

   {
     "id": "632b88e4-7a8a-45fa-bd2c-cdd6ee315d29",
     "assertions": [
       {
         "state": "present",
         "id": "d8e6faf6-3fda-42bd-a2da-6f6b493d94bb",
         "class": ["person", "account"],
         "name": "alice",
         "displayname": "Alice"
       },
       {
         "state": "present",
         "id": "08014fb1-8423-4f15-9d4c-82dbf291712a",
         "class": ["group"],
         "name": "engineering",
         "member": ["alice"]
       }
     ]
   }

Supported classes are person/account, group, service_account/account and oauth2.
New entries need a class; existing class and UUID cannot change. Group members,
managers and OAuth group-map references accept live UUIDs or canonical names.
Person/group creation precedes service/OAuth creation and membership resolution;
service owners must exist when their assertion is processed.

Metadata semantics
------------------

Present attributes replace their previous values; omitted attributes survive.
Null clears optional fields and memberships, but not required identity fields.
Use ``displayname`` or ``display_name`` for accounts. Groups can declare mail,
description, members, manager and policy. Services require a manager. OAuth
assertions use the normal public configuration schema; client type and name stay
immutable and keys/secrets are generated internally.

``state: absent`` accepts only the target UUID and applies existing soft-deletion
behavior. Deleted entries are never implicitly revived. Built-in identity,
automatic-membership and source-ownership protections remain in force.
Passwords, hashes, tokens, private keys, client secrets, POSIX enrollment and
unknown fields are rejected, including unknown null OAuth fields.

Transactions and repeated runs
------------------------------

The full file set is parsed before any writes. Each changed file applies as one
transaction; its content digest is recorded with its successful changes. A failure
rolls back that file, while earlier committed files remain applied. Files are not
one global transaction.

An unchanged digest is skipped, preserving manual changes made after a prior
application. Editing a file intentionally reasserts its listed values. Duplicate
file UUIDs and malformed files fail instead of guessing an order or identity.
Review both file content and IDs when moving assertions between files.
