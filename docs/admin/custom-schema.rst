Custom schema and access profiles
=================================

Auxiliary classes let operators store typed organization-specific attributes on
existing people, groups and service accounts. Custom access profiles grant named
groups permission to read or change selected auxiliary attributes. These fields
are separate from built-in identity, credential, policy and membership fields.
They do not grant roles, become OAuth claims, or appear in LDAP/public projections.

Define attributes and classes
-----------------------------

Use an elevated ``idm_schema_admins`` session. Attribute, class and profile names
start with ``x_`` followed by a lowercase letter, then lowercase ASCII letters,
digits or underscores (64 bytes maximum). Names remain reserved after deletion.

An attribute configuration file might contain::

   {
     "description": "Internal department name",
     "syntax": "string",
     "max_length": 120,
     "multivalue": false
   }

Create it and an auxiliary person class::

   dgpctl schema attribute create x_department department.json
   dgpctl schema class create x_employee employee.json

The class file names its allowed and required attributes::

   {
     "description": "Employee information",
     "base": "person",
     "attributes": ["x_department"],
     "required": ["x_department"]
   }

``base`` is ``person``, ``group`` or ``service``. Attributes support ``string``,
signed 64-bit ``integer``, ``boolean`` and ``uuid`` syntax. Strings reject control
characters and default to 1024 bytes, with a configurable maximum of 4096.
``multivalue: true`` requires a nonempty array of unique values, with ``max_items``
defaulting to 32 and bounded to 64. Null is reserved for removing an attribute.
UUID values are syntax-checked; they are not foreign-key references.

Use ``schema attribute get|list|search`` and ``schema class get|list`` to inspect
definitions. Authenticated ``GET /api/v1/schema`` includes auxiliary class schemas.
Creation is limited to 256 active attributes and 64 active classes. Schema
administration alone grants no permission to read or edit stored extension values.

Assign data atomically
----------------------

Create a patch file with class assignment and values together::

   {
     "classes": ["x_employee"],
     "attributes": {"x_department": "Research"}
   }

Then use the entry's extension revision::

   dgpctl person extensions show alice
   dgpctl person extensions patch alice patch.json --revision 0

The ``extensions show|patch`` commands also work on ``group`` and
``service-account``. Revisions are separate from ordinary metadata revisions.
An entry with no extensions starts at revision zero. Every successful patch
advances the revision; stale requests return ``409``.

Omit ``classes`` to retain current assignments; supplied classes replace the set.
Omitted attributes retain their current values, including values hidden from the
caller. Set a value to null to remove it. Every stored attribute must be allowed
by an assigned class, and all required attributes must remain present. Removing
a class does not silently delete its data. Each entry supports at most 16 classes,
64 attributes and 16 KiB of serialized attribute data; normal request limits also
apply. The complete patch validates and commits atomically.

Entry administrators have full extension access. Existing group and service
managers retain metadata delegation. Sensitive groups require
``idm_access_control_admins``; ordinary group administration or delegation does
not bypass that boundary. Source-controlled entries require the source to yield
``custom_attributes``. This rule is also enforced by a database trigger. Current
SCIM workers do not import extension values.

Grant a custom profile
-----------------------

Use an elevated ``idm_access_control_admins`` session and a JSON profile::

   {
     "description": "Department support",
     "receiver": "RECEIVER-GROUP-UUID",
     "target": {
       "kind": "person",
       "memberof": "EMPLOYEE-GROUP-UUID"
     },
     "read": ["x_department"],
     "write": ["x_department"],
     "assign_classes": false
   }

Create and inspect it::

   dgpctl system access-control create x_department_support profile.json
   dgpctl system access-control list
   dgpctl system access-control get x_department_support

``receiver`` is a live group UUID. ``target.kind`` is required; optional
``target.entries`` restricts to up to 128 entry UUIDs, and ``target.memberof``
requires current transitive membership in the named group. All supplied target
conditions must hold. Omitting both restrictions matches the given entry kind.
Group references bind UUIDs, so deleting and recreating a same-named group cannot
restore a grant.

Read and write attribute sets are independent. ``assign_classes`` separately
permits changing auxiliary class assignments; it grants no attribute write rights.
Matching profiles combine by union. There are at most 128 active profiles.
High-privilege targets cannot be reached through custom profiles; use existing
administrative authority or permitted service ownership instead.

Initial person sessions and ordinary service tokens remain read-only. Interactive
writes require current reauthentication; service tokens additionally retain their
issued group ceiling. Adding a group after token issuance does not retroactively
grant its profiles. Removing membership, changing a target group, deleting a
profile or revoking the credential affects subsequent requests immediately.

Read and mutation responses expose only attributes the caller may read. A
write-only grant never echoes its submitted values. Class assignments and the
shared extension revision are visible to callers holding an applicable extension
grant. A caller with no grant receives ``403``. Custom values are read only through
the authenticated extension API, not public lists, anonymous APIs or exports.

Change or retire definitions
----------------------------

Updates replace the complete definition and require its observed revision::

   dgpctl schema attribute update x_department department.json --revision 1
   dgpctl system access-control update x_department_support profile.json --revision 1
   dgpctl system access-control delete x_department_support --revision 2
   dgpctl schema class delete x_employee --revision 1
   dgpctl schema attribute delete x_department --revision 2

Schema changes validate existing data, including recycled records, before commit.
A change that would invalidate data is rejected without advancing the revision.
Remove dependent values/classes/profiles before deleting definitions. Database
indexes for class and attribute membership are maintained automatically; schema
input never becomes executable SQL or a regular expression. Audit records contain
operation metadata, not auxiliary field contents. Source ownership, protected
built-ins and ordinary credential authority remain independent constraints.
