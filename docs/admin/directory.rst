People, groups and delegated management
=======================================

Create and update people
------------------------

An elevated people administrator can create a person with a canonical name and
display name::

    dgpctl person create alice 'Alice Example'
    dgpctl person update alice --legalname 'Alice Example'
    dgpctl person update alice --mail alice@example.com

Names are lowercase ASCII, 1..64 characters, start with a letter, and otherwise
contain letters, digits, dot, underscore or hyphen. A name that reads as a UUID
(32 hexadecimal digits, ignoring hyphens) is rejected, so a name can never be
mistaken for another entry's immutable ID. Accounts and groups share the
same namespace. Intrinsic reserved names and the ``idm_`` prefix cannot be used
for ordinary new entries; the configurable denied-name list adds restrictions.
Display/legal names are bounded and cannot contain control characters.

Mail is an ordered list of up to 16 distinct addresses, with the primary address
first. ``--mail`` replaces the whole list; ``--clear-mail`` empties it.
``--clear-legalname`` removes the optional legal name. Ordinary self-service
name and mail changes require their specific policy groups. Reading an account
does not imply permission to read its legal name, history or mail.

Names and validity
------------------

Rename through ``person update NAME --new-name NEW_NAME``. The UUID stays fixed,
and name history records the former name. With HMAC name memorials enabled, account
names remain reserved after renaming; disabling new memorial recording does not
remove existing reservations.

Use validity rather than credential deletion to suspend access::

    dgpctl person validity show alice
    dgpctl person validity begin-from alice '2030-01-01T10:00:00+01:00'
    dgpctl person validity expire-at alice now
    dgpctl person validity expire-at alice clear

Dates require an explicit timezone and are normalized to UTC. ``now`` is accepted;
start dates additionally accept ``any``/``clear`` and expiry accepts ``clear``/
``epoch``. Expiry takes precedence over a future start. The same validity commands
apply to service accounts.

Deleting an ordinary person recycles it and immediately removes live access.
The existing API can inspect and revive recycled people with the same UUID and
revision checks. There is no automatic purge or complete recycle-bin management
feature yet. Names and POSIX numbers remain reserved. Built-in emergency accounts
cannot be renamed, deleted or detached from their mandatory administration role.

Groups and nested membership
----------------------------

Use::

    dgpctl group create engineering 'Engineering accounts'
    dgpctl group create linux_users 'Permitted Linux logins'
    dgpctl group add-members engineering alice
    dgpctl group add-members linux_users engineering
    dgpctl group list-members linux_users
    dgpctl group remove-members engineering alice

Direct member replacement is atomic and revisioned. Duplicate, missing, self and
cycle-producing edges are rejected; one operation is limited to 512 direct
members. Nested membership is resolved transitively. Automatic groups cannot be
edited manually, and built-in group names/identities cannot be renamed or removed.

``GET /api/v1/entries/{uuid}/memberof`` reports effective memberships. Group
listing and member listing are paginated; never treat the first page as the full
graph. ``dgpctl graph mermaid`` and ``graph graphviz`` provide graph output.

Delegate one entry
------------------

A group or service account may have ``entry_managed_by`` pointing to a live account
or group. Delegation is separate from ordinary metadata::

    dgpctl group manager show engineering
    dgpctl group manager set engineering team_managers
    dgpctl group manager set engineering clear
    dgpctl service-account manager set build_worker team_managers

Service accounts always require an owner; their manager cannot be cleared.
Changing a high-privilege entry's manager requires access-control administration.
Nested ancestors of privileged groups receive corresponding protections so a
manager cannot bypass privilege boundaries by adding an indirect membership.
Management counts as well: a group that manages a privileged service or group,
directly or through other managed entries, is protected in the same way.

Partial and full updates
------------------------

Structured CLI setters use PATCH and preserve omitted fields, including personal
data hidden from the caller. Raw PUT replaces the full editable representation;
omitted optional fields can be cleared. Neither ordinary PUT nor PATCH changes
manager or account policy. Those fields use dedicated routes and permissions.

Every setter carries an expected revision. On HTTP 409, fetch the current entry,
review what changed and retry the intended edit against that revision. Do not
blindly replay a stale full object.
