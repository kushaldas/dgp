# Directory API v1

This preview API is operator-only. Every `/api/v1` route requires
`Authorization: Bearer <bootstrap-token>`, including reads and recycle inspection.
It exposes personal data only to that operator. There is no anonymous directory
view, user login, or service-account token support yet. HTTPS is mandatory.
Responses use `Cache-Control: no-store`; JSON bodies are limited to 16 KiB.

## Routes

| Method | Path | Result |
| --- | --- | --- |
| POST | `/api/v1/persons` | Create person, 201 and `Location` header |
| GET | `/api/v1/persons` | Live directory, bounded UUID pagination |
| GET | `/api/v1/persons/{uuid}` | Live person, 200 or 404 |
| PUT | `/api/v1/persons/{uuid}?revision=N` | Replace editable fields, 200 |
| DELETE | `/api/v1/persons/{uuid}?revision=N` | Recycle person, 200 with new revision |
| GET | `/api/v1/recycle-bin` | Recycled people, same pagination |
| GET | `/api/v1/recycle-bin/{uuid}` | Inspect recycled person |
| POST | `/api/v1/recycle-bin/{uuid}/revive?revision=N` | Restore same UUID and attributes |
| GET | `/status` | Public readiness: JSON boolean, 200 or 503 |
| GET | `/ui` | Public landing page; no directory data |

## Create and replace

```json
{
  "name": "demo_user",
  "display_name": "Demonstration User",
  "legal_name": "Demo User",
  "mail": ["demo@example.com", "demo@alt.example"],
  "valid_from": "2026-09-25T11:22:04+00:00",
  "expires_at": "2026-12-31T23:59:59+13:00"
}
```

`name` and `display_name` are required. PUT is a **full replacement**: omitted
`legal_name`, `valid_from`, and `expires_at` become null; omitted `mail` becomes
an empty array. Unknown fields are rejected, including attempts to set UUID,
history, deletion time, or revision in the body.

Names are normalized to lowercase ASCII, 1-64 characters, start with a letter,
and otherwise allow letters, digits, dot, underscore and hyphen. `admin`,
`idm_admin`, `anonymous`, `root`, `token`, and the `idm_` prefix are reserved.
Configurable denied names are not yet implemented. Display/legal names have a
256-character limit, cannot be all whitespace, and cannot contain control
characters. Mail allows at most 16 distinct ASCII addresses using an unquoted
addr-spec subset; the first address is primary. Mailbox ownership verification
and email delivery are not yet implemented.

Responses include the editable attributes plus `uuid`, `name_history`,
`revision`, `created_at`, `updated_at`, `deleted_at`, and `status`. Use UUIDs as
foreign keys. Renaming retains the old name in history, but does not reserve old
names against reassignment: the optional HMAC name memorial feature is pending.
Current names of recycled entries remain reserved.

Dates require RFC 3339 with an explicit offset and are returned in UTC. Status is
`recycled` if deleted, otherwise `expired` at or after expiry, otherwise `pending`
before the start date, otherwise `active`. Expiry takes precedence even when the
window is inverted. Clear `expires_at` with null to unlock an expired person.
These are lifecycle records; no authentication path is enabled in this milestone.

## Concurrency and errors

New entries start at revision 1. GET the latest representation and pass its
revision on PUT, DELETE, or revive. Each successful mutation increments it.
Competing mutations at the same revision have exactly one winner. A stale
revision or duplicate canonical name returns 409. Refresh the entry and reconcile
your intended change before retrying. Mutations and audit metadata commit together.

Errors have the shape `{"error":"message"}`: 400 for invalid input, 401 for a
missing/invalid credential, 404 for an absent entry in the requested collection,
409 for a name/revision conflict, and 503 for database failures. SQL and personal
data are not included in error diagnostics. No hard-delete endpoint exists.
Recycle retention is currently indefinite; automatic seven-day purge is pending.

## Lists and search

`GET /api/v1/persons?limit=50&q=demo&after=<uuid>` returns
`{"items":[...],"next":"<uuid-or-null>"}`. `limit` is 1-100 (default 50).
`q` is an optional case-insensitive literal login-name prefix of at most 64 ASCII
characters. `%` and `_` are literal characters, not wildcard operators. Results
are ordered by UUID. Repeat the same query with `after=next` until `next` is null.
Pagination is not a snapshot of concurrent writes. The recycle collection uses
the same contract and returns only deleted people.
