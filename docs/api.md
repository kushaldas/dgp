# Directory API v1

## Groups and policy

`POST /api/v1/groups` accepts `name`, optional `description`, ordered `mail`, and
optional `entry_managed_by` UUID. GET `/groups` paginates by UUID (`limit` 1-100,
`after` cursor). GET/PUT/DELETE `/groups/{uuid}` read, replace ordinary attributes,
or remove a custom group from the live graph. Mutations require `?revision=N`.
Built-in group names and identities cannot be renamed or deleted.

GET `/groups/{uuid}/members` returns paginated direct member references without
PII. PUT replaces the complete direct set with `{"members":["uuid", ...]}`;
duplicate, missing, self and cycle-producing members are rejected atomically.
At most 512 direct entries may be set per operation. The two automatic groups
cannot be edited manually. Nested membership is resolved transitively through
GET `/entries/{uuid}/memberof`, including automatic live-person membership.
Accounts and groups share the same unique name namespace.

PUT `/groups/{uuid}/manager` takes `{"entry_managed_by":"uuid-or-null"}`.
Ordinary PUTs cannot change delegation. PUT `/groups/{uuid}/policy` replaces the
explicit policy; DELETE removes it. GET `/entries/{uuid}/policy` shows effective
settings composed from all ancestors. Policy field names are snake_case versions
of feature 05's settings. Omitted settings on ordinary groups do not override
other groups. The automatic people-policy group supplies platform defaults;
allowlists intersect, credential strength and password floors increase, and
session, write, and search limits decrease. Live capabilities, delegation and
source ownership are rechecked at the transaction boundary.

Protected API routes accept named sessions, scoped service credentials, or the
bootstrap bearer while bootstrap remains enabled. Named sessions begin read-only;
same-credential reauthentication opens a short write window. Dedicated public
routes expose a reduced directory view when anonymous access is enabled. PII and
mail projections depend on current capabilities. HTTPS is mandatory. Responses
use `Cache-Control: no-store`; ordinary JSON bodies are limited to 16 KiB, with
explicit larger limits for the documented integration and upload endpoints.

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
| GET | `/ui` | Sign-in and authenticated account portal; directory data is loaded through authorized APIs |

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
Configurable denied names are enforced in addition to intrinsic reservations. Display/legal names have a
256-character limit, cannot be all whitespace, and cannot contain control
characters. Mail allows at most 16 distinct ASCII addresses using an unquoted
addr-spec subset; the first address is primary. Public signup verifies mailbox
ownership and configured mail workers deliver queued notifications. Administrative
metadata editing does not itself prove mailbox ownership.

Responses include the editable attributes plus `uuid`, `name_history`,
`revision`, `created_at`, `updated_at`, `deleted_at`, and `status`. Use UUIDs as
foreign keys. Renaming retains the old name in history. Enabling
`hmac_name_feature` records keyed name memorials, preventing reassignment to a
different UUID; existing memorials remain protected if recording is later disabled.
Current names of recycled entries remain reserved.

Dates require RFC 3339 with an explicit offset and are returned in UTC. Status is
`recycled` if deleted, otherwise `expired` at or after expiry, otherwise `pending`
before the start date, otherwise `active`. Expiry takes precedence even when the
window is inverted. Clear `expires_at` with null to unlock an expired person.
Every authentication and integration path rechecks current account validity.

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

## Named authentication and credential enrollment

`DGP_ORIGIN` is the exact externally used HTTPS origin (default: the configured
Tunnelbana base URL). It is also the WebAuthn relying party. All directory endpoints
accept a domain-signed session bearer token or the Secure HttpOnly session cookie.
New sessions are read-only. Current roles and account policy are checked on every
request and again inside each mutation transaction. Ordinary named readers see
public directory attributes; legal names/history require self or `idm_people_pii_read`,
and mail additionally permits the mail-reader roles. Search output obeys account limits.

`POST /api/v1/auth/start` accepts `name`, optional credential UUID, and `reauth`
(default false). It returns `step`: `choose` with safe credential metadata, `totp`,
or `passkey` with a browser WebAuthn request. The client must retain the Secure
`__Host-dgp-login` cookie throughout the exchange.

- `POST /auth/totp`: `{"code":"..."}` consumes a TOTP step or recovery code. It
  always answers `{"step":"password"}`; the code is judged together with the
  password, which fails if either factor is wrong.
- `POST /auth/password`: `{"password":"..."}` is accepted only after that proof.
- `POST /auth/passkey`: browser PublicKeyCredential assertion JSON.
- Successful initial authentication returns `session`, `expires_at`, and
  `writable:false`, and sets `__Host-dgp-session`. The bearer `token` is also in the
  body only for non-browser clients: a request carrying `Origin` or
  `Sec-Fetch-Mode` (which browsers always send and scripts cannot remove) gets the
  HttpOnly cookie alone. Reauthentication requires the
  original session and credential and returns a bounded write window.
- `GET /auth/session` reports the current subject, credential, roles and policy.
- `POST /auth/logout` revokes the current session, even when read-only.
- `GET /persons/{uuid}/sessions` lists safe session metadata for self/people admin.
- `DELETE /persons/{uuid}/sessions/{session}` revokes an authorized target session.
- `POST /system/revoke-sessions` advances the domain epoch (`domain_admins`, elevated).

Credential management:

1. An elevated authorized operator calls `POST /persons/{uuid}/credential-reset`
   with `{}` or `{"ttl":3600}` (1..86400 seconds). The returned secret is shown once.
2. The recipient calls `POST /credential-updates` with `{"reset_token":"..."}`.
   Alternatively, an elevated self/administrator calls
   `POST /persons/{uuid}/credential-updates` directly.
3. Retain the returned edit token in memory and send it as
   `X-DGP-Credential-Update` for `/credential-updates/current` and its subroutes.
   `GET` reports pending metadata, `DELETE` cancels.
4. For MFA, `POST .../mfa/start` with `label,password`, then `POST .../mfa/finish`
   with `code`. Save the ten returned recovery codes before leaving the page.
   For passkeys, `POST .../passkey/start` with `label`, then `POST .../passkey/finish`
   with the browser registration response.
5. `POST .../remove` with a `credential` UUID stages removal. `POST .../commit`
   activates all changes atomically and consumes the invitation. At least one
   remaining credential must satisfy the current account policy.

`GET /persons/{uuid}/credentials` returns safe enrolled metadata.
`POST /persons/{uuid}/softlock-reset` clears the fixed two-second credential-local
delay and diagnostic failure count for an authorized support operator. Helpers
cannot reset high-privilege accounts. Authentication admission limits return HTTP
429 with `Retry-After: 60` and are keyed by global, peer and peer/account buckets.

`POST /bootstrap/complete` permanently disables the bootstrap bearer through the API,
after named people/platform administrators have enrolled. Retain working named
administrator credentials before invoking it.


### Editing an existing credential

The existing `X-DGP-Credential-Update` capability also authorizes these staged
operations under `/api/v1/credential-updates/current`:

| Method and suffix | Body | Result |
| --- | --- | --- |
| `PUT /label` | `credential` UUID, printable `label` (1..128 characters) | Staged rename |
| `PUT /password` | `credential` UUID, `password` | Staged password replacement, keeping its TOTP authenticator |
| `POST /recovery-codes` | `credential` UUID | Ten new `recovery_codes`, shown once; active only after commit |
| `DELETE /recovery-codes` | `credential` UUID | Staged revocation of all recovery codes |

Password and recovery operations require an existing password/TOTP credential.
All operations require a live credential belonging to the edit's person and a
locally editable credential family. Device invitations reject these operations.
Credential removal clears its pending patches. Status adds `changes`, containing
only UUID, optional label, optional recovery-code count and a password-change
boolean; it never returns secret material. Every change participates in the same
commit/cancel transaction as enrollment, removal, SSH and machine credentials.

Commit merges patches into the current locked material, so intervening recovery
code consumption and authenticator counters cannot be undone. Password changes
recheck the current password-length policy and revoke all sessions and unfinished
login challenges bound to the changed credential. The commit result includes
`reauth_required`, true when the originating edit session was revoked. Renaming
and recovery-code rotation preserve interactive sessions. LDAP publishes the
actual primary-password change time when primary fallback is enabled.

`dgpctl person credential status PERSON` returns credential metadata.
`dgpctl person credential update PERSON` opens an interactive staged editor;
`dgpctl self use-reset-token` privately prompts for an enrollment capability.
Supported commands include `status`, `label`, `password`, `recovery`,
`revoke-recovery`, `remove`, `mfa`, `unix-password`, `remove-unix-password`, `ssh`,
`remove-ssh`, `commit` and `cancel`. Secrets are prompted rather than accepted in
process arguments. Commit requires `yes`; EOF/interruption cancels the edit.

## Service identities and machine tokens

`/api/v1/service-accounts` supports the same bounded list, create, get, optimistic
PUT and DELETE pattern as people. Creation requires `name`, `display_name`, and
`entry_managed_by`; optional `mail`, `valid_from`, and `expires_at` share person
validation. Owners may be accounts or groups. Ordinary PUT cannot change ownership;
use `PUT /service-accounts/{uuid}/manager?revision=N`. A high-privilege service's
manager can only be changed by an access-control administrator.

Only a live entry manager can use `/service-accounts/{uuid}/tokens`:

- `GET`: safe token metadata, never token values.
- `POST`: `label`, optional `expires_at`, `readwrite:false`, `compact:false`.
  Returns a signed token once. Both token formats fit within 120 characters.
- `DELETE /tokens/{token_uuid}`: revoke a single consumer's token.

Token use requires a live service, current validity, unexpired/unrevoked token and
current signing epoch. Effective capabilities are the intersection of the issued
role set and current memberships. Read-only tokens cannot elevate themselves.
Provisioning/break-glass actors cannot mint machine tokens. Service accounts cannot
use the person enrollment or interactive authentication endpoints.

## Discovery and clients

`GET /openapi.json` publishes the machine-readable OpenAPI 3.1 contract. `/docs`
serves a pinned, self-hosted Swagger UI with remote validators and persistent
credential storage disabled. Authenticated `GET /api/v1/schema` describes supported
entry input attributes. The Python client and `dgpctl` in `client/` support verified
TLS, named instance configuration, private session caches, login/reauth/logout,
structured directory operations, graph output and advanced raw JSON requests.

## Domain policy and public directory

`GET/PUT /api/v1/system/domain` requires `domain_admins`; writes also require
current write privilege. PUT replaces `display_name`, `allow_easter_eggs` and
`hmac_name_feature`, with the current `revision` in the body. Enabling memorials
reserves current account names; old reservations survive disabling new recording.
`GET/PUT /system/denied-names` reads/replaces the configurable `names` list. Intrinsic
reserved names remain reserved. Existing identities remain editable when their
unchanged name is subsequently denied.

`GET/PUT /system/anonymous` reads/sets `valid_from` and `expires_at` for the
credential-less public reader. `/public/persons` and `/public/groups` support
bounded UUID pagination; `/public/{collection}/{name_or_uuid}` provides the same
fixed projection. No public response includes legal names, mail, history or
credentials. Group details bound members at 512 and report `members_truncated`.
Expired anonymous access requires a credential with `idm_unix_authentication_read`.

`POST /system/breached-passwords` accepts `{"sha256":["64 hexadecimal digits"]}`,
at most 128 digests per request. The check is mandatory alongside strength and
length checks. Import an approved breach corpus; the shipped seed is deliberately
small and is not a comprehensive leaked-password database.

`GET /branding` exposes the configured display name, image presence and seasonal
preference. `PUT /api/v1/system/domain/image` accepts raw PNG/JPEG/GIF/WebP or static
SVG bytes; less than 256 KiB and at most 1024x1024. DELETE removes the image. Public
`GET /branding/image` serves the validated bytes with pinned MIME and inert CSP.
Set `DGP_CSS_OVERRIDE` to a mounted local CSS file (at most 64 KiB) to override the
portal stylesheet. The default remains a simple white design.

Offline server commands: `dgp database verify`, `dgp domain upgrade-check`,
`dgp database reindex`, `dgp database vacuum`, `dgp database prune`, and
`dgp domain rename --invalidate-passkeys`. `database prune` deletes expired OAuth
state and is safe while the application runs. Run reindex/vacuum/rename during the
planned maintenance window with the application stopped. Rename uses the newly
configured `DGP_ORIGIN`, revokes passkeys and sessions, and requires re-enrollment.

## POSIX and SSH

`PUT /api/v1/entries/{uuid}/posix` requires elevated `idm_unix_admins` and accepts
`revision` (zero to create), optional `gidnumber`, and an absolute `shell`. An
omitted number derives from the UUID's final 24 bits. A unique database constraint
covers both accounts and groups, including deleted entries, to avoid transferring
filesystem ownership through accidental number reuse. GET exposes the assigned
number, shell and revision through the public-reader policy.

`GET /api/v1/unix/accounts/{name-or-uuid-or-number}` returns only host identity,
absolute account validity, stable UUID home path, POSIX memberships and SSH keys.
`/unix/groups/{name-or-uuid-or-number}` includes ordinary and generated private
groups. Collections support `after`/`limit` pagination. These views never contain
mail, legal names or password material. Groups with more than 4096 resolved POSIX
members return an explicit error rather than silently dropping members.

`GET /entries/{uuid}/ssh` lists labeled keys for an authenticated reader. PUT and
DELETE `/entries/{uuid}/ssh/{label}` require elevated self-management, the relevant
account administrator, or a service's live entry manager. PUT takes
`{"public_key":"ssh-ed25519 ..."}`. The parser rejects private keys, options,
malformed binary keys and multiline input. Stored keys omit uploaded comments and
have a SHA-256 fingerprint. `/unix/ssh/{name-or-uuid}` exposes keys only while the
account is currently valid. Key removal affects the next online fetch; cached
hosts honor their configured refresh and offline deadlines.

PUT/DELETE `/entries/{uuid}/unix-password` sets/removes a separate machine
credential under the same ownership rules. POSIX must be enabled first. Passwords
have a minimum of 15 characters, a maximum of 128, the mandatory breach and strength
checks, and any stricter inherited floor. `POST /unix/authenticate` accepts name
and password and returns a public host identity on success. It never sets a session
cookie or returns a token. Host login authorization is a separate allowed-group
check. Machine soft locks are separate from interactive credentials; the existing
administrative soft-lock reset clears both.

The credential editor also supports `PUT /credential-updates/current/ssh` with a
label and nullable `public_key`, and `PUT /credential-updates/current/unix-password`
with nullable `password`. Null stages removal. Both require the edit-token header
and remain inactive until the normal atomic commit. Cancellation changes nothing.
The status response includes safe existing credential/key metadata and pending
host-credential summaries. A stricter password policy introduced before commit
rejects a staged machine password that no longer meets its floor. Service API
tokens cannot start an interactive credential-edit session.

## Outgoing messages, recovery and signup

`GET/PUT /system/mail` requires `domain_admins`; writes replace `enabled`,
`allow_account_recovery`, `allow_signup` and the current revision. Public workflows
are disabled initially and require mail to be enabled. `GET /auth/features`
returns only the public form availability.

`POST /persons/{uuid}/credential-reset-email` uses the ordinary live reset
permissions and accepts optional `mail` and `ttl`. The destination must already
be on the target account. The response is 202 with a message UUID, never the
reset token. Removing the delivery address invalidates an unconsumed emailed
capability. This also applies to an edit session already opened from that link.

Queue administrators (`idm_message_admins`) use `GET /system/message-queue` with
normal UUID pagination, GET by message UUID, POST `/{uuid}/sent` to suppress,
POST `/{uuid}/resend` to requeue, and POST `/test` with a person UUID and optional
existing mail address. Metadata includes recipient, template, attempts and times;
it excludes bodies and embedded enrollment capabilities.

A dedicated service account with `idm_message_senders` and a read-write token
uses POST `/message-queue/claim` to lease one message for five minutes (204 when
empty). The response contains message content and a random lease capability.
POST `/{uuid}/ack` or `/{uuid}/retry` supplies that capability as `{"lease":"..."}`.
Acknowledgement requires the current claiming API token, a live role, and the
unexpired lease. Administrative changes invalidate outstanding leases. Failed
delivery uses exponential retry delays capped at one hour. Retention is one week;
worker polling removes expired messages. Delivery is at least once, with a stable
SMTP Message-ID for retries.

POST `/auth/recovery` with mail and POST `/auth/signup` with name, display_name and
mail return the same 202 body for missing/taken/ineligible inputs. Both take at
least 500 ms, rate-limit the actual network peer and mailbox, and never trust
forwarded client-address headers. Ambiguous shared addresses are not recovered.
These forms require explicit administrator opt-in. A signup verification token
is posted to `/auth/signup/verify`; only mailbox proof creates a person, then
returns a one-time enrollment capability. Verification replay is rejected and
registration never creates an authenticated session. Token-bearing portal links
use fragments and are removed from browser history immediately.

The `dgp-mail-sender` command reads `deploy/mail-sender.example.toml`, using a
protected API token file. `smtps://` verifies TLS before connecting to SMTP;
`smtp://` requires successful verified STARTTLS before credentials or message
contents. There is no plaintext fallback. Run one worker; leases also support
recovery from a crashed worker. `deploy/mail-sender.Dockerfile` packages the worker
without embedding configuration or credentials.

## OpenID Connect

`GET/POST /api/v1/system/oauth2` lists/creates applications. Creation accepts
`{name, config}`; `GET/PUT/DELETE /api/v1/system/oauth2/{name}` inspects, replaces
or deletes a registration. Replacement accepts `{revision, config}` and deletion
requires `?revision=N`. Names and client types are immutable. Management requires
`idm_oauth2_admins`, with a live write window for changes and secret retrieval.
`GET/POST .../{name}/secret` retrieves/rotates a confidential client's secret.
`POST .../{name}/keys` accepts optional `activate_at`; `DELETE .../keys/{id}`
revokes a `UUID:sig` or `UUID:enc` key. Registration responses contain public
configuration and key metadata, never client secrets or private keys.

Configuration fields are `display_name`, HTTPS `landing_url`, `public`, exact
`redirect_uris`, `scope_map`, `supplemental_scope_map`, `claim_map`,
`consent_required`, `pkce_required`, `localhost_redirects`, `short_username`,
`legacy_crypto` and `refresh_expiry` (300..2592000 seconds, default 43200).
Scope maps use group UUID keys and arrays of scope strings. Claim maps use claim
names and `{join: "array"|"csv"|"ssv", groups: {group_uuid: [values]}}`.
Public clients cannot disable consent or PKCE. HTTP loopbacks require both a
public registration and `localhost_redirects`. Redirect matching is always exact.

Discovery is `/oauth2/openid/{name}/.well-known/openid-configuration`; OAuth
metadata uses `/.well-known/oauth-authorization-server` at the same base. Each
application has a separate issuer `/oauth2/openid/{name}` and public JWKS at
`/public_key.jwk`. UserInfo is `/userinfo` under that issuer, with an access
Bearer token. The authorization endpoint `/ui/oauth2` uses the ordinary OAuth
query parameters and the portal's login/consent screens.

The portal calls `GET /oauth2/authorise`, receiving either `redirect_uri`, a
`login_required` ticket, or a `consent_required` ticket with application/scopes.
`POST /oauth2/resume` accepts `{flow}` after a fresh login; `POST /oauth2/consent`
accepts `{flow, approve}`. Both tickets expire after five minutes and are
single-use. The former additionally requires its original browser cookie; the
latter requires the exact named session. Decline redirects with `access_denied`.

`POST /oauth2/token` consumes form-encoded authorization-code or refresh grants.
Confidential clients authenticate with HTTP Basic; public clients send client_id
and use S256 PKCE. Codes/access/ID tokens last five minutes; refresh grants never
outlive their original directory session or configured lifetime. Refresh tokens
are single-use. `POST /oauth2/token/introspect` takes form `token` and confidential
Basic authentication. `POST /oauth2/token/revoke` authenticates the owning client
and retires the artifact's entire grant family. Invalid/unknown foreign tokens
return inactive/no-op without disclosing ownership. Application deletion,
credential/session revocation and membership changes take effect immediately.

`GET /api/v1/applications` lists currently authorized application launch links.
The CLI provides `system oauth2` registration, redirects, scope maps, claims,
secrets, compatibility switches and key management commands. Standard identity
claims only include attributes DGP actually stores; `email_verified` is false
until a durable per-address verification record exists.

`PUT/DELETE /api/v1/system/oauth2/{name}/image` uploads/removes an application
icon using the same inert image validation as domain branding. Public artwork is
served at `/oauth2/openid/{name}/image`; deleted clients have no public route.
`dgpctl system oauth2 set-image CLIENT FILE` uploads a local image.

Public token exchanges permit CORS only from the registered client's redirect
origins, without cookie credentials. Preflight recognizes configured public
origins only. Token and ID-token expiry also shrink when the source session or
account deadline becomes shorter than five minutes.

### Service-account OAuth grants

`POST /oauth2/token` also accepts RFC 8693 form fields: grant_type
`urn:ietf:params:oauth:grant-type:token-exchange`, `client_id`, `subject_token`,
`subject_token_type=urn:ietf:params:oauth:token-type:access_token`, `audience`
(equal to client_id), and `scope`. The subject must be a live service API token.
Do not send Authorization or a client secret. Optional `resource` must exactly
match that application's issuer or configured HTTPS landing URL. Only access
requested_token_type is accepted; actor tokens are unsupported. The response
includes `issued_token_type`, access token, and ID/refresh tokens when appropriate.
Refresh uses the owning client's ordinary token-endpoint authentication.

`GET/POST/DELETE /api/v1/system/oauth2/{name}/service-binding` inspects, sets or
removes the service binding used for client credentials. POST accepts
`{service_token}` and requires both elevated `idm_oauth2_admins` and a valid
service API token. GET returns only service_account and token_id UUIDs. Public
clients cannot be bound. Use `dgpctl system oauth2 set-service-binding CLIENT
TOKEN_FILE` (keep the token file private), `get-service-binding`, and
`remove-service-binding`.

A bound confidential client can submit `grant_type=client_credentials` with HTTP
Basic client authentication and an explicit `scope`. This returns only an
access token; `openid`, ID tokens and refresh tokens are not supported for that
grant. Every grant/read rechecks source validity and current scope memberships.
Unbinding invalidates existing client-credentials tokens immediately.

### Generated service HTTP passwords

`POST /api/v1/service-accounts/{id}/generated-password` accepts optional
`{expires_at}`. A named, elevated owner receives `{uuid,password,expires_at}` once;
regeneration revokes the old password. DELETE revokes it without affecting API
tokens. Existing token metadata includes a `generated_password` flag.
The CLI provides `service-account credential generate|status|delete NAME`.

Use the service's current name and generated password with HTTP Basic, or send
the generated password as an HTTP Bearer credential. These credentials are always
read-only, and retain issuance ceilings and live revocation. They cannot sign
into the portal, authenticate Unix/LDAP, bind an OAuth service mapping, or serve
as an OAuth token-exchange subject. Use an ordinary API token for those supported
machine integrations.

## LDAPS and application passwords

Set `DGP_LDAP_BIND` to enable the TLS-only read-only listener. Compose enables
`0.0.0.0:3636` and publishes it on localhost (override `DGP_LDAP_PORT`). It uses
the HTTP certificate/key; restart after replacing LDAP TLS material. Trust the
issuing CA on clients. For the local test origin, the base is `dc=app`:

```sh
LDAPTLS_CACERT=ca.crt ldapsearch -H ldaps://app:3636 -x -b dc=app '(class=account)' '+'
```

Simple bind, base/one-level/subtree searches, Boolean/equality/substring/presence/
ordering filters, compare and Who Am I are supported. Writes and StartTLS are
refused. Literal name, UUID, SPN and corresponding RDN forms are accepted for
binds. Service API tokens bind as `dn=token` (or an empty DN with nonempty token).
Service tokens retain their issuance ceiling and live role checks. Password binds
always get public attributes, including when anonymous access is disabled. Failed
rebinds discard any previous service authority. Already-bound connections lose
access after credential deletion/change, revocation or account expiry.

`*` selects native attributes; `+` also includes `cn`, `uid`, `objectclass`,
`entryuuid` and `sshpublickey` mappings. Mail and legal names require the same
service capabilities as HTTP, for both returned values and filter/compare tests.
`memberof` flattens nested groups; group `member` attributes contain DNs.
`pwdChangedTime` prefers the Unix password, then a primary credential only when
fallback is explicitly enabled. Approximate/unsupported extensible matching
rules evaluate as undefined. Paged search and SASL are not implemented.

`GET /api/v1/system/ldap` requires `domain_admins`; `PUT` additionally requires
write privilege and replaces `{basedn,allow_password_bind,queryable_attrs,revision}`.
The base is null (derive from origin) or alphanumeric `dc`, `ou`, `o` components;
changing it requires restart. Password-bind enablement and the requested-attribute
limit (1..256, default 64) apply immediately. API-token binds remain available.
Searches also enforce the caller's effective filter/result policy (with a hard
ceiling of 8192 filter evaluations and 4 MiB of projected results), at most ten
seconds, 32 KiB request BER and 24 levels of BER nesting. At most 64 TLS clients
are accepted; idle clients expire after 120 seconds. Group values are bounded to
512 per entry; oversized groups fail explicitly rather than returning an incomplete
membership list.

Password application management requires `idm_application_admins`:

- `GET/POST /api/v1/system/application`: list, or create with
  `{name,display_name,allow_group}` (group UUID).
- `PUT /api/v1/system/application/{name}`: replace
  `{display_name,allow_group,revision}`. Changing the allow group revokes passwords.
- `DELETE /api/v1/system/application/{name}?revision=N`: remove the registration
  and revoke all its passwords. Names are retained.

Named interactive people manage their own passwords:

- `GET /api/v1/self/application-passwords`: eligible `applications` and own device
  `items` containing UUID, application name, label and creation time.
- `POST` to the same endpoint, elevated, with `{application,label}`: return a
  new `{uuid,application,label,password}` once. Labels are unique per application
  and person; there are at most 64 active passwords per person.
- `DELETE /api/v1/self/application-passwords/{id}`, elevated: revoke one device,
  including after loss of application membership.

Use the base `app=NAME,BASE` and bind DN `name=PERSON,app=NAME,BASE`. Application
passwords do not authenticate to HTTP, Unix/PAM or another application's subtree.
They do not require POSIX enrollment. The white portal's Credentials page provides
generation, one-time display and revocation. Corresponding CLI commands:

```sh
dgpctl system application create mail 'Office Mail' mail_users
dgpctl system application list
dgpctl self application-password generate mail 'Laptop mail'
dgpctl self application-password list
dgpctl self application-password revoke UUID
dgpctl system ldap show
dgpctl system ldap set-basedn o=example
dgpctl system ldap set-allow-password-bind false
dgpctl system ldap set-queryable-attrs 64
```

## RADIUS network access and client certificates

`GET/PUT /api/v1/system/radius` requires `idm_radius_service_admins`; writes also
require elevation. Replace `{revision,config}` where `config` contains:

```json
{"allowed_groups":["GROUP_UUID"],"vlan_rules":[{"group":"GROUP_UUID","vlan":317}],"reply_attributes":{"Filter-Id":"staff"}}
```

Groups must be live. Empty `allowed_groups` denies every network login; membership
is transitive. VLANs are 1..4094 and the first matching rule wins. Supported custom
replies are `Filter-Id`, `Reply-Message`, `Session-Timeout`, `Idle-Timeout`, and
`Class`, with bounded literal values. Reply expressions are never expanded.

`GET/POST/DELETE /api/v1/persons/{id}/radius` reads, generates or deletes the person's
separate network secret. GET requires an interactive session belonging to the
subject. Self mutations require elevation. An elevated network administrator may
reset/delete another person's secret, but POST returns 204 without disclosing it;
self generation returns 201 with `{secret}`. No service account can hold a secret.
The white portal's Credentials page and `person radius generate-secret|show-secret|
delete-secret NAME` CLI commands provide this lifecycle.

A dedicated **read-only service API token** with `idm_radius_servers` can call:

- `GET /api/v1/radius/accounts/{entry}`: current valid person's password and
  network replies in FreeRADIUS JSON attribute format. Entry is name, UUID or SPN.
- `GET /api/v1/radius/certificates/{fingerprint}?identity=UUID`: authorize a verified
  EAP-TLS key against its exact immutable account UUID and current network groups.
- `GET /api/v1/radius/identities/{id}`: current network replies without a password,
  for the already verified certificate virtual server.

Bootstrap, interactive sessions, generated HTTP passwords, writable API tokens
and service tokens without the current role cannot use these integration routes.
Secrets never authenticate to the directory's other protocols. Directory changes
apply on the next network authentication; disconnecting an existing NAS session
is outside this API.

Build the supplied image with `docker build -f radius/Dockerfile -t dgp-radius:dev .`.
Copy `radius/example.toml` to `radius/data/radius.toml`, mount the referenced token
(mode 0400/0600), CA and TLS files readable by UID 10001, configure NAS clients and
run `docker compose -f radius/compose.yaml up -d`. The runtime uses verified HTTPS,
PAP, PEAP/MSCHAPv2 or EAP-TLS, mandatory NAS Message-Authenticator, and no TLS session
cache. Configure client devices to trust the RADIUS server CA **and server name**.
Use an account UUID as the EAP-TLS identity. Optional `client_crl_path` names an
OpenSSL hashed trust/CRL directory. Restart after replacing mounted configuration
or trust material. Network policy can also be inspected with `system radius show`
or replaced with `system radius configure POLICY_JSON_FILE`.

Certificate management is available at `/api/v1/entries/{id}/certificates` for
persons and services (excluding anonymous). GET returns metadata to the subject or
certificate administrators. POST requires elevated `idm_client_certificate_admins`
and `{label,certificate_pem}` containing exactly one currently valid client leaf
certificate. It returns `{uuid,spki_sha256,label}`. DELETE
`/api/v1/entries/{id}/certificates/{certificate}` revokes that mapping. A public key
cannot be assigned to a different account even after revocation; explicit
re-enrollment to the same account is allowed. At most 64 mappings may be active.

Configure trusted client CAs using Tunnelbana's `[tls.client_auth]` block with
`ca_paths`, optional `crl_paths` and `required = false` for optional verified mTLS.
The development configuration trusts its local CA. Enrollment does not make an
untrusted certificate valid. Matching uses the SPKI digest so same-key renewal
works without another enrollment. Subjects, SANs and forwarded headers cannot
select an account. Certificate HTTP identities have no session cookie, remain
read-only and cannot satisfy a policy requiring passkeys. Interactive sign-in and
same-credential reauthentication are required for writes. Revocation and expiry
are checked per request; CA/CRL reload applies to new handshakes.

The preview CLI supports `person certificate status NAME`,
`person certificate create NAME CERTIFICATE_FILE LABEL`, and
`person certificate delete NAME MAPPING_UUID`, also under `service-account`.

## Incoming directory synchronization

All `/api/v1/system/sync` operations require live elevated `system_admins`.
`GET` lists sources; `POST {name}` creates an active source. `GET /{uuid}` returns
its name, lifecycle status, revision, yielded attributes and credential portal.
`PUT /{uuid} {revision,yield_attributes,credential_portal}` changes those settings.
The portal is optional and must use HTTPS. Supported yielded attributes are
`name`, `display_name`, `legal_name`, `mail`, `valid_from`, `expires_at`,
`description`, `entry_managed_by`, `policy`, `member`, `posix`, `ssh_public_keys`,
`passkeys`, `primary_password`, `unix_password`, `application_passwords`,
`radius_secret` and `certificates`.

`POST /{uuid}/tokens {label}` returns a random `syn_` token once. Only its digest is
stored. `DELETE /{uuid}/tokens` revokes all source tokens while preserving state.
`POST /{uuid}/force-refresh` clears the cookie and increments the source revision.
`POST /{uuid}/finalise` and `/terminate` require `{revision,confirm:"source-name"}`.
Finalisation makes entries locally owned; termination soft-deletes them and retains
provenance. Both permanently retire the source and its tokens. Imported tombstones
cannot be adopted by a different source or revived through an import.

`GET /api/v1/persons/{uuid}/sync` exposes only the person's own source name, HTTPS
credential portal and yielded attributes (or null); system administrators can also
inspect it. The white credentials page displays the configured source portal link.

The separate `/scim/v2` interface accepts **only** a dedicated source bearer token:

- `GET /SyncState` returns `{source,revision,state,entries}`; entries contain only
  immutable `id`, source `externalId`, `kind` and `deleted`. Maximum 10,000 retained
  entries per source, including tombstones.
- `POST /Bulk` accepts up to 1,000 operations and a 2 MiB body. Fields are
  `schemas:["urn:ietf:params:scim:api:messages:2.0:BulkRequest"]`, `batch_id` UUID,
  `from_state` exact numeric revision, `to_state` opaque string (64 KiB maximum),
  and `Operations`. Each operation has `method:PUT|DELETE`, a path `/Users/{uuid}`
  or `/Groups/{uuid}`, and `data` for PUT. DELETE must omit data.
- User data requires the core SCIM User schema and immutable `externalId`; supported
  fields are `userName`, `displayName`, `emails:[{value,primary}]`, `active`, and the
  `urn:dgp:params:scim:schemas:extension:1.0:Account` object with `legal_name`,
  `valid_from`, `expires_at`, `posix`, `ssh_public_keys`, `unix_password` and `primary_password`.
  Group data uses the core Group schema,
  `displayName` as canonical group name, `members:[{value:UUID}]`, and the
  `urn:dgp:params:scim:schemas:extension:1.0:Group` object with `description` and `posix`.
  Unknown attributes fail validation. PUT replaces supplied attributes and preserves
  omitted ones. Existing yielded attributes remain untouched by the source.

Every batch is atomic, including its cookie and audit records. New entries are
created before resolving membership, and references must remain within the same
source. Local and foreign UUIDs cannot be adopted. Cycles, collisions, stale
revisions and malformed entries roll back the whole request. An exact batch-UUID
retry returns its prior committed result; reuse with changed content conflicts.
Tokens are revalidated even on retries. The response has the SCIM BulkResponse
schema, batch UUID, new revision and state. Partial-success SCIM bulk mode is not
supported. Machine-password imports use the bounded write-only extension described
below; other secret-bearing SCIM attributes are rejected. New replay records use
a domain-separated keyed digest rather than a public hash of password-bearing
batches. Historical metadata-only replay records remain readable.

Database guards enforce source ownership across profile, group, membership,
credential, POSIX, SSH, application-password, network-secret and certificate
mutations. Yielding authority does not grant the caller new local permissions.
Authentication failure counters, TOTP replay protection and verified authenticator
bookkeeping continue to work after enrollment authority is taken back.

CLI: `dgpctl system sync create|list|get`, `generate-token SOURCE LABEL`,
`destroy-token SOURCE`, `set-yield-attributes SOURCE [ATTRIBUTE ...]`,
`get-yield-attributes SOURCE`, `set-credential-portal SOURCE [HTTPS_URL]`,
`get-credential-portal SOURCE`, `force-refresh SOURCE`, and
`finalise|terminate SOURCE --confirm SOURCE`. Interactive terminal use can instead
confirm by typing the name at the prompt.

`sync/Dockerfile` packages a one-shot RFC 4533 worker; `sync/compose.yaml` runs it
periodically. Mount `sync/example.toml`, source bind password and source token
read-only, with private token/password file modes. It verifies both the DGP HTTPS
identity and source LDAPS identity, disables referrals, bounds each decoded entry,
and imports people plus DN-valued groups. It uses entryUUID or nsUniqueId and
source-namespaced UUIDs, never names as persistent identifiers. `memberUid`-only
groups are rejected; expose DN-valued membership or adjust the source schema.
OpenLDAP needs syncprov; 389/FreeIPA needs content synchronization and the retro
changelog. Configuration changes require force-refresh. The worker stores no local
checkpoint: it submits the new LDAP cookie only with the completed DGP batch.
A source error, unsupported object or rejected batch leaves the last good state.

For native 389/FreeIPA sources, set `uuid_attribute="nsUniqueId"`; OpenLDAP and
389's OpenLDAP-compatibility mode use `"entryUUID"`. Configure the retro changelog
to retain the deletion identity (`nsuniqueid:targetUniqueId`); merely enabling the
plugin is insufficient. For example, on the source host:

```sh
dsconf INSTANCE plugin contentsync enable
dsconf INSTANCE plugin retro-changelog enable
dsconf INSTANCE plugin retro-changelog set --attribute nsuniqueid:targetUniqueId
```

Restart/reload the source according to its plugin instructions. A provider may
send unchanged entries in a refresh; their immutable DGP identities are retained.
The worker and RADIUS containers run as UID/GID 10001, which must be able to read
the mounted private credential files.


## Declarative local entries

`POST /api/v1/system/entries/reload` requires current elevated `system_admins`
authority and returns `{"applied": N}`. The CLI equivalent is
`dgpctl system entries reload`. The request cannot select a path or supply entry
assertions. Set `migration_path` in `server.toml`, or `DGP_MIGRATION_PATH`, to an
operator-controlled directory; the default is `/data/migrations.d`. Relative
paths resolve against the configuration file's directory. Compose mounts
`DGP_ENTRY_MIGRATIONS` (default `./deploy/migrations.d`) read-only into the server.
Startup reconciles files before opening HTTPS/LDAPS. SIGHUP performs the same
reload and also retains Tunnelbana's TLS certificate reload behavior.

Only `<digits>-<name>.json` and `.hjson` regular files are processed, in lexical
order. Bounds are 1,000 files, 2 MiB per file, 32 MiB total, and 1,000 assertions
per file. Symlinks and duplicate file UUIDs are rejected. The complete file set is
parsed before writes. Each changed file is one transaction; its content digest
is recorded only after success. An unchanged digest preserves subsequent manual
edits. Failure rolls back the failing file; earlier committed files remain.

```json
{
  "id": "632b88e4-7a8a-45fa-bd2c-cdd6ee315d29",
  "assertions": [
    {"state": "present", "id": "d8e6faf6-3fda-42bd-a2da-6f6b493d94bb",
     "class": ["person", "account"], "name": "alice", "displayname": "Alice"},
    {"state": "present", "id": "08014fb1-8423-4f15-9d4c-82dbf291712a",
     "class": ["group"], "name": "team", "member": ["alice"]}
  ]
}
```

Supported classes are person/account, group, service_account/account and oauth2.
New entries require a class; existing classes and UUIDs are immutable. Person
fields are name, displayname (or display_name), legal_name, mail, valid_from and
expires_at. Group fields are name, description, mail, member, entry_managed_by
and policy. Service fields are name, displayname, mail, valid_from, expires_at
and required entry_managed_by. OAuth assertions accept name and config, using the
same public configuration schema as OAuth administration. Scope and claim map
keys, group members and entry managers accept live UUIDs or canonical names.
Person/group creation precedes service/OAuth creation and membership resolution.
Service owners must already exist when their assertion is processed. OAuth
names and public/confidential type remain immutable; keys and secrets are generated
internally. Built-in group names, deletion and automatic membership remain protected.

Listed values replace existing values; omitted fields survive. Null clears
optional fields and memberships, but cannot remove required identity fields.
`state: absent` accepts only an id and removes the entry through its existing
soft-deletion behavior. Deleted entries are not implicitly revived. Passwords,
hashes, tokens, private keys, client secrets and unknown fields are rejected,
including unknown OAuth config keys with null values. Imported entries retain
source ownership: only yielded fields can be changed locally. Credential and
POSIX enrollment continue through their dedicated administration APIs.

## Monitoring

`GET /status` returns the JSON boolean `true` with HTTP 200 when PostgreSQL and
the Valkey replay store are available, or `false` with HTTP 503 otherwise. It is
public and does not cache.
DGP writes operational diagnostics to stderr and authentication-denial JSON to
stdout. Denial fields are `event: authentication_denied`, UTC `timestamp`,
`protocol` (`HTTPS` or `LDAPS`), socket `source`, `account_uuid`, and current `spn`.
Unknown accounts or proofs have null identity fields. HTTP 401 responses and
403 responses during authentication are audited; unrelated authorization
failures are not classified as failed authentication. LDAP bind failures are
audited. Forwarded headers do not override the transport peer.

Set `log_level = "info"` in `server.toml` (overridden by `DGP_LOG_LEVEL`). Existing
`[logging] level` and `format = "json"` settings remain supported. Audit output is
independent of this diagnostic filter. Export traces with
`otel_grpc_endpoint = "http://collector:4317"`. Endpoint precedence is
`DGP_OTEL_EXPORTER_OTLP_ENDPOINT`, `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT`,
`OTEL_EXPORTER_OTLP_ENDPOINT`, then the configuration file. Without an endpoint,
no exporter is enabled. HTTPS uses system certificate trust. A configured
`DGP_OTEL_EXPORTER_OTLP_CERTIFICATE`, `OTEL_EXPORTER_OTLP_TRACES_CERTIFICATE`, or
`OTEL_EXPORTER_OTLP_CERTIFICATE` (in that order) selects a PEM CA file instead,
with a 1 MiB limit. Hostname verification remains mandatory.

`DGP_OTEL_EXPORTER_OTLP_HEADERS` accepts comma-separated `key=value` gRPC metadata
with percent-encoded values (maximum 8 KiB); without that override the exporter
uses standard OTLP header variables. `DGP_OTEL_SERVICE_NAME` overrides
`OTEL_SERVICE_NAME`, defaulting to `dgp`. Request spans include method, route
template and status; SQL spans contain operation names without statements or
parameters. Request queries, credentials and bodies are excluded. W3C
`traceparent`/`tracestate` correlate incoming requests. Collector failures do not
block directory requests; the bounded queue may drop traces during an outage.

## Enrolling another device

`POST /api/v1/self/device-invitations` requires a live elevated interactive
session. Bootstrap, service-token and certificate authentication cannot issue
one. The target is always the authenticated person. The response is
`{token, url, qr_svg, expires_at, addition_only: true}`. The maximum lifetime is
15 minutes, clipped to the issuing session's effective authentication expiry.
The token is returned once and stored only as a digest. A new invitation
invalidates that person's prior device invitations and their staged edits.
`dgpctl self enroll-device` prints the private link and deadline; the portal also
shows a locally generated QR image.

Redeem through the existing `POST /api/v1/credential-updates` reset-token body.
The resulting edit capability can add passkeys or password/authenticator
credentials and cancel its own pending additions. It cannot remove existing
credentials, change SSH keys, or change the machine password. A commit must add
at least one credential and consumes the invitation atomically. Existing
credentials and sessions remain intact. Each operation checks the issuing
session's current account, credential, policy and validity; logout or revocation
invalidates the invitation immediately. Its lifetime can exceed the original
short write window because elevation was required at issuance.

`GET /api/v1/credential-updates/current` additionally returns `addition_only` and
`allowed_fields` (passkeys, primary_password, ssh_public_keys, unix_password).
Device recipients receive no existing-credential or SSH inventory. Source-owned
accounts require a yielded interactive credential family before issuing an
invitation, and all writes retain source ownership enforcement. Portal controls
follow the yielded fields; an external credential portal remains available when
configured. Capabilities remain in URL fragments, memory and the displayed QR;
they are not sent to an external QR service or browser storage.

## Verifying another person's identity

These routes require ordinary live interactive sessions; they do not require or
grant elevation. Bootstrap, machine tokens and client certificates are rejected.
All paths are below `/api/v1/self/identify`:

| Method and path | Request | Result |
| --- | --- | --- |
| `POST /` | `person`: other person's UUID | `uuid`, authoritative `person`, one-time `code`, `expires_at` |
| `POST /{id}/accept` | `code`: initiator's eight digits | Original person's identity and a new return `code` |
| `POST /{id}/confirm` | `code`: responder's eight digits | `confirmed:true` and responder's identity |
| `GET /{id}` | None | Both identities, `accepted`, `confirmed`, expiry; no codes |
| `DELETE /{id}` | None | Cancel; `204` |

Only the selected person may accept, and only the original initiating session may
confirm. Acceptance binds the exact responding session. Both sessions remain live
requirements for every later operation. Proofs expire five minutes after issuance,
permit five wrong-code attempts in total and are limited to ten creations per
initiating account per hour. Cancellation does not reset issuance limits. A
missing, expired or attempt-exhausted proof returns `404`; an incorrect code
returns `401`, and the wrong account/session or repeated step returns `403`.

Users exchange the UUID and first code, then the return code, through their
existing conversation and compare the displayed SPNs and immutable UUIDs. This
proves control of those authenticated accounts. It cannot reset credentials,
sign in, elevate a session or authorize a support action.

Use the portal's **Verify identity** view, or:

```sh
dgpctl self identify-user start OTHER_ACCOUNT
dgpctl self identify-user accept VERIFICATION_UUID  # privately prompts for code
dgpctl self identify-user confirm VERIFICATION_UUID # privately prompts for return code
dgpctl self identify-user status VERIFICATION_UUID
dgpctl self identify-user cancel VERIFICATION_UUID
```

## Experimental web administration

`/ui/admin` is visible to accounts in `idm_ui_enable_experimental_features`.
The flag grants no directory permissions. People, group and OAuth-client forms
use the existing APIs and require their normal administrative roles and a live
write window. Read-only sessions can inspect entries but cannot save or delete.
OAuth administration is available only with `idm_oauth2_admins`.

The current subset manages people names/display/legal names/mail, group names/
descriptions/mail, and OAuth display/landing/redirect settings. It can create and
delete these entries. Person validity, group policy/delegation/membership and
unexposed OAuth configuration survive form saves. Public/confidential client type
and client name are fixed after creation. Advanced access mappings, secrets and
delegated-entry operations remain available through the CLI/API.

Forms submit the originally displayed revision. A stale save fails with `409`;
**Reload entry** explicitly obtains a fresh snapshot. Deletion requires the exact
entry name and current revision. Source-managed fields remain subject to the same
server-side ownership guards as direct API writes.

### Attested passkeys and manufacturer trust

`GET /api/v1/system/attestation` lists active profile UUID/name/revision metadata.
`POST` accepts `{name,trust}` where `trust` is the canonical CA/model JSON from
`fido-mds-tool query --output-cert-roots`. `GET /{name}` includes the public trust
document; `PUT /{name}` accepts `{revision,trust}`; `DELETE /{name}?revision=N`
withdraws the profile. Reads require `system_admins`; writes also require a live
write window. Stale writes return 409. Imports are bounded to 1 MiB, 64 CAs and
4096 models per profile, with at most 64 active profiles. Root fingerprints,
CA constraints and model maps are checked. Removed names cannot be reused.

Group policy `webauthn_attestation_ca_list` contains approved profile names.
Absent/null permits ordinary passkeys; an explicit list requires attestation
for passkeys regardless of the credential-strength minimum. Policy lists
intersect. Empty or unresolved lists deny passkeys. MFA remains usable if its
strength meets the independent minimum. Attested keys always require current
approved trust, even without a profile restriction.

`POST /credential-updates/current/passkey/start` adds optional `attested: true`
to its existing `{label}` body. Server policy can require attestation regardless
of the flag. The finish endpoint and browser WebAuthn response format are
unchanged. Edit status adds `attestation_required` and `attestation_available`.
Every finish/commit/login/session evaluation checks current certificate and
model trust. Removing a model invalidates existing sessions without deleting
the credential, and an unusable key cannot satisfy credential commit policy.

CLI: `system attestation list|get NAME|create NAME TRUST.json|update NAME TRUST.json
--revision N|delete NAME --revision N`. Updates/deletes require the original
revision explicitly. `tooling/README.md` documents verified feed preparation.


### Private password-strength feedback

`POST /api/v1/credential-updates/current/password-feedback` requires the existing
`X-DGP-Credential-Update` capability and `{password,purpose}` with purpose
`primary` or `unix`. It evaluates current account policy, mandatory breach lists
and the same account-aware estimator used by credential mutations. The response
contains `valid`, `minimum_length`, `maximum_length` (128), nullable `score`
(0..4), nullable `reason` (`length`, `exposed`, `predictable`), nullable `warning`
and constructive `suggestions`. Weak passwords return 200 with `valid:false`.
No password, matched fragment, guess list or credential material is returned or
saved. A preview never stages a change or substitutes for validation on mutation.

Source ownership and device invitation limits apply. Expired/cancelled edit
capabilities return 401. Thirty previews per account per minute are allowed;
additional previews return 429 with `Retry-After: 60`, and starting a replacement
edit does not reset that quota. Only account UUID, window start and count are
stored. The portal debounces previews and discards stale responses. The
interactive credential CLI exposes `strength` with a private password prompt.


### Structured policy and domain administration in the CLI

`group account-policy show|enable|disable GROUP` manages the existing explicit
policy contribution. Each documented policy field has a hyphenated setter and
`reset-` command, for example `group account-policy auth-expiry TEAM 3600` and
`group account-policy reset-auth-expiry TEAM`. Setters preserve other fields and
use the original group revision. `webauthn-attestation-ca-list GROUP [PROFILE...]`
selects approved profile names; an empty selection denies passkeys, while reset
restores inheritance. Server authority, policy validation and revision conflicts
remain authoritative.

`system domain show|set-displayname|set-allow-easter-eggs|set-hmac-name-feature`
uses the revisioned domain endpoint and preserves unmodified settings.
`set-image FILE` / `remove-image` use the validated binary image API.
`system denied-names list|set [NAME...]` lists or explicitly replaces configurable
names; reserved names remain protected. There is deliberately no read/merge/write
add command over that endpoint's unversioned replacement contract.

`schema class list|get TYPE` and `schema attribute search PREFIX` inspect the
server's supported request schemas. Attribute search uses a case-insensitive
prefix match. `system api download-schema` is an alias for
`system download-schema`. Schema commands require normal authenticated API access;
they do not change the schema or expose database internals.


### Unix daemon host presentation

The existing local socket protocol now supports configured SPN name presentation
and explicit local-group membership grafts; HTTP identity responses remain
canonical. Account lookup responses add `directory_groups` (canonical remote
memberships for login policy) while `groups` contains presented supplementary
memberships, including mapped groups marked `local:true`. Local-group lookup
responses preserve local names/GIDs/members and merge permitted remote member
names. See `docs/unix.md` for configuration, precedence and cache semantics.


### Unix cache backend status

The local Unix socket `status` result includes `cache_backend: "soft" | "tpm"`
in addition to `local` and `provider`. This is metadata only; no key, PIN or sealed
blob is exposed over the socket or HTTP. Cache initialization reads `hsm_type`,
`hsm_pin_path`, `tpm_tcti_name` and `tpm_helper_path` from administrator configuration.
An existing backend is immutable until an explicit cache reset. TPM failure and
missing/corrupt key files fail startup before serving cached identities. HTTP Unix
lookup, authorization and offline-age contracts are unchanged.


### Privileged Unix session preparation

The root-only local `session-account` command returns a freshly authorized,
nonlocal Unix account. `open-session` asks the separate tasks service to prepare
that account's configured home. The tasks socket accepts root peers only and
supports `status` and `prepare` with an account name; it obtains identity and
permission from unixd itself. No socket request may choose an owner ID or path.
The public unixd `status` result now also includes `tasks: "online" | "offline"`.
NSS home paths reflect the configured alias/mount layout; HTTP Unix identities
remain canonical and the server's default UUID home suggestion is unchanged.

### Breach-list administration

`GET /api/v1/system/breached-passwords` requires current `domain_admins` membership.
It returns `{"items":["sha256 hex"],"next_after":"last digest or null"}` ordered by
lowercase SHA-256 digest. `limit` defaults to 100 and is bounded to 1..256; `after`
is a 64-digit hexadecimal exclusive cursor. New imports can appear between pages;
this is bounded keyset pagination, not a frozen export. No plaintext is stored or
returned. POST retains its append-only, idempotent 128-digest limit and requires
current write privilege; there is no delete or disable operation.

The CLI supports:

```sh
dgpctl system badlist prepare words.txt digests.txt
dgpctl system badlist upload digests.txt --pre-hashed --dry-run
dgpctl system badlist upload digests.txt --pre-hashed
dgpctl system badlist show --limit 100
```

Prepare and dry-run work offline without configuration, credentials or session-file
creation. Input is UTF-8, one password per line (maximum 128 characters), or one
SHA-256 hexadecimal digest with `--pre-hashed`; `-` reads stdin. Only line endings
are removed, preserving password spaces and Unicode bytes. Blank lines are ignored.
Input is bounded to one million lines and 128 MiB. Validation of the complete file
precedes any server write, using a private temporary digest spool. Diagnostics never
include a rejected line. Prepared output is a new mode-0600 file; an existing file
or symlink is never replaced.

Uploads send only digests, in batches of 128. Counts report submitted/acknowledged
records, including duplicates, rather than newly inserted rows. Successful earlier
batches remain if a later request fails, and the error reports the acknowledged
count. Repeating the upload is safe. Local preprocessing does not check server
permissions; ordinary uploads use the same live domain role and write window as
other administrative commands. These tools never disable mandatory password checks.

### Partial entry metadata and structured setters

`PATCH /api/v1/persons/{id}?revision=N`, `/groups/{id}?revision=N`, and
`/service-accounts/{id}?revision=N` accept a nonempty JSON object containing only
ordinary editable metadata. Omitted fields are preserved, including fields hidden
from the caller's read projection. This is a flat partial object: arrays replace
the entire array, and `null` clears only nullable fields. Use `[]` to clear mail.
Unknown keys, UUIDs, revision fields, policies and ownership changes are rejected.
Ownership and policies retain their separate endpoints.

The revision must match both the internal read used to preserve omitted metadata
and the final transaction. A stale or future version returns 409. PATCH delegates
to the same writer as PUT, preserving current role/write-window checks, protected
high-privilege accounts, self-service field policy, source ownership, history and
audit records. Responses retain normal personal-data filtering. PUT still replaces
its complete editable representation and keeps its existing omission semantics.

The CLI uses PATCH for these structured commands:

```sh
dgpctl person update demo --displayname 'Demo User' --legalname 'Legal Name'
dgpctl person update demo --mail primary@example.com --mail alias@example.com
dgpctl person update demo --clear-mail --clear-legalname
dgpctl person update demo --new-name renamed_demo
dgpctl group update team --description 'Directory operations'
dgpctl service-account update worker --displayname 'Background worker'
dgpctl person validity show demo
dgpctl person validity begin-from demo '2030-01-01T10:00:00+01:00'
dgpctl person validity expire-at demo now
dgpctl person validity expire-at demo clear
dgpctl group manager show team
dgpctl group manager set team manager_name
dgpctl group manager set team clear
dgpctl service-account manager set worker manager_name
```

Validity also supports service accounts. Start dates accept `any`/`clear`; expiry
accepts `clear`/`epoch`; both accept `now` or an ISO timestamp with an explicit time
zone, normalized to UTC. The existing expiry-over-start precedence is unchanged.
Service accounts always require an owner; only group managers may be cleared.
Setters use the revision they just read, or an explicit `--revision` supplied by
automation, and never retry conflicts silently. A CLI rename of the currently
cached person rekeys that local session selector so subsequent reauthentication
uses the new name. Raw API mode also accepts PATCH.

## Built-in emergency administrators

Person representations include `builtin: true` for the fixed `admin` and
`idm_admin` identities, and `false` for ordinary people. `admin` belongs to
`system_admins`; `idm_admin` belongs to `idm_admins`. Neither has a default
password, credential or login bypass. Discover them with the existing person
search and enroll using `/persons/{id}/credential-reset` and the normal public
credential-update ceremony. Protect their enrolled credentials for emergency use.

Metadata PUT/PATCH can preserve the built-in name and edit fields permitted to
the caller. Changing the name, recycling/deleting the account, or replacing its
role's member set without its mandatory built-in member returns 403. Replacing
members while retaining that member is supported. These restrictions also apply
to declarative entries and are enforced in the database. A source cannot adopt a
local built-in identity. Validity, credential reset/revocation, account policy and
session write elevation remain unchanged; built-in status grants no extra access.

`POST /bootstrap/complete` still requires valid enrolled accounts in both admin
roles. The empty built-in accounts alone cannot retire bootstrap. Enrollment of
the built-ins can satisfy the gate, as can enrollment of named administrators.

## Explicit anonymous CLI selection

`GET /api/v1/public/session` returns `{uuid,name:"anonymous",authenticated:false,
writable:false}` only while the anonymous account is valid. It issues no token or
cookie. Send no Authorization header; a supplied header returns 401. Expired or
future-dated anonymous access also returns 401, including for administrative
callers. Other existing public directory endpoints retain their Unix-reader
exception when authenticated.

Use `dgpctl self whoami --name anonymous`, `dgpctl login --name anonymous`, or
`dgpctl person|group list|search|get --name anonymous` to use the public view.
`person|group|service-account posix show` reads the public Unix projection.
`group list-members` is supported when the public member list is complete; truncated
lists produce an error. Raw mode permits only GET under `/api/v1/public/`.
Anonymous selection ignores `DGP_API_TOKEN` and cached sessions, does not open or
write the session store, and never enables mutations. `login --name anonymous`
checks availability only: select the name explicitly on later commands (or use
`DGP_NAME=anonymous`). Named sessions and their default selection are preserved.

## Portable legacy machine-password imports

`POST /api/v1/entries/{id}/unix-password/import` accepts `{"hash":"encoded hash"}`
and returns 204. It requires a current elevated `idm_unix_admins` operator and an
existing POSIX person/service account. Owning an account or service alone does not
grant import authority. Source-owned `unix_password` still requires an appropriate
yield for a local import, even when the submitted encoding matches an earlier one.
The normal plaintext password endpoints continue to enforce strength and breaches.

Accepted formats are raw `$argon2id$` PHC or LDAP `{ARGON2}`; LDAP `{PBKDF2}`,
`{PBKDF2-SHA1}`, `{PBKDF2-SHA256}`, `{PBKDF2-SHA512}`; Django `pbkdf2_sha256$...`;
passlib `$pbkdf2$`, `$pbkdf2-sha256$`, `$pbkdf2-sha512$`; LDAP SHA/SSHA with
SHA-1/256/512; `sambaNTPassword: HEX` and `ipaNTHash: BASE64`; and raw or
LDAP `{CRYPT}` MD5/SHA-256/SHA-512 modular crypt (`$1$`, `$5$`, `$6$`).

Encoded input is at most 4096 bytes. Argon2id versions 16/19 allow 8..64-byte salts,
16..64-byte digests, 1..16 lanes, memory up to 131072 KiB, 1..8 iterations and at
most 524288 KiB-iterations. PBKDF2 uses 1..64-byte salts, 16..64-byte digests and at
most two million PRF iterations across output blocks. SHA crypt accepts explicit
1000..200000 rounds (default 5000); salts and digest encodings have format-specific
bounds. Malformed, excessive, unsupported and nonportable TPM-bound inputs return
400 without replacing stored material. TPM hashes require their original hardware
and key context and cannot be imported as portable password hashes.

A successful machine login or LDAP bind upgrades imported material to native
Argon2id without changing password age, source ownership or the LDAP generation.
Failed authentication retains soft locks. Repeating the same encoded import
preserves the upgrade and locks; importing different material changes password age
and invalidates old LDAP binds. A normal password replacement forgets the import
fingerprint. Material and fingerprints are not exposed by directory APIs.

Use `dgpctl person|service-account posix import-password ENTRY HASH_FILE`; use `-`
for stdin. The hash is read from the bounded file/stream and never supplied as a
command-line argument or printed on success. These imports affect only machine
passwords, not interactive MFA/passkeys or primary authentication assurance.

## Source-owned host attribute transfers

The SCIM Account extension accepts `posix`, `ssh_public_keys` and `unix_password`;
the Group extension accepts `posix`. These fields are available only in the
source-authenticated bulk endpoint, not declarative entry files. For example:

```json
{"urn:dgp:params:scim:schemas:extension:1.0:Account": {
  "posix": {"gidnumber": 10042, "shell": "/bin/bash"},
  "ssh_public_keys": {"workstation": "ssh-ed25519 ..."},
  "unix_password": "{SSHA512}..."
}}
```

Include the extension URN in `schemas`. POSIX numbers use the directory's single
UID/private-GID model and ordinary uniqueness/range checks. A group can also
receive an explicit number. Missing fields preserve existing state. POSIX null
is rejected: numeric allocations remain reserved after deletion. SSH values are
a complete map of at most 64 labels to validated public keys; `{}` removes keys.
Machine passwords accept the same bounded encodings as administrative imports;
null removes the machine password. Hashes are encrypted, never returned, and
upgrade after proof without being downgraded by unchanged source material.

Yielded host fields are ignored, including on initial creation. Other fields
remain subject to the live source binding and database guards. A bad key, invalid
hash, numeric conflict or foreign entry rejects the whole batch and checkpoint.

The RFC 4533 worker has explicit `[source]` options: `import_posix = true`,
`ssh_attribute = "sshPublicKey"` or `"ipaSshPubKey"`, and
`unix_password_attribute = "userPassword"`, `"sambaNTPassword"` or `"ipaNTHash"`.
The last accepts a 16-byte binary IPA NT hash. These mappings are off by default;
configuration changes require force-refresh. Configured attributes must be
readable by the worker: an absent password removes the source-owned machine
password and an absent SSH attribute removes source-owned keys. Unconfigured
mappings preserve local state. Missing POSIX attributes preserve allocated IDs.
The worker rejects distinct account `uidNumber`/`gidNumber` values because DGP
uses one UID/private GID; use an explicit reviewed remapping before import.
Primary interactive-password transfer is configured separately as described below.

## Primary-password migration and single-factor assurance

`POST /api/v1/persons/{id}/credentials/import-password {"hash":"encoded hash"}`
requires elevated `idm_people_admins` and returns
`{"credential":"uuid","kind":"password"}`. It accepts the same bounded portable
encodings as machine imports. Ordinary self-service and help-desk reset rights
alone cannot import a weak hash. The target must be an undeleted person. At most
one active migration-password credential exists per person, within the normal
64-credential bound; existing MFA/passkeys remain enrolled.

This credential has `any` assurance. `/auth/start` returns `step:password` directly;
MFA still returns TOTP first. MFA/passkey policy floors reject imported-password
login, in-flight proofs, existing sessions and dependent OAuth grants. Rehashing
to native Argon2id never upgrades assurance. Successful login is read-only and
same-credential reauthentication opens the normal bounded write window.

Identical imports preserve material upgrades, age, soft locks and sessions.
Different imported material revokes bound sessions and challenges. Hash material
is encrypted with the credential UUID; its keyed fingerprint is not published.
A successful proof upgrades only material, preserving password age and source
ownership. The existing staged password editor supports this credential with a
15-character floor and all mandatory strength/breach checks. Commit clears the
fingerprint and revokes its sessions. Recovery codes remain MFA-only. The private
feedback endpoint accepts `purpose:single_factor` for primary-password guidance
with that 15-character floor; `primary` remains the MFA-purpose floor of 10.

Use `dgpctl person credential import-password PERSON HASH_FILE` (or `-` for stdin).
The CLI never places encoded hashes in arguments or success output. Login and
reauth follow the server-selected password-only or TOTP-first path.

The SCIM Account extension additionally accepts `primary_password` as an encoded
hash or null to revoke the imported credential. Omitted/yielded values preserve
current state, including on initial creation. Source removal does not remove other
MFA/passkeys. The LDAP worker opts in independently using
`primary_password_attribute = "userPassword"`, `"sambaNTPassword"` or `"ipaNTHash"`.
No primary/machine copying occurs unless both mappings are explicitly configured.
An absent configured attribute revokes that imported primary credential. Changes
to mappings require force-refresh. LDAP fallback remains explicit opt-in and
requires POSIX; it uses the newest eligible MFA or migration-password credential,
with reduced directory rights and live generation checks.

## OAuth device authorization (preview)

Administrators opt in with `device_flow: true` in the revision-checked OAuth client
configuration, or `dgpctl system oauth2 device-flow-enable CLIENT`. Disable with
`device-flow-disable`. Declarative OAuth assertions accept `config.device_flow`;
`null` resets it to false. Existing clients default to false. Discovery advertises
`device_authorization_endpoint` and grant type
`urn:ietf:params:oauth:grant-type:device_code` only when enabled.

`POST /oauth2/device_authorization` accepts form `client_id` and nonempty `scope`.
Confidential clients must send their current HTTP Basic credentials; public clients
send only their ID. Requested scopes must exist in the authorization scope map.
The response contains `device_code`, `user_code`, `verification_uri`,
`verification_uri_complete`, `expires_in: 300` and `interval: 5`. Keep the device
code private. Display the verification URL and user code on the initiating device.

The user visits `/ui/device`, signs in, reviews the code, registered client and
scopes, then explicitly approves or denies. A complete verification URI only
prefills the form. `POST /oauth2/device/preview` takes JSON `{"user_code":"ABCD-EFGH"}`
and returns a short-lived `flow`, `application`, `client_id`, `user_code` and
`scopes`. `POST /oauth2/device/decision` takes JSON `{"flow":"...","approve":true}`.
Both require a live human session; the decision must use the exact preview session.
Read-only sessions may consent. Administrative/service/certificate authority does
not substitute for the human's approval.

Poll `POST /oauth2/token` with form `grant_type`, `client_id` and `device_code`, using
the same client authentication. The grant type is
`urn:ietf:params:oauth:grant-type:device_code`. Wait at least five seconds initially.
`authorization_pending` means keep waiting; `slow_down` adds five seconds to the
required interval for every subsequent poll. `access_denied`, `expired_token` and
`invalid_grant` are terminal. Successful polls return the normal access, refresh
and optional OpenID token response, consume the request once, and bind tokens to
the approving session. Session revocation and current policy/group changes apply
at redemption and throughout token use. Configuration changes require starting a
new device request. Disabling device flow stops in-flight requests; revoke existing
grants or the source session to retire already issued tokens.

Codes expire after five minutes. Minute limits are 600 global/120 per client/60 per
socket peer for issuance and 300 global/10 per account/30 per socket peer for code
review. Invalid code attempts consume the same persistent budget. Forwarded IP
headers do not change these buckets. Responses are not cacheable; codes and
confirmation tokens must not be logged by integrations.

## Standalone OIDC tester

`dgp-oidc-test --config FILE` is a relying-party executable, not a directory API
endpoint. It prints an initial JSON line with `authorization_url` and
`redirect_uri`; successful verification prints a second object with `verified`,
`issuer`, `subject`, `client_id`, `scope`, `userinfo_verified` and
`id_token_algorithm`. Failure exits nonzero with a generic diagnostic and no
issued tokens. See `docs/integrations/oidc.rst` for the TOML configuration,
callback contract and validation limits. The application image exposes it as
`oidc-test` without requiring server secrets or database access.

## Atomic denied-name changes

`PATCH /api/v1/system/denied-names` accepts `{ "append": ["support"],
"remove": ["temporary"] }`. Both arrays default to empty, use the same bounded
ASCII identifier contract as PUT, and are case-insensitive. A name cannot occur
in both sets. Under the directory mutation lock, the server rechecks elevated
`domain_admins`, removes/appends only the requested names and enforces a final
maximum of 4096 names. Invalid input or overflow rolls back the entire delta.
Success returns 204. Concurrent disjoint deltas preserve each other's work.
Intrinsic reserved names remain independent of this configurable set. GET and
explicit full-replacement PUT keep their existing contracts.

## Inbound federation

`GET/POST /api/v1/system/federation` and `GET/PUT/DELETE /api/v1/system/federation/{name}`
require `idm_oauth2_client_admins`, with a live write window for mutations. Creation
takes `{name,config,secret?}`; replacement takes `{revision,config,secret?,rediscover?}`;
deletion takes query `revision`. Config requires `display_name`, HTTPS `issuer`,
`client_id`; optional `public=false`, `enabled=true`, `legacy_crypto=false`, `ca_pem`.
Confidential creation requires secret; public configurations prohibit it. Issuer,
client ID and type are immutable. Discovery is pinned, ES256 by default or explicit
RS256, code and S256 required. At most 32 active providers. Responses contain
uuid/name/revision/config/has_secret/redirect_uri, never secret or raw metadata.
Updates and deletion revoke provider-bound sessions and cancel pending ceremonies.

`GET /api/v1/federation/providers` exposes only enabled provider UUID/name/display
name/issuer to `idm_oauth2_account_admins`. `POST /api/v1/persons/{id}/credentials/federated`
takes `{provider:UUID,subject,label}` and requires that elevated role; high-privilege
targets additionally require people administration. Subject is exact printable ASCII
1..255 bytes, label 1..128 bytes. Source-owned `primary_password` and live credential
policy are enforced. The response is credential metadata; the raw subject is stored
only as a provider-bound keyed digest. Unique active provider/subject bindings
prevent linking the same remote identity to another person.

`POST /api/v1/auth/start` accepts optional `continuation:{route,oauth_flow?}` with
route portal/admin/device/oauth. OAuth requires an existing opaque browser-bound
flow, at most 8192 base64url/dot characters. External selection returns
`{step:"federated",credential,challenge:{authorization_url}}` and a five-minute
Secure/HttpOnly/Lax browser cookie. Limits are 10 starts per credential, 60 per actual
socket peer and 600 globally per minute; 429 includes Retry-After 60. At most eight
pending attempts per credential. `GET /federation/callback` accepts provider query
parameters and the browser cookie; success sets an ordinary local session cookie
and returns 303 to a fixed local continuation, with no JSON bearer. Failure is a
generic no-store HTML 401. Claims, nonce, issuer, audience, hashes, signature, time
and UserInfo subject are checked. Local authority is rechecked after remote calls.
Step-up binds the original session/credential and requires fresh signed auth_time.
External proof satisfies only policy `any`; remote roles/MFA claims confer nothing.
Provider logout does not automatically revoke DGP sessions.

## Custom auxiliary schema and access profiles

`GET/POST /api/v1/schema/attributes` and `/schema/classes`, plus
`GET/PUT/DELETE /api/v1/schema/{attributes|classes}/{name}`, manage auxiliary
definitions. Reads require a live authenticated principal; writes require elevated
`idm_schema_admins`. Names match `x_[a-z][a-z0-9_]*`, at most 64 bytes. Creation
takes `{name,config}`, replacement `{revision,config}`, deletion query `revision`.
Maximum active definitions: 256 attributes, 64 classes. Deleted names remain reserved.

Attribute config has description (1024 bytes), syntax string/integer/boolean/uuid,
optional multivalue=false, max_length=1024 (1..4096 bytes) and max_items=32 (1..64).
Integer is signed 64-bit, strings reject controls, arrays are nonempty and unique.
Class config has description, base person/group/service, attributes (1..64 registered
names) and optional required subset. Schema updates validate existing values,
including recycled records. Deletion rejects retained data or dependent classes
and profiles. GIN indexes maintain class and attribute dependency lookups.
Authenticated `/api/v1/schema` also includes the current auxiliary JSON Schemas.

`GET/POST /api/v1/system/access-controls` and `GET/PUT/DELETE .../{name}` use the
same definition envelope, with `idm_access_control_admins` required for reads and
elevated writes. Maximum 128 active profiles. Config: description, receiver group
UUID, target `{kind,entries?:UUID[],memberof?:UUID}`, read/write attribute-name
sets and assign_classes=false. Up to 128 explicit targets and 64 fields per grant.
Target conditions combine with AND; matching profile grants combine with union.
Groups bind stable UUIDs and current transitive membership. Service-token issued
group ceilings apply. Custom grants never cross the high-privilege target boundary.

`GET/PATCH /api/v1/entries/{id}/extensions` accesses values through one live grant
evaluator. Default entry administrators and existing permitted group/service managers
retain access; sensitive groups require access-control administration. Schema
authority alone grants none. PATCH takes `{revision,classes?,attributes?}`. Extension
revision starts at zero and is independent of entry metadata revision. Supplied
classes replace the set; omitted fields survive, null removes values, and all
resulting values/required fields validate atomically. Limits: 16 classes, 64 fields,
16 KiB serialized attributes plus the normal request cap. Writes require a live
write window and source-owned entries must yield `custom_attributes`, enforced
by the database trigger. Responses contain uuid, revision, classes and only
readable attributes; write-only values are never echoed. No applicable grant is
403; stale revision 409; invalid schema/dependency 400. These permissions apply to
auxiliary values only, not built-in identity/credential/group operations. Values
are not exposed through LDAP, OAuth claims, anonymous projections or ordinary
metadata exports. Deleted entries retain their auxiliary data but cannot be read
until revived. Audit records omit data values.
