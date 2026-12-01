# ADR 0018: Merge staged credential edits into current authentication state

Status: accepted.

## Decision

Credential editing adds explicit label, primary-password and recovery-code patches
to the existing transactional edit capability. Patches target a live credential
UUID belonging to the edit's person. Device invitations cannot edit existing
credentials. Source ownership is checked at staging, at commit and by database
write guards. Removing a credential discards its pending patches.

Commit locks the directory graph and reloads current credential material. It
merges only explicitly changed fields, preserving recovery codes consumed and
WebAuthn/TOTP counters advanced since staging. Renaming never rewrites proof
material. Recovery-code replacement intentionally invalidates the previous set;
new codes are returned once when staged and become usable only on commit.
Cancellation leaves the previous set unchanged.

A primary-password patch validates the mandatory breach list, strength estimator
and policy before hashing. Staged hashes are encrypted with an authenticated
purpose containing the credential UUID. Commit rechecks the current length floor.
The paired TOTP secret and replay counter remain unchanged. Changing a password
revokes all sessions and unfinished authentication challenges bound to that
credential in the same transaction. The response identifies when the editing
session was revoked, so the portal returns to sign-in cleanly. Renaming or rotating
recovery codes does not revoke interactive sessions.

A nullable password_changed_at column records committed password changes without
rewriting enrollment history. New password credentials set it at enrollment;
LDAP pwdChangedTime falls back to created_at for credentials predating this
migration. Migration does not rewrite synchronized credentials or bypass source
ownership.

The portal uses white-background forms, safe text nodes, and visible pending
summaries with no secret hashes. The editor disables its controls while an operation is pending, preventing a
refresh from replacing an input during a subsequent edit. Password inputs clear after staging. Recovery
codes clear on commit/cancel. The CLI keeps edit tokens in memory, obtains secrets
with private prompts, requires an explicit commit confirmation and cancels on EOF
or interruption. WebAuthn enrollment remains in the browser's authenticator flow.

## Verification

Container API tests cover current-state merging, recovery-code generation,
revocation and cancellation, source ownership changing before commit, add-only
capability restrictions, password policy rollback, session and LDAP bind
revocation, LDAP password-change time, and preservation of enrollment history.
Playwright covers staged label/password/recovery editing and the post-commit
sign-in screen. CLI subprocess tests cover commit and EOF cancellation.

Validation: fifteen focused container acceptance tests passed, including all
eight credential-edit tests and signup/device-enrollment regressions. Six Rust
tests, formatting, Clippy and Rustdoc checks passed. The preceding full run
passed all 168 existing tests and six of the eight new tests; the focused run
verified the corrections to the two new failures and the shared UI handler.
