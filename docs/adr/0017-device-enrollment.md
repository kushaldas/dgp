# ADR 0017: Self-issued capabilities for adding another device

Status: accepted.

## Decision

An elevated interactive session may issue an enrollment invitation for its own
person only. Its deadline is the earlier of fifteen minutes and the current
session's effective authentication expiry. The server stores only the token
digest. A new invitation replaces prior device invitations and their staged
edits, keeping one outstanding capability per person. Existing administrative
and emailed recovery invitations retain their separate authority.

The invitation uses the credential-update protocol but carries an add-only mode.
Every step revalidates the original session, account, credential and current
policy. The capability may outlive the short write window, but never logout,
session revocation or authentication expiry. The recipient can enroll a new
passkey or password/authenticator credential and cancel its own pending additions;
it cannot remove existing credentials, change SSH keys, or change a machine
password. Central edit validation checks these restrictions again at commit.
At least one new credential is required to complete the invitation. Existing
credentials and their sessions are preserved. Commit consumes the invitation and
all associated edit capabilities in the same graph transaction.

Links carry the capability in the URL fragment. The existing portal removes that
fragment before enrollment requests. The QR image is generated locally as SVG
with qrcode 0.15; it makes no external request. The link and image are cleared
when dismissed or when the user leaves the credential view. CLI output omits
SVG geometry and presents the private link and deadline.

Source ownership remains authoritative. Issuance requires at least one locally
yielded interactive credential family. Editor status reports locally editable
families so the simple white portal can hide source-controlled enrollment
controls. Database guards still check every committed write, including a change
to source ownership after an invitation was issued.

## Verification

Container API tests cover self/elevation restrictions, deadline and issuer
revocation, replacement of old invitations, source ownership, add-only guards,
expiration of the original write window, and concurrent single-use commits.
Playwright renders the QR image and uses a separate browser context with a real
Chromium virtual authenticator to enroll and sign in with a new passkey while
retaining the original credential.

Container validation passed: six focused acceptance tests (including the four
device tests), six Rust tests, formatting, Clippy and Rustdoc checks.
