# ADR 0020: Experimental administration over existing directory APIs

Status: accepted.

## Decision

The simple white portal exposes `/ui/admin` and an Administration navigation item
only to members of `idm_ui_enable_experimental_features`. This is a visibility
switch, not an authorization grant. Every request uses the existing live account,
role, source-ownership and elevation checks. Read-only sessions can inspect the
permitted subset; mutation controls remain disabled until their actual roles and
write window allow the operation. OAuth client queries require OAuth-admin
membership. Unsupported delegation and advanced settings remain available through
the CLI/API.

The initial subset provides people, group and OAuth-client create/read/update/
delete forms. It preserves attributes outside each form. Person validity dates
survive ordinary name/display/mail edits; group metadata updates cannot alter
manager, membership or policy. OAuth edits merge exposed fields into the complete
configuration snapshot, retaining scope/claim maps and security settings. Client
name/type and built-in group identity remain immutable in the form. Client secrets
are never fetched by this view.

Edits carry the revision observed when the user opened the entry. A conflicting
writer causes the existing API to reject the save, leaving the form available for
review. Reloading an entry explicitly obtains a new snapshot; saving never
silently refreshes its revision first. Deletion requires typing the displayed
entry name and submits the same optimistic precondition.

Controls are built with text nodes and labeled inputs. The admin fieldset disables
during asynchronous operations, preventing list/form replacements while another
operation reads user input. Credential edits must be committed or cancelled before
navigating away through account tabs. Administrator links preserve the intended
admin destination through sign-in and step-up.

## Verification

Container Playwright tests cover direct-route and navigation visibility, a flag
without administrative authority, read-only controls, person lifecycle and stale
revision rejection, group policy/delegation preservation, and OAuth scope/claim/
security-setting preservation. Existing API tests remain authoritative for role,
source ownership, high-privilege and concurrent mutation boundaries.

Validation: nine focused container acceptance tests passed, including all four
admin tests and related credential/signup regressions. Six Rust tests, formatting,
Clippy and Rustdoc checks passed.
