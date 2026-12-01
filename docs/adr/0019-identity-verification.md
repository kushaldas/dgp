# ADR 0019: Reciprocal proof between two live account sessions

Status: accepted.

## Decision

Identity verification is a separate, five-minute protocol. A live interactive
session selects another person by immutable UUID and receives a verification UUID
and eight-digit code. Only the selected person's live session can accept that
code. Acceptance binds that exact session and returns a distinct confirmation
code. Only the original initiating session can submit the confirmation. Both
parties then see the directory's current SPN and immutable UUID. Users exchange
codes through their existing conversation and compare these identities.

Codes do not authorize sign-in, session elevation or credential reset. Reset
operators still need their existing authorization and must make their own support
decision. Bootstrap, service tokens and client certificates cannot participate.
Every operation revalidates the original session, credential, policy and account;
after acceptance it also revalidates the responder's session. Logout, credential
revocation or account expiry invalidates the proof immediately, including a proof
that was previously confirmed. Another session of the same account cannot take
over an in-progress verification.

Codes use CSPRNG rejection sampling and keyed, phase-and-UUID-bound digests. The
database never stores plaintext codes. Each flow permits five failed attempts
across both steps, and each initiating account may create ten flows per hour.
Cancellation expires a row without deleting rate-limit evidence. Old expired
rows are pruned after one day when starting a new verification. Graph transactions
serialize acceptance, attempt accounting, confirmation and session revocation.

The portal uses simple white forms and safe text nodes. Codes stay in page memory,
clear on confirmation or navigation, and never enter URLs or browser storage.
The CLI prompts privately for entered codes and does not cache them. Status
returns public identities, expiry and state only. The audit event records proof
completion without the codes.

## Verification

Container API tests cover reciprocal success, role separation, unrelated accounts,
different sessions of the same account, step replay, malformed/wrong codes,
attempt and issuance limits, cancellation, expiration and logout. Concurrent
acceptance and confirmation each permit exactly one successful transition. Playwright
uses two separate authenticated browser contexts. CLI subprocess tests exercise
name resolution, issuance and private confirmation input.

Validation: the full container acceptance suite passed all 183 tests. Six Rust
tests, formatting, Clippy and Rustdoc checks also passed.
