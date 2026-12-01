# ADR 0009: Transactional outgoing mail and explicit mailbox proof

Status: Accepted

## Decision

The server queues mail in PostgreSQL in the same transaction as the action that
requires it. Queue contents include private addresses and enrollment capabilities,
so encrypt each payload with a purpose binding to its message UUID. Administrative
inspection returns metadata only. A dedicated service token receives the payload
under a short lease and must still hold its sender role when acknowledging it.
Administrative suppression/resend invalidates older leases.

Use at-least-once delivery with stable Message-ID, bounded backoff and one-week
retention. The separate Python sender requires verified SMTP TLS before sending
credentials or content. SMTP failure never rolls back the user-facing account
action. Exactly one worker is the documented deployment; expired leases make
crash recovery explicit.

Mailbox recovery and public signup are opt-in. Public requests have the same
response shape and a fixed minimum response time, with durable per-peer and
per-mailbox rate limits. Signup creates no person until verification. Emailed
capabilities remain bound to the delivery address and current workflow settings,
and normal credential policy still applies at enrollment commit.

## Validation

Container tests cover queue permissions, leases, replay, suppression/resend,
encrypted payloads, recipient restrictions, removal of a delivery address,
recovery response timing, disabled workflows, signup proof and conflicts, browser
forms, and delivery to a real TLS-enabled SMTP capture server. An untrusted SMTP
certificate must schedule retry without transmitting a message over plaintext.
