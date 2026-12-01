# ADR 0028: Partial metadata over existing revision-checked writers

Status: accepted.

CLI setters must not round-trip filtered personal data. A help-desk operator may
change an account's validity without being able to read its legal name or mail;
a delegated group manager may edit a description without seeing group mail.
Treating missing client fields as empty would silently destroy that data.

Add flat partial-object PATCH handlers for person, group and service metadata.
Each reads the internal editable representation, requires that read's revision to
match the caller's precondition, overlays only known supplied fields, then invokes
the existing complete-replacement writer with the same revision. The writer locks
and rechecks authority and revision in its transaction. The first revision check
is also essential: a caller's future version must not match an intervening write
while older omitted fields are carried forward from the read.

No new mutation authority is introduced. Existing writers enforce self-service
field restrictions, help-desk protection of privileged accounts, delegated owners,
built-in names, source ownership, live write windows, audit and name history.
Owner and policy fields remain separate explicit operations. Arrays replace as a
whole; null clears nullable metadata only. Empty or unknown-key objects fail.
Responses use the existing visibility projection, so internal preservation does
not disclose hidden personal data.

CLI update, validity and manager commands send only intended changes and preserve
the original revision. UTC normalization requires an explicit timezone; clear/now
aliases are local conveniences. Renaming a cached person updates its local session
selector after confirming that the current authenticated session belongs to that
person. It does not change remote session authority.

Container tests cover help-desk changes with unreadable PII, self field policy,
privileged-account rejection, former owner/delegate rejection, source-owned and
yielded fields, unknown/protected keys, rename history and cached reauthentication.
A real PostgreSQL graph-lock race verifies both the read precondition and the final
transaction's stale-write rejection while preserving concurrent private metadata.
