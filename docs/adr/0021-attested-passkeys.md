# ADR 0021: Manufacturer trust and live attested passkeys

Status: accepted.

## Decision

Use WebAuthn-rs 0.6.2's attested passkey registration/authentication types. Keep
ordinary passkeys interoperable, and expose an optional hardware enrollment
choice which becomes mandatory when account policy restricts attestation.
System administrators approve named manufacturer/model profiles containing the
canonical `fido-mds-tool query --output-cert-roots` JSON. Profiles have original
revision preconditions, soft deletion, bounded imports and durable change audits.
Account policy administrators select approved profile names; multiple policy
lists intersect and an explicit empty list denies all passkeys.

Check certificate chains and model AAGUIDs at enrollment completion, credential
commit, challenge creation/completion and every use of a session. The library's
`verify_attestation` rechecks certificate trust but does not repeat the model
check from registration, so DGP explicitly repeats that check. Withdrawing one
model under an unchanged manufacturer CA invalidates its active sessions,
including source sessions used by OAuth. Untrusted stored credentials remain
visible for replacement but cannot satisfy the commit-time usable-credential
requirement. Certificate expiry also applies at use time.

Existing credential IDs are excluded across both passkey types. Failed enrollment
proofs consume their challenge, and authenticator counters retain the existing
verified-bookkeeping path for source-owned credentials. No client-supplied label
or credential class establishes attestation authority.

## Metadata tooling

The separate `dgp-mds` container pins the upstream verifier to 0.6.2, with one
compatibility patch defaulting an absent descriptive `friendlyNames` map in
older signed statements. Cryptographic and device-status checks are unchanged.
The published crate sources, patch explanation and license are retained under
`tooling/vendor`. It bundles
an official signed FIDO feed and validates it during image construction. Live
fetches are bounded and replace a cached file only after verification. The
wrapper validates nonempty JSON output because the upstream CLI can return exit
status zero on parse failure. Bundled fallback is explicit, and neither metadata
fetch nor a query silently imports trust into the server. Queries exclude models
marked compromised by upstream metadata processing. Administrators review and
update approved profiles as manufacturer status changes.

## Validation

Container acceptance tests independently create a manufacturer CA, attestation
leaf and credential signing key. Packed proofs cover enrollment, login, step-up,
replay, rejected CA/model/origin/user verification, commit-time policy changes,
model withdrawal under the same CA, policy intersection, ordinary-session
invalidation, browser guidance, authorization, revision conflicts and CLI imports.
The ordinary Chromium virtual-authenticator flow remains covered by the full
suite. No physical hardware is required for these cryptographic fixtures.

References: [WebAuthn-rs API](https://docs.rs/webauthn-rs/0.6.2/webauthn_rs/struct.Webauthn.html),
[FIDO verifier](https://docs.rs/fido-mds/0.6.2/fido_mds/).
