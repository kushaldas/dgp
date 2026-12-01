# DGP metadata compatibility sources

These are the published `fido-mds` and `fido-mds-tool` 0.6.2 crate sources from
<https://crates.io/crates/fido-mds/0.6.2> and
<https://crates.io/crates/fido-mds-tool/0.6.2>, upstream commit
`ed367d0316a946c86dd402404a9abbafbcc2165d` of
<https://github.com/kanidm/webauthn-rs>. Their MPL-2.0 license is included here.

DGP changes only the following upstream behavior: an absent `friendlyNames`
descriptive field becomes an empty map. Older signed statements in the official
feed omit it. No signature, certificate chain, trust root, model ID, key usage,
status, or compromised-device check is relaxed. The tool manifest points to this
local parser; its release lockfile changes only that crate's source.

Keep this compatibility change separate from the server's WebAuthn library.
Remove it when upstream supports the mixed-version feed. Image construction
must successfully verify/query the bundled signed feed. The offline container
tests additionally reject signature tampering and malformed feeds.
