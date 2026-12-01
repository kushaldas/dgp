# ADR 0034: Single-factor primary-password migration

Status: accepted.

Portable legacy hashes must be useful during a directory migration without inventing evidence of a second factor. Introduce a migration-only `password` credential with `Any` assurance. A successful hash upgrade changes the algorithm, never its assurance. MFA and passkey policy floors reject this credential at challenge creation, completion, session use and OAuth grant inspection. Existing password/TOTP authentication still demands TOTP before evaluating a password.

Only elevated people administrators can import locally, including for themselves. Help-desk reset permission alone does not grant weak-hash import authority. A dedicated source may import its own `primary_password` attribute unless yielded. The source bulk transaction, graph lock and database guards serialize ownership and credential changes. Imports never replace unrelated MFA/passkey credentials; a partial unique index allows one active migration password per person within the existing 64-credential bound.

Encrypt material with a credential-UUID purpose and retain a domain-separated keyed import fingerprint. Repeating unchanged material preserves native upgrades, password age, soft locks and sessions. Replacement changes password age and revokes sessions and outstanding authentication challenges tied to that credential. Successful bounded verification upgrades material under the existing verified-credential marker, which cannot change fingerprint, age, identity or assurance. Source removal revokes the migration credential and its sessions, preserving other credential families.

Normal staged password changes still require mandatory breach/strength checks and the 15-character single-factor floor. Commit rechecks current policy and source authority, clears the fingerprint and revokes bound sessions. Labels and removals use primary-password authority; recovery codes require actual MFA. Password guidance distinguishes MFA from single factor. The browser and CLI follow the server-selected step, retaining MFA's TOTP-first path.

LDAP primary fallback remains a separate explicit opt-in requiring POSIX and reduced directory rights. It selects the newest eligible MFA or migration-password credential, uses shared bounded verification and binds the connection to the post-upgrade material generation. It never grants an interactive session or MFA assurance. Portable imports do not support copied TPM-bound hashes without their original hardware/key context.

Container tests cover independent legacy formats, upgrades, unchanged and changed imports, challenge/session revocation, strict live policy, retained MFA, current role checks, staged mandatory checks, source yields/removal, proof-scoped database guards, real LDAP fallback, browser/CLI sign-in and real OpenLDAP/389 source transfer.
