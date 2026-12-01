# ADR 0033: Atomic source-owned host attribute transfers

Status: accepted.

The existing source capability authenticates each SCIM batch and serializes source settings, ownership and checkpoint changes under the graph transaction lock. Extend that boundary to POSIX identities, SSH public keys and portable machine-password hashes. Do not expose these fields through ordinary metadata writers or declarative assertions.

Separate host fields before metadata normalization and apply them in the same transaction. Ignore yielded host attributes even for new entries. Preserve omitted fields; replace the explicitly supplied SSH key map and allow explicit machine-password removal. Retain numeric allocations, including after deletion. Reuse the normal SSH parser and bounded encrypted legacy-password store. Repeated hash imports preserve native upgrades, password age and lock evidence. Every error rolls back metadata, host credentials and checkpoint together.

Password-bearing batch replay digests use a domain-separated keyed HMAC so the replay ledger does not become an offline password verifier. Historical metadata-only SHA-256 replay records remain readable.

LDAP worker mappings are opt-in. Request only the configured additional attributes, bound their values, and reject ambiguous multi-valued passwords. Native IPA NT values are binary; transport them with an explicit encoding. Absence of a configured credential attribute is authoritative removal, so source read permissions are part of operator setup. Changes to these mappings invalidate the worker configuration fingerprint and require force-refresh. The worker refuses distinct account UID and primary GID because DGP's identity model uses one number as UID/private GID; silently importing one would change host authorization semantics.

Container acceptance exercises real OpenLDAP and 389 Directory Server LDAPS refreshes, POSIX and SSH publication, legacy verification/upgrades, unchanged retransfers, atomic rejection and checkpoint preservation. HTTP tests also cover yielded fields, foreign sources, group identities, removals and numeric conflicts. This does not claim support for primary interactive-password or hardware-bound TPM hash migration.
