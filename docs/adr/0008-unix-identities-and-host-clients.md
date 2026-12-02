# ADR 0008: POSIX identities, SSH distribution and isolated host authentication

Status: Accepted

## Decision

Store POSIX IDs in one table keyed by immutable directory UUID, with one unique
number across accounts and groups. Accounts imply a private group with that same
number. Retain allocations after deletion to prevent unexpected file ownership
transfers. Store machine passwords separately from interactive credentials; they
prove only a machine login and never mint directory sessions.

Parse public keys with RustCrypto's maintained `ssh-key` parser, normalize OpenSSH
encoding, strip comments, and retain SHA-256 fingerprints. Keep key distribution
separate from host authorization: an account's validity controls online key
publication and host configuration selects groups permitted to log in.

Use small glibc NSS/PAM adapters over a bounded Unix-domain socket. The daemon owns
verified HTTPS, local-file precedence, cached directory state and group policy.
Capture kernel peer credentials before reading request bytes. Limit each non-root
UID to eight workers, restrict all non-root callers to 56 of the 64 global workers
and reserve eight slots for root PAM/session operations. Incomplete request framing
expires after two seconds. Authenticate that captured peer before accepting password
operations. Encrypt local cache records with AES-GCM and use a memory-hard scrypt
verifier for offline login.
A live server denial removes cached authorization; a network failure can use a
bounded old authorization. Offline attempts cannot renew their original deadline.

The native parser behavior is documented at
<https://docs.rs/ssh-key/0.6.7/ssh_key/public/struct.PublicKey.html>.

## Validation

Container tests cover numeric collisions, private groups, nested memberships,
renames, separate machine credentials, soft locks, key parsing/revocation,
service ownership, expiry, encrypted/offline cache behavior, live group removal,
root-only password requests, and real glibc/PAM lookups. The container compiles
both C adapters with `-Wall -Wextra -Werror` before running them.
