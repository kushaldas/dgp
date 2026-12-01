# ADR 0032: Bounded legacy machine-password imports and verification upgrades

Status: accepted.

Migration must not turn a remote encoded hash into an unbounded allocation or KDF
request, nor turn ordinary password self-service into a strength-check bypass.
Accept portable imports only through an elevated `idm_unix_admins` operation on
an existing POSIX person/service account. Recheck current authority and source
ownership under the graph transaction lock before storing even an identical
import. Normal plaintext setters and staged changes retain mandatory strength and
breach checks. A hash cannot reveal its plaintext strength; migration authority
explicitly accepts that limitation and does not elevate credential assurance.

Parse supported Argon2id, PBKDF2, LDAP SHA/SSHA, NT and modular crypt encodings
without running their KDF. Bound encoded size, decoded salt/digest lengths,
Argon2 memory/lanes/iterations and aggregate work, PBKDF2 PRF blocks/iterations,
and crypt rounds before verification. RustCrypto, ring and a dedicated MD5-crypt
implementation perform the algorithms; comparisons are constant-time. Do not
accept opaque TPM-bound material without its original hardware/key context.

Encrypt imported hashes with the existing account-bound machine-password purpose.
A separate keyed fingerprint identifies the exact imported encoding without
publishing a digest of a potentially weak password hash. Repeating an unchanged
import preserves upgraded material, password-change time and soft-lock evidence.
Ordinary local password replacement clears the import fingerprint.

HTTP machine login and LDAP bind share verification/upgrade code. A successful
legacy proof produces native Argon2id in the same transaction, preserving password
age and fingerprint. A transaction-local verified-account marker permits only
that account's material/bookkeeping update through source-ownership triggers;
it cannot alter password age, import identity or account identity. Failed proofs
do not upgrade anything and retain existing soft-lock behavior. A password change
invalidates existing LDAP binds; an algorithm upgrade preserves their generation.

The native storage representation remains backward compatible with existing
password/TOTP and Unix credentials. This slice imports machine passwords only;
primary legacy sign-in and source-worker password attribute transfer remain
separate integration work. Imported hashes never appear in API responses, logs
or CLI arguments. The CLI reads a bounded file or stdin.

Container tests generate hashes independently with hashlib, OpenSSL and libargon2,
then exercise actual HTTP and LDAPS verification, encrypted storage and upgrades,
repeated imports, Unicode NT passwords, live role removal, source-yield withdrawal,
proof-scoped database guards, malformed/excessive inputs and normal-password checks.
