# ADR 0025: Immutable software or TPM-bound Unix cache keys

Status: accepted.

The encrypted Unix cache already binds every record to its origin, identity and
write time. Its key may now be software-backed or sealed to one TPM2. Selecting a
backend never changes login policy, validity, offline proof deadlines or the rule
that a live denial invalidates cached authorization.

The administrator selects the backend, transport and optional PIN through the
root-managed daemon configuration. A small non-setuid C helper uses TPM2-TSS ESAPI
rather than shelling out through persistent context files. It receives credentials
only through stdin, creates a reproducible owner storage primary and seals the
32-byte AES key in a fixedTPM/fixedParent object. Salted HMAC sessions encrypt the
sensitive parameters. Object authorization retains dictionary-attack protection.
The helper disables core dumps, clears its own secret buffers, and flushes only
its own handles; it never alters other applications' TPM state. The daemon keeps
the recovered key in memory while running.

New-cache auto selection uses the local TPM resource manager if present, or a
software key otherwise. Explicit transports and required TPM mode fail closed.
Existing software keys are preserved under auto selection. Existing sealed keys
must unseal on their original TPM with their original PIN; all errors fail startup.
No compatibility path, restart, missing file or configuration change silently
replaces a key or changes backend. A database with no key is also an error. A
private initialization lock and fsync/atomic rename serialize first creation.
Backend changes require an explicit stopped-daemon cache reset and online login.

Binding is to a TPM, not a PCR/boot state. Root compromise while the daemon runs
is outside this protection. TPM reset/replacement loses offline access; this is
the intended copy resistance. Production uses the kernel resource manager for
cleanup on process death. Custom transports are administrator-trusted interfaces,
not accepted through the daemon socket. The current primary requires empty owner
hierarchy authorization and fails without modifying a differently provisioned TPM.

Container acceptance tests use independent swtpm seeds, copied cache directories,
wrong/missing PINs, corrupted blobs, TPM restarts, actual directory-backed offline
logins, repeated opening without handle leaks, another application's retained
object, and concurrent software initialization. No host TPM is touched. Standard
Unix/NSS/PAM tests exercise the default software selection on a host without TPM.
