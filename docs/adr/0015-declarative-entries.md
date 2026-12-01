# ADR 0015: Transactional entry assertions at startup and reload

Status: accepted.

## Decision

Read bounded JSON/Hjson assertion files from the configured `migration_path`
(default `/data/migrations.d`). Only regular files named `<digits>-<name>.json`
or `.hjson` participate, in lexical order. Parse all files and reject duplicate
migration UUIDs before mutating directory state. Store each migration UUID, SHA-256
content digest and application timestamp in PostgreSQL.

Each changed file runs in one transaction under the directory graph lock. Its
recorded digest commits with its assertions. An unchanged file does nothing, so a
later manual edit is preserved. A malformed assertion, unresolved reference,
namespace conflict, source-owned attribute or group cycle rolls back the file and
its digest. All replaced group edges are removed before inserting new ones, so
valid edge reversals are checked against the final graph. The source batch loader
uses the same ordering. Startup fails on error; reload retains the prior committed state and
reports failure. Previously committed earlier files remain applied.

Assertions use stable UUIDs, present/absent state and an explicit allowlist of
public administrative attributes. Missing attributes remain unchanged and null
clears optional values. Person/group/service identities are created before their
membership references are resolved. Built-in identity and automatic-membership
protections remain in effect. OAuth client configuration uses its existing
validation and key-generation implementation. Files cannot supply passwords,
password hashes, bearer tokens, private keys or OAuth client secrets.

The local configuration writer is the administrative authority. Reload HTTP
requests can ask the process to re-read its configured directory but cannot supply
an arbitrary path or assertion body. Source ownership still applies; declarative
files cannot silently take ownership of imported entries. SIGHUP independently
notifies this loader and Tunnelbana's existing atomic TLS reload listener.

## Verification

Container tests cover JSON/Hjson parsing, lexical ordering, UUID/name references,
partial replacement/null clearing, unchanged-digest behavior after manual edits,
atomic rollback, duplicate file IDs, credential rejection, source-ownership
rejection, built-in protections, OAuth map validation, startup and SIGHUP reload.
