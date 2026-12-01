# ADR 0026: Authorized home preparation through a root tasks service

Status: accepted.

The directory server owns identity and group membership. The host unixd owns
current/offline host login policy. A separate root-only tasks service owns the
filesystem effect. PAM account authorization marks the current PAM transaction;
its session hook then requests home preparation and fails when preparation fails.
Local-account branches without that marker do not invoke directory tasks.

Tasks accepts only peer-credential-verified root requests containing a name. It
asks unixd for a fresh authorized account and derives IDs and paths itself from
that result and administrator configuration. Names, UUIDs, IDs, path components,
parent ownership and object types are validated at this boundary. Socket callers
cannot forge a directory account by passing a path, numeric ID or permission flag.
The normal bounded offline policy remains the only fallback during an outage.

Stable UUID backing homes can be presented through name/SPN symlinks or real bind
mounts. All parent components must be real root-owned directories without user
write permission. Operations use directory descriptors. Skeleton content is copied
into inaccessible staging with count/depth/byte bounds and without dereferencing
symlinks. Final-path labeling precedes ownership handoff. Existing homes must have
the expected owner and are never recursively rewritten by root. Failed or repeated
requests cannot overwrite a conflicting home, alias, mount or template target.

An identity's private local record permits cleanup only of its unchanged old
symlink on rename. Bind mounts survive renames until explicit unmount, so active
sessions are not disrupted and a stale target cannot be assigned to another owner.
The tasks service must share the host mount namespace; the more isolated directory
cache service does not perform mounts. The tasks unit therefore deliberately avoids
systemd filesystem namespace isolation and needs the mount capability for bind mode.

SELinux labeling is enabled only on SELinux kernels. Existing homes are labeled
without recursion; new content is recursively labeled while still root-owned.
Nonstandard prefixes need administrator-provided file contexts. Our Debian
containers verify the absent-SELinux path; enforced labeling is host-dependent.

Container tests cover actual PAM sessions and sockets, denied/nonroot requests,
missing tasks, revocation, stable homes and rename cleanup, untouched conflicting
objects, skeleton links and special-file rejection. A separate test container with
SYS_ADMIN and an AppArmor exception exercises actual bind mounts, idempotency,
visibility and conflicting targets, without exposing host homes or Docker control.
