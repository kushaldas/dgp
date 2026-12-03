# Unix clients and SSH

This page describes the Linux integration. For native FreeBSD NSS/OpenPAM, rc.d
services and nullfs homes, use the [FreeBSD manual](integrations/freebsd.rst).

Install the matching [DEB/RPM package](development/packages.rst), or install `client/` with its `unix` extra into a root-managed Python 3.12+ environment. It provides
`dgp-unixd`, `dgp-unixd-tasks` and `dgp-authorized-keys`. Build `unix/Makefile` with the distribution's
C compiler, json-c, PAM and TPM2-TSS development packages (`libtss2-dev` and
`pkg-config` on Debian). Install the compiled `dgp-tpm` helper in
`/usr/local/libexec/dgp-tpm`, owned by root and executable without setuid. Install `libnss_dgp.so.2` in the
system library directory and `pam_dgp.so` in its PAM security directory. The
container test image compiles both with warnings treated as errors.

Copy `unix/unixd.example.toml` to `/etc/dgp/unixd.toml`, set the verified HTTPS origin
and CA, and list the POSIX groups permitted to log in. An empty list denies all
logins. Install both supplied `unix/dgp-unixd.service` and
`unix/dgp-unixd-tasks.service`; starting unixd also starts its required tasks service. The daemon resolves local
`/etc/passwd` and `/etc/group` entries first, without recursive NSS calls. Explicit
local-account override names can opt out of this precedence.

Use these nsswitch entries:

```text
passwd: dgp files systemd
group: dgp files systemd
```

For a dedicated PAM service, the minimal policy is:

```text
auth required pam_dgp.so
account required pam_dgp.so
session required pam_dgp.so
```

When integrating into an existing distribution stack, retain its local-account
fallback and administration access. The session module acts only after the same
PAM transaction passed DGP account authorization, so local-account branches do
not create directory homes. The tasks daemon rechecks the account through unixd
before filesystem work. A missing tasks service fails directory session opening.
Homes use UUID backing paths by default. The `name` and `spn` backing alternatives
deliberately require rename handling.

```sh
dgp-unixd status
getent passwd demo_user
getent group linux_users
id demo_user
dgp-authorized-keys demo_user
```

For SSH, install a root-owned early drop-in such as `10-dgp.conf`:

```text
PubkeyAuthentication yes
UsePAM yes
AuthorizedKeysCommand /usr/local/bin/dgp-authorized-keys %u
AuthorizedKeysCommandUser nobody
```

The cached helper requires a valid POSIX identity and an allowed login group.
`dgp-authorized-keys --direct demo_user` instead fetches the active account's keys
over verified HTTPS and has no cache. Use PAM account authorization to apply host
login policy in either mode. A service token with `idm_unix_authentication_read`
can replace anonymous reads when that account has been expired. The token file
must be a regular file owned by the reading user (root for the daemon, the
`AuthorizedKeysCommandUser` for `--direct`) with mode 0600; other files are refused.

The cache encrypts every record with AES-256-GCM using a private local
key, binds records to the exact origin and record identity, and stores only scrypt
verifiers for offline passwords. The cache directory must be mode 0700 and the
key mode 0600. NSS/SSH reads use a public local socket; password and account checks
require a root peer verified with `SO_PEERCRED`. Live denial invalidates cached
account authorization; only transport/server failures permit offline fallback.
An offline credential never extends its original online proof deadline. Account
expiry and allowed-group rules are still evaluated on every offline login.

The default cache refresh is five minutes and offline ceiling one day (configurable
up to seven days). Remote revocation cannot reach a disconnected host; use a short
ceiling or zero when offline login is unsuitable. The separate FreeBSD adapter
uses kernel `getpeereid` credentials. Linux integration tests use real glibc `getent`, `id` and
PAM on Debian, Ubuntu 24.04, Fedora 44 and AlmaLinux 10. The extra distribution
containers install the client package using system Python and system cryptography.


## Local group membership and Unix names

`uid_attr_map` and `gid_attr_map` independently select `name` (default) or `spn`.
SPNs are `name@<configured-directory-host>` and only that origin's suffix is
accepted. An IPv6 literal origin cannot supply a colon-free Unix SPN; use a DNS
origin for SPN names. Lookups, password authentication (including offline login)
and SSH helpers normalize the same way. Cached identities remain canonical,
and UUID home paths remain stable when presentation settings change.

To extend an existing local group's membership without editing `/etc/group`:

```toml
[[provider.map_group]]
local = "libvirt"
with = "virt-admins" # POSIX directory group name, SPN or UUID
```

Both `getent group libvirt` and `id USER` include the grafted membership. The local
group retains its name, number and original members. Several source groups may
map to one local group. Directory errors never remove original local members;
remote memberships use the normal refresh/offline ceilings. A refreshed live
revocation removes membership. Mapping configuration changes take effect after
a daemon restart. Local passwd/group edits are detected through file metadata,
and unchanged local files are served from a parsed cache.

Local identities retain precedence by presented name and numeric ID. Directory
members cannot become a conflicting local user through a graft; remote group
numbers that collide with local groups do not silently grant those local roles.
Use an explicit mapping to grant a local group. The configured local-account
override remains an administrator-controlled exception. Grafted OS groups are
kept separate from directory memberships used for `pam_allowed_login_groups`;
a map alone does not grant permission to log in.


## TPM cache protection

`hsm_type` accepts `tpm`, `soft`, or `tpm_if_possible` (default). For a new cache,
the default uses the local `/dev/tpmrm0` TPM2 resource manager when available,
otherwise a software key. Explicit `tpm` always requires a working TPM helper
and device. Set `tpm_tcti_name` only to an administrator-trusted interface; an
explicit transport failure never falls back to software. Production deployments
should use the kernel resource manager, which also reclaims transient objects
if the helper is interrupted. The normal empty owner-hierarchy authorization is
required; DGP never changes hierarchy authorization, TPM state or persistent
handles. `dgp-unixd status` reports the selected cache protection.

The TPM seals the random AES cache key under a reproducible storage primary with
fixed-TPM and fixed-parent attributes. Only the sealed blob is saved in
`sealed-key`; no plaintext key file is created. Salted, encrypted HMAC sessions
protect the key and authorization on the TPM transport. The helper has a 30-second
deadline, disables core dumps, clears its secret buffers, and flushes only its own
objects and sessions. Optional `hsm_pin_path` is a private, daemon-owned regular
file containing 1..64 bytes (a final newline is removed); its SHA-256 digest is the
TPM authorization. The PIN never appears in arguments or diagnostics. TPM
dictionary-attack policy applies to wrong PINs and is managed by the host owner.
PIN changes do not rewrap an existing cache: retain the original PIN or reset it.

A sealed cache requires its original TPM and PIN, including after daemon or TPM
restart. Missing hardware, copied/tampered blobs and wrong PINs fail startup;
they never create a replacement key or downgrade to software. TPM clearing or
replacement makes that cache unrecoverable. This is hardware binding, not a
measured-boot/PCR policy, and does not protect a running compromised root process.

Existing software caches remain software under the default mode. Explicitly
switching either backend is rejected. To switch, stop the daemon, remove its
cache directory explicitly, configure the desired backend, then restart and
perform an online login to repopulate offline credentials. Never remove just the
key: a database without its key fails startup. Key creation is serialized with
a private lock and published atomically so concurrent starts cannot overwrite
one another. Directory and key permissions remain 0700 and 0600 respectively.

Container tests use two independent software TPMs and cover cross-device rejection,
PIN/corruption failures, TPM restart, real offline login, preservation of another
application's TPM objects, and concurrent software-cache initialization. No host
TPM device is exposed to the tests.


## Privileged home tasks

The required tasks service owns a separate mode-0600 socket. Only root peers may
request work. PAM sends an account name, and the tasks service obtains the live
(or still-valid offline) identity and login decision from unixd. Callers cannot
supply an owner ID or filesystem path. `dgp-unixd status` reports tasks health and
returns failure if the provider or tasks service is offline.

`home_attr = "uuid"` preserves the backing directory through account renames.
`home_alias = "name"` or `"spn"` presents a friendly path in NSS and creates a
root-owned symlink to that backing directory. `"none"` is the default. The next
successful login after a rename removes only an unchanged symlink recorded for
that identity; unrelated aliases and conflicting targets are never overwritten.

For networked or separately stored homes, use:

```toml
home_prefix = "/u"
home_attr = "uuid"
home_alias = "name"
home_strategy = "bind"
home_mount_prefix = "/home"
```

This creates `/u/UUID` and bind-mounts it at `/home/NAME`. Repeated login recognizes
the existing mount. Targets must be empty root-owned directories, or the exact
already-mounted backing directory. Existing data, symlinks and other owners are
rejected. Old bind mounts after a rename remain until an administrator unmounts
them, preserving active login sessions; they are never reassigned to another user.
The tasks systemd unit deliberately shares the host mount namespace. Adding
`ProtectSystem`, `ProtectHome`, `PrivateTmp` or `PrivateMounts` would hide those
mounts from host login sessions and is incompatible with bind mode.

All prefix ancestors must be root-owned real directories without group/other
write permission. Use a real path if a distribution symlinks `/home` elsewhere.
The service opens each component without following symlinks, validates ownership
of existing homes, and never recursively chowns or copies into an existing home.
New homes are mode 0700 with the directory account's shared UID/GID. With
`use_etc_skel = true` (default), it copies trusted `/etc/skel` before handing
ownership to the user. Regular files, directories and preserved symlinks are
supported; special files, writable/unowned templates, more than 10,000 entries,
32 nested levels or 64 MiB are rejected. `skel_path` can select another trusted
template. Failure leaves existing user data untouched; if a system labeling or
ownership failure interrupts final publication, inspect/remove the incomplete
root-owned home before retrying.

`selinux = true` is automatic when the kernel exposes SELinux. New home content
is restored to its final-path policy labels before ownership changes; existing
homes receive only a root-directory relabel, without traversing user content.
Install the distribution's `restorecon` tool and configure file-context rules
for nonstandard prefixes. On systems without SELinux the option has no effect.
The container suite exercises this inactive path; actual enforced SELinux labels
require an SELinux-enabled host.

Real `pamtester` sessions cover creation, skeleton ownership, stable UUID homes,
friendly aliases, renames, repeated login, revocation and failure when tasks are
absent. A separate disposable test container grants only the additional mount
capability and AppArmor exception needed to exercise real bind mounts. It mounts
no host homes and has no Docker socket.

## Distribution PAM examples and acceptance coverage

`unix/pam/debian-service` includes the Debian/Ubuntu `common-*` stack;
`unix/pam/redhat-service` includes Fedora/AlmaLinux `system-auth`. They are service
examples, not replacements for every existing login policy. Keep site-specific
account checks (for example `pam_access` or `pam_nologin`) before the directory
account success can finish that portion of the stack. Preserve the service's
other session requirements when integrating these lines.

The examples try directory authentication first and then the system defaults.
For account authorization, a successful `pam_localuser` lookup skips the DGP gate
and reaches the distribution's local expiry checks. Every other account must pass
DGP authorization; a directory denial cannot fall through to a permissive local
account module. The DGP session hook prepares only homes whose PAM transaction
passed directory account authorization.

Current Fedora and AlmaLinux 10 use authselect's `local` profile; the former
`minimal` profile was removed ([authselect release notes](https://github.com/authselect/authselect/releases)).
The test images select `local` only inside their disposable filesystem. On an
existing machine, retain its intended authselect configuration and integrate the
service example without overwriting managed `system-auth` files. Keep `dgp` first
in the passwd/group NSS order, with `systemd` last where it is used.

The normal `scripts/test.sh` harness builds and runs all four system-Python clients.
Each compiles `libnss_dgp.so.2` and `pam_dgp.so` using its native compiler/libraries
with warnings as errors, and exercises seven scenarios against the real TLS server:
installed CLI/schema requests over verified HTTPS;
name/numeric/group lookups; directory password login and stable home creation;
local passwords and shadow expiry; revoked-directory and unknown-account denial;
bounded offline login with local fallback; and local/directory name collisions.
The native client matrix uses the distribution's Python and cryptography packages,
including Debian 13, Ubuntu 24.04, Fedora 44 and AlmaLinux 10. Run it independently
with `just test-client`. Test containers
mount only isolated TLS credentials, never host account files, homes or a Docker
socket. These tests do not boot systemd or validate enforcing SELinux policy;
the separate Debian software-TPM and privileged bind-mount tests remain in place.
