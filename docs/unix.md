# Unix clients and SSH

Install `client/` with its `unix` extra into a root-managed environment. It provides
`dgp-unixd` and `dgp-authorized-keys`. Build `unix/Makefile` with the distribution's
C compiler, json-c and PAM development packages. Install `libnss_dgp.so.2` in the
system library directory and `pam_dgp.so` in its PAM security directory. The
container test image compiles both with warnings treated as errors.

Copy `unix/unixd.example.toml` to `/etc/dgp/unixd.toml`, set the verified HTTPS origin
and CA, and list the POSIX groups permitted to log in. An empty list denies all
logins. Start the supplied `unix/dgp-unixd.service`. The daemon resolves local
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
session required pam_mkhomedir.so skel=/etc/skel umask=0077
```

When integrating into an existing distribution stack, retain its local-account
fallback and administration access. The current client delegates privileged home
creation to the distribution's `pam_mkhomedir`, with UUID-derived home paths by
default. The `name` and `spn` alternatives deliberately require rename handling.
The daemon itself does not create user-controlled filesystem paths as root.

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
can replace anonymous reads when that account has been expired.

The software cache encrypts every record with AES-256-GCM using a private local
key, binds records to the exact origin and record identity, and stores only scrypt
verifiers for offline passwords. The cache directory must be mode 0700 and the
key mode 0600. NSS/SSH reads use a public local socket; password and account checks
require a root peer verified with `SO_PEERCRED`. Live denial invalidates cached
account authorization; only transport/server failures permit offline fallback.
An offline credential never extends its original online proof deadline. Account
expiry and allowed-group rules are still evaluated on every offline login.

The default cache refresh is five minutes and offline ceiling one day (configurable
up to seven days). Remote revocation cannot reach a disconnected host; use a short
ceiling or zero when offline login is unsuitable. TPM binding,
bind-mount home aliases and non-Linux adapters remain explicit
follow-up work. Current integration tests use real glibc `getent`, `id` and
`pamtester` inside the Debian/Python 3.15 test container.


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
