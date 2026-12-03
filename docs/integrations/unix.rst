Linux host integration
======================

DGP's Unix client provides native glibc NSS lookup, PAM authentication/account
checks, SSH key lookup, an encrypted offline cache and a separate privileged home
preparation service. Debian, Ubuntu 24.04, Fedora 44 and AlmaLinux 10 have container
acceptance coverage. The separate :doc:`freebsd` guide covers the native
FreeBSD nsswitch/OpenPAM adapter and its container-hosted VM acceptance.

Prepare directory identities
----------------------------

An elevated Unix administrator enables POSIX identity on people, services and
host access groups::

    dgpctl person posix set alice --shell /bin/bash
    dgpctl group posix set linux_users
    dgpctl group add-members linux_users alice
    dgpctl person posix set-password alice

A DGP account uses one numeric UID/private GID. Omitted numbers derive from the
UUID's low 24 bits; explicit numbers must be 1..2147483647 and unique across
accounts and groups. Allocations stay reserved after deletion. Unix passwords are
separate from interactive credentials and use the single-factor strength floor.
The server verifies the password; the host separately decides whether the person's
current groups permit login.

Install the client and adapters
-------------------------------

Prefer the :doc:`distribution packages <../development/packages>` for Debian 13+,
Ubuntu 24.04+, AlmaLinux 10+ and Fedora 44+. They use system Python 3.12+ and
system cryptography 41+, and install the CLI, daemons and native adapters together.
The named baseline releases are tested; newer releases need a matching package
build and validation against their Python ABI and native libraries.

For source installations, install ``client/`` with its ``unix`` extra in a
root-managed Python 3.12+ environment. Build ``unix/Makefile`` using the target distribution's compiler,
json-c, PAM and TPM2-TSS development packages plus pkg-config. Install:

* ``libnss_dgp.so.2`` in the distribution's NSS library directory;
* ``pam_dgp.so`` in its PAM security-module directory;
* root-owned, non-setuid ``dgp-tpm`` at ``/usr/local/libexec/dgp-tpm``;
* the ``dgp-unixd`` and ``dgp-unixd-tasks`` Python entrypoints;
* ``unix/dgp-unixd.service`` and ``unix/dgp-unixd-tasks.service``.

The tasks service is required by unixd. Copy ``unix/unixd.example.toml`` to
``/etc/dgp/unixd.toml``, set verified HTTPS origin/CA and allowed POSIX login groups.
An empty ``pam_allowed_login_groups`` denies every directory login.

Packages already install ``/etc/dgp/unixd.toml`` and units under
``/usr/lib/systemd/system``. Their entrypoints use ``/usr/bin`` and TPM helper
uses ``/usr/libexec/dgp-tpm``. Installation does not enable services or alter
NSS/PAM policy. Configure the CA, origin and groups before enabling the units.

NSS and PAM
-----------

Use DGP before files in the relevant NSS databases, with systemd last where used::

    passwd: dgp files systemd
    group: dgp files systemd

The daemon still resolves local passwd/group entries first without recursively
calling NSS. Local names and numeric IDs take precedence unless an administrator
explicitly configures an override. A remote numeric collision cannot silently
turn a directory user into a local account.

Name and ID lookups are separate. ``getpwnam`` and ``getgrnam`` match only the
presented name: a UID, GID, UUID, or (with ``uid_attr_map = "name"``) an SPN never
resolves as a login name. ``getpwuid`` and ``getgrgid`` match only the number. The
NSS module also discards any answer whose name or number differs from the request,
and any record with malformed fields or an ID outside ``0..4294967294``.

An account's number is also its primary GID. The daemon ignores a directory account
whose number equals a local group's GID (for example ``docker`` or ``shadow``),
even when no local user has that UID. It also ignores directory accounts and groups,
and drops supplementary memberships, numbered below ``min_id`` (default ``1000``).
Raise ``min_id`` when local accounts or groups use higher numbers that are not
listed in ``/etc/passwd`` or ``/etc/group``. Directory synchronization sources can
assign only numbers from 1000 upward.

For a dedicated PAM service the minimal stack is::

    auth required pam_dgp.so
    account required pam_dgp.so
    session required pam_dgp.so

For real login services, use ``unix/pam/debian-service`` or
``unix/pam/redhat-service`` as integration examples and preserve site-specific
rules. Debian/Ubuntu examples include ``common-*``; Fedora/AlmaLinux include
``system-auth``. Local accounts continue through the distribution's password and
expiry checks. Directory denials cannot fall through to permissive local account
modules. Keep site-specific restrictions before a directory-success branch can
finish the account stack.

Fedora/AlmaLinux test images use authselect's ``local`` profile. Do not overwrite
managed system-auth files or change an existing machine's selected profile merely
to copy the test setup. The tests exercise native PAM libraries but do not boot
systemd or validate enforcing SELinux policy.

Validate a configured host
--------------------------

Check::

    dgp-unixd status
    getent passwd alice
    getent group linux_users
    id alice
    dgp-authorized-keys alice

``status`` includes local/provider/tasks health and ``cache_backend``. Directory
session opening fails when the required tasks service is unavailable. Test both a
permitted directory account and your retained local administration path before
using the integration for normal logins.

Offline cache
-------------

Cache records use AES-256-GCM and bind to the exact origin and record identity.
Offline password proofs use scrypt, not stored plaintext. The cache directory is
mode 0700 and software key mode 0600. Root peer verification protects password and
account socket operations; public NSS/SSH lookup uses the local read socket.

The public socket captures kernel peer credentials before reading request data.
Each non-root UID may use at most eight workers, all non-root callers share 56 of
the 64 global workers, and eight slots remain available to root PAM/session work.
A peer has two seconds in total to deliver its newline-delimited request, and two
seconds to accept the response; slow trickling does not extend either deadline. These
admission limits do not change which lookup commands are public or which password
and session commands require UID 0.

The default refresh is 300 seconds and maximum offline proof age is 86400 seconds.
The configured ceiling may be at most seven days, or zero to disable offline login.
A successful offline login never extends its original online proof deadline.
Current cached account expiry and allowed-group rules are still evaluated.

A live HTTP denial invalidates cached authorization. Only transport/server failure
allows offline fallback. Remote revocation cannot reach a disconnected machine;
choose the ceiling according to that exposure. Reconnecting and observing a live
denial does not preserve an older cached login proof.

Name presentation and local groups
----------------------------------

``uid_attr_map`` and ``gid_attr_map`` independently choose ``name`` or ``spn``.
Only SPNs with the configured directory hostname are accepted. Use a DNS origin
for SPN presentation; an IPv6 literal introduces colons unsuitable for Unix names.
Cached records stay canonical, so changing presentation does not rewrite identity
or stable UUID homes.

A local group can include a directory group's members without modifying
``/etc/group``::

    [[provider.map_group]]
    local = "libvirt"
    with = "virt-admins"

The source must be a POSIX directory group, selected by name, SPN or UUID. A UUID
selector, here and in ``pam_allowed_login_groups``, matches only the group's UUID,
never a group whose name looks like that UUID. The local
group retains its number, name and existing members. Multiple sources can map to
one local group. Local members survive directory failure; remote members follow
normal refresh/offline bounds. These mapped OS groups do not count as directory
groups for ``pam_allowed_login_groups``; a mapping alone does not permit login.

TPM-backed cache keys
---------------------

``hsm_type`` is ``tpm_if_possible`` by default: a new cache uses the local resource
manager TPM when available, otherwise software. ``tpm`` requires a working TPM;
``soft`` explicitly selects a software key. An existing cache never changes backend
implicitly. Explicit transport errors, missing hardware or corrupt sealed blobs
fail startup instead of creating replacement keys.

The TPM seals the random cache key to its original device and parent; only the
sealed blob is stored. Optional private ``hsm_pin_path`` supplies 1..64 bytes of
authorization (one final newline is removed). The original PIN and TPM are required
again after restart. A changed PIN does not rewrap the cache. Use the kernel TPM
resource manager in production and retain its ordinary owner-hierarchy policy;
DGP does not change hierarchy authorization or persistent handles.

This is hardware binding, not a measured-boot/PCR policy, and cannot protect a
running compromised root process. To deliberately change backend, stop the daemon,
remove the complete disposable cache directory, configure the new backend and
repopulate it through online login. Removing only its key leaves unusable data
and is rejected. Software-TPM tests do not expose the host TPM.

Home preparation
----------------

The root-only tasks socket accepts an account name, not a caller-chosen UID or
path. It asks unixd for a fresh authorized identity before preparing the home.
PAM invokes it only after that transaction passed DGP account authorization, so
local fallback does not create directory homes.

UUID backing paths survive renames. Optional name/SPN aliases create root-owned
symlinks. Rename cleanup removes only the unchanged symlink recorded for that
identity; unrelated targets are never overwritten. Bind mode can use separate
backing and visible prefixes::

    home_prefix = "/u"
    home_attr = "uuid"
    home_alias = "name"
    home_strategy = "bind"
    home_mount_prefix = "/home"

This binds ``/u/UUID`` at ``/home/NAME``. Existing targets must be empty root-owned
directories or the exact expected mount. Old mounts after rename remain until an
administrator unmounts them, preserving active sessions. The tasks unit shares the
host mount namespace; adding mount-isolating systemd options breaks this mode.

Home-prefix ancestors must be root-owned real directories without group/other
write access. New homes are mode 0700 with the account UID/GID. Trusted skeleton
copying supports directories, files and preserved symlinks, with limits of 32 levels,
10000 entries and 64 MiB. Existing homes are not recursively copied or chowned.
SELinux labeling uses restorecon before handing new content to the account;
existing homes receive only a root-directory relabel. Configure file contexts for
nonstandard prefixes. Enforcing-SELinux behavior requires host validation beyond
the container suite.
