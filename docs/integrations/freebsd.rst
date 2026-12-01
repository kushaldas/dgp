FreeBSD host integration
========================

The native FreeBSD adapter uses nsswitch's module registration ABI, OpenPAM,
kernel ``getpeereid`` socket credentials and rc.d supervision. It shares the
verified HTTPS client, encrypted offline cache and authorization rules described
in :doc:`unix`. The acceptance target is FreeBSD 15.1 on amd64 with stable
Python 3.15.2. Other BSDs and macOS have different interfaces and are not covered
by this adapter.

Install and configure
---------------------

Install a stable Python 3.15 environment, uv, json-c and a native C compiler.
A package repository can lag the supported Python release; the container test
bootstrap shows a checksum-pinned source build when needed. Install the client
under a root-controlled prefix::

    uv venv --python 3.15 /usr/local/libexec/dgp
    uv pip install --python /usr/local/libexec/dgp/bin/python './client[unix]'
    make -C unix -f Makefile.freebsd install
    install -m 0555 unix/rc.d/dgp_unixd unix/rc.d/dgp_unixd_tasks /usr/local/etc/rc.d/

The build installs ``nss_dgp.so.1`` and ``pam_dgp.so`` in ``/usr/local/lib``.
Unlike Linux's ``libnss_dgp.so.2``, FreeBSD discovers a native registration table.
Use ``unix/freebsd.example.toml`` as ``/usr/local/etc/dgp/unixd.toml`` and set
origin, CA and allowed POSIX login groups. Runtime sockets are below
``/var/run/dgp``; cache and home-task state live below ``/var/db``.

The example selects software-encrypted cache keys explicitly. TPM support is
validated on Linux; the FreeBSD acceptance suite does not establish a native
FreeBSD TPM backend. Its skeleton path is ``/usr/share/skel``. Home prefixes and
all ancestors must be real root-owned directories without group/other write
permission. If ``/home`` is a symlink on an existing installation, configure its
real target instead.

Enable both services::

    sysrc dgp_unixd_tasks_enable=YES
    sysrc dgp_unixd_enable=YES
    service dgp_unixd_tasks start
    service dgp_unixd start
    /usr/local/libexec/dgp/bin/dgp-unixd --config /usr/local/etc/dgp/unixd.toml status

The rc.d scripts supervise the entrypoints with ``daemon`` and retain the host
mount namespace. Each script permits an explicit ``*_config`` and ``*_executable``
rc.conf setting. Logs are ``/var/log/dgp_unixd.log`` and
``/var/log/dgp_unixd_tasks.log``. Standard service stop/restart commands control
the supervisor and its child.

NSS and local identity policy
-----------------------------

Configure::

    passwd: dgp files
    group: dgp files

Keep the native local passwd backend. The daemon's cached ``/etc/passwd`` view
has no FreeBSD login-class, password-change or account-expiry fields. For a local
identity the adapter therefore lets ``files`` supply the complete native record.
It also skips local records during DGP passwd enumeration. Directory identities
receive their synthetic passwd record and DGP's live PAM account authorization.
Local name/number precedence and explicit overrides follow the common Unix policy.

Supplementary group lookup uses FreeBSD's ``getgroupmembership`` callback and
supports caller-buffer sizing/retries. Local group grafts are evaluated by the
same daemon as Linux clients. Name and numeric lookups use caller-owned buffers;
the module never returns pointers into a freed JSON response.

OpenPAM service stack
---------------------

``unix/pam/freebsd-service`` is a service-specific integration example::

    auth sufficient /usr/local/lib/pam_dgp.so
    auth required pam_unix.so try_first_pass
    account required /usr/local/lib/pam_dgp.so local_fallback
    account required pam_unix.so
    session required /usr/local/lib/pam_dgp.so
    session required pam_permit.so
    password required pam_unix.so

Preserve any site-specific restrictions when integrating a real login service.
OpenPAM does not use Linux's extended control expressions. The required DGP
account check must remain required: a directory denial cannot be turned into
success by a later local module. ``local_fallback`` ignores that gate only for a
local identity, then ``pam_unix`` enforces its native account expiry. With unixd
unavailable, fallback recognizes only names actually present in ``/etc/passwd``.
A successful local fallback does not authorize privileged directory home tasks.
The PAM password stack changes local passwords; use DGP's own Unix-password
workflow to change a directory machine password.

Homes and nullfs
----------------

Symlink aliases use the common stable UUID home layout. ``home_strategy = "bind"``
uses native ``mount_nullfs`` on FreeBSD. Backing and visible parents are validated
as root-controlled, final paths must match their opened directory descriptors,
and conflicting symlinks or nonempty targets are refused. Repeated sessions
recognize an existing matching nullfs mount. Old mounts after rename remain for
an administrator to unmount after active sessions finish.

FreeBSD has no Linux ``renameat2(RENAME_NOREPLACE)`` operation. Home publication
first reserves the final name with atomic mkdir, then renames the private staging
directory onto that root-owned empty reservation. An unprivileged user cannot
replace the reservation in the trusted parent. A failed publication leaves a
root-owned reservation and denies the session until an administrator resolves it.
Existing homes are never recursively rewritten as root.

Native container acceptance
---------------------------

Run from the repository root on an amd64 Linux Docker host exposing ``/dev/kvm``::

    sh scripts/test-freebsd.sh

The runner boots an official checksum-pinned FreeBSD image under QEMU/KVM inside
a container. It publishes no VM ports on the host. A private generated SSH key
administers only the test guest. The directory runs in a separate Compose project
with PostgreSQL 18 and verified HTTPS. Every run uses a fresh guest overlay;
``dgp-freebsd-cache`` retains the downloaded image and prepared build environment.
The first run also builds stable Python 3.15.2 if necessary.

Acceptance exercises real libc NSS, supplementary groups, OpenPAM directory and
local passwords, local expiry, live membership denial, bounded offline login,
local collisions, nonroot peer rejection, symlink homes, real nullfs mounts and
rc.d startup/restart/stop. The regular ``sh scripts/test.sh`` separately covers
Linux clients and the server suite. No host NSS/PAM databases, homes or account
files are modified by either test script.

Interface references
--------------------

The adapter follows FreeBSD's `nsswitch declarations
<https://github.com/freebsd/freebsd-src/blob/releng/15.1/include/nsswitch.h>`_,
`passwd structure
<https://github.com/freebsd/freebsd-src/blob/releng/15.1/include/pwd.h>`_ and
`supplementary group dispatch
<https://github.com/freebsd/freebsd-src/blob/releng/15.1/lib/libc/gen/getgrent.c>`_.
