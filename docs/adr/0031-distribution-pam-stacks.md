# ADR 0031: Native distribution acceptance and explicit local PAM fallback

Status: accepted.

A successful directory login must not erase the host's local-account behavior,
and a rejected directory account must not gain access through a later local PAM
module. Supply separate Debian/Ubuntu and Fedora/AlmaLinux service examples. Use
pam_localuser to select local account expiry checks; otherwise require the DGP
account decision to succeed. The existing session marker limits root home tasks
to directory-authorized sessions. Site-wide account/session policies belong in
the consuming service stack and must be preserved during integration.

Compile and load the native NSS/PAM modules on Ubuntu 24.04, Fedora 44 and
AlmaLinux 10, in addition to the Debian acceptance client. Each client installs
the actual Python package with its Unix extra in Python 3.15, using runtime
dependency constraints exported from the existing test lock. The test harness
runs real libc lookups and a small native PAM conversation driver, not a mock PAM
API. Credentials travel through stdin, never command arguments or assertion logs.

Tests exercise directory and local users, shadow expiry, allowed-group removal,
unknown accounts, encrypted offline-cache limits, stable UUID homes and colliding
names with directory-first NSS. Each container owns its account files and homes;
only the isolated server TLS credential volume is mounted. Runtime systemd boot,
SELinux enforcement and non-Linux native adapters are outside this Linux container
coverage. Existing real bind-mount and TPM tests retain their separate scopes.
