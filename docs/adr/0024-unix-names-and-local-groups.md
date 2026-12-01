# ADR 0024: Host presentation and explicit local-group membership

Status: accepted.

Keep cached directory identities canonical and apply Unix account/group name
presentation at the host boundary. Only SPNs for the configured directory origin
normalize to its bare account names. UUID home paths stay independent of these
presentation choices. All Unix lookup, authentication and SSH consumers use the
same normalization rule.

Local passwd/group files remain authoritative for conflicting names and numbers.
Cache their parsed records until inode, size or modification time changes.
Explicit administrator mappings extend a local group's membership from POSIX
directory groups without changing local files or IDs. Source group selectors
may be names, SPNs or UUIDs. Supplementary groups and group enumeration agree;
remote refresh and offline ceilings retain their existing meaning. Lookup errors
never erase original local memberships.

Keep canonical directory login groups separate from mapped OS groups. A local
role graft must not create permission to authenticate to the host. Likewise,
remote membership must not attach to an unrelated local account through a name
or numeric-ID collision.

Container tests cover actual glibc getent/id, local membership preservation,
revocation and file edits, SPN and offline authentication, stable home paths,
collision rejection, invalid configuration and direct SSH lookup. Existing real
PAM and SSH tests remain in the focused Unix regression run.
