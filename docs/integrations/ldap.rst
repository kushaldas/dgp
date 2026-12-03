Read-only LDAPS gateway
=======================

DGP exposes a TLS-only LDAP gateway over the same live directory and permissions.
It supports simple bind, searches, compare and Who Am I; it does not accept LDAP
writes, StartTLS, SASL or paged-search controls.

Enable and discover the base
----------------------------

Set ``DGP_LDAP_BIND`` to a listener address. Compose enables port 3636 and publishes
it on localhost using ``DGP_LDAP_PORT``. The gateway uses the HTTP certificate/key;
restart after replacing its TLS material. Trust the CA and verify the hostname.

Inspect and configure the base as a domain administrator::

    dgpctl system ldap show
    dgpctl system ldap set-basedn dc=example,dc=com
    dgpctl system ldap set-allow-password-bind true
    dgpctl system ldap set-queryable-attrs 64

A null base derives from the configured origin. An explicit base uses supported
alphanumeric ``dc``, ``ou`` or ``o`` components. Base changes require restart;
password-bind enablement and the requested-attribute bound apply immediately.
For an instance whose origin host is ``app``, a verified query is::

    LDAPTLS_CACERT=ca.crt ldapsearch -H ldaps://app:3636 -x -b dc=app '(class=account)' '+'

Bind choices
------------

Anonymous bind follows the public-reader validity policy. A normal service API
token binds using DN ``token`` (or empty DN with the nonempty token as password).
Token authority retains current roles, issuance ceiling and revocation. A failed
rebind discards previously authenticated authority.

Person/service machine-password binds use an enabled POSIX account and its
separate Unix password. Literal canonical names, UUIDs, SPNs and corresponding
RDN forms are accepted. Password binds receive only public directory attributes,
even if that account has administrative groups. The optional primary-password
fallback requires explicit account policy and applies only when no Unix password
exists; it is not an implicit reuse of portal credentials.

Application passwords use the application subtree described below. Generated
service HTTP passwords do not bind to LDAP. Already-bound connections recheck
current account validity and credential generation on every operation; revocation
and password changes cannot leave a permanently authorized connection.

Attributes and filtering
------------------------

``*`` selects native attributes; ``+`` additionally includes mappings such as
``cn``, ``uid``, ``objectclass``, ``entryuuid`` and ``sshpublickey``.
``memberof`` includes flattened nested membership, while group ``member`` values
are DNs. ``pwdChangedTime`` prefers the separate Unix password, then a primary
credential only when fallback is enabled.

Mail and legal-name visibility follows HTTP role checks for values, filters and
compare. A filter cannot infer hidden data merely because the returned entry is
redacted. Supported filters include Boolean, equality, substring, presence and
ordering operations. Approximate/unsupported extensible rules evaluate as
undefined instead of guessing semantics.

Bounds include 32 KiB request BER, depth 24 and 64 concurrent TLS clients, with at
most eight live connections from one source address (an IPv6 /64 counts as one
source). The first LDAP message must
arrive within five seconds. Anonymous connections have a 30-second idle timeout;
successfully bound connections retain the 120-second timeout. Searches have ten
seconds, projected results 4 MiB and filter evaluation a hard ceiling of 8192.
Each entry built for filter evaluation also counts as one filter test, and at
most eight searches or compares use the database at once. Equality on
``uid``/``name``, ``cn``/``displayname``, ``entryuuid``/``uuid`` and
``objectclass``, ASCII substrings on ``uid``/``name``, and presence of POSIX
attributes narrow candidate entries in SQL before entries are built. Anonymous
binds are further capped at 100 results and 512 filter tests; use a service
token for larger reads.
Account policy may lower limits. Requested attributes are configurable from 1 to
256, default 64. Oversized group membership fails explicitly instead of returning
a silently incomplete authorization list.

Application-scoped passwords
----------------------------

An application administrator registers a name and allow group::

    dgpctl system application create mail 'Office Mail' mail_users
    dgpctl system application list

Eligible named people generate device credentials::

    dgpctl self application-password generate mail 'Laptop mail'
    dgpctl self application-password list
    dgpctl self application-password revoke PASSWORD_UUID

Bind under ``name=alice,app=mail,BASE`` with base ``app=mail,BASE``. POSIX enrollment
is not required. The password cannot authenticate to another application's
subtree, HTTP or Unix/PAM. Changing an application's allow group revokes its
passwords; deleting the registration also revokes them and retains its name.
Current membership is checked on use, and users may revoke their old device
passwords after losing application membership.
