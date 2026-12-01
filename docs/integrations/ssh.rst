SSH public-key distribution
============================

DGP stores validated labeled public keys for people and service accounts. An
account may have at most 64 keys. Self-management, the relevant account
administrator or a service's live owner can change them with a write window.

Manage keys
-----------

Use::

    dgpctl person ssh add-publickey alice workstation ~/.ssh/id_ed25519.pub
    dgpctl person ssh list-publickeys alice
    dgpctl person ssh delete-publickey alice workstation

The same commands exist under ``service-account``. Keys must be supported complete
OpenSSH public keys, without authorized_keys options, private material or multiple
lines. Stored public keys omit comments and include a SHA-256 fingerprint. Staged
SSH edits can be committed atomically with other person credential changes.

Configure a host
----------------

Install the Unix client and authorize the host login groups as described in
:doc:`unix`. An early root-owned sshd drop-in can contain::

    PubkeyAuthentication yes
    UsePAM yes
    AuthorizedKeysCommand /usr/local/bin/dgp-authorized-keys %u
    AuthorizedKeysCommandUser nobody

The cached helper requires a valid POSIX identity and an allowed directory login
group. PAM account authorization still applies; possessing a stored key is not
itself a host-login entitlement.

For a direct verified HTTPS lookup::

    dgp-authorized-keys --direct alice

Direct mode has no offline cache and fetches only a currently valid account's
keys. It can distribute keys even without POSIX identity; the host must still
resolve/authorize the account appropriately. If anonymous reads are disabled,
configure a suitable service token with ``idm_unix_authentication_read``.

Revocation behavior
-------------------

Deleting a key affects the next online fetch. Cached hosts retain their configured
refresh and original offline deadlines; disconnected machines cannot receive
instant remote revocation. Expired/deleted accounts stop publishing keys through
the live API. Directory SSH attributes are also available through LDAP and
supported OIDC claims, subject to those integrations' own scopes and visibility.
