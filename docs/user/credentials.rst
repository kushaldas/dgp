Manage your credentials
=======================

Keep more than one suitable interactive credential enrolled so losing one device
does not remove every sign-in option. Your account policy may require passkeys or
specific attested authenticator models.

Credential families
-------------------

.. list-table::
   :header-rows: 1
   :widths: 28 42 30

   * - Credential
     - Use
     - Key restriction
   * - Passkey
     - Browser WebAuthn sign-in and reauthentication
     - Bound to the directory relying-party origin
   * - Attested passkey
     - Passkey with approved manufacturer and model evidence
     - Current trust is checked on use
   * - Password and TOTP
     - Interactive login with password plus authenticator
     - Second factor is verified first
   * - Recovery code
     - One-use replacement for the TOTP proof
     - Still requires the password
   * - Unix password
     - Linux host login and LDAP password bind
     - Separate from portal credentials
   * - Application password
     - A registered application's LDAP subtree
     - Cannot log into HTTP or Unix
   * - RADIUS secret
     - Network authentication
     - Does not authenticate to other protocols
   * - SSH public key
     - Hosts fetching your authorized keys
     - Host account policy still applies
   * - Client certificate
     - Verified HTTP mTLS or EAP-TLS key mapping
     - HTTP access is read-only

Stage, review and commit
------------------------

Open **Credentials** after enabling changes, or redeem a reset invitation at
``/ui/reset``. Add a labeled passkey through the browser ceremony, or enter a
password and verify a newly generated authenticator secret. Save the recovery
codes shown at successful MFA enrollment in a private place; DGP does not display
their plaintext again.

You can rename existing credentials, replace an MFA password while retaining its
authenticator, rotate or revoke recovery codes, and remove credentials. SSH and
Unix-password changes can participate in the same edit. Review pending changes,
then commit or cancel. Commit must leave at least one credential that satisfies
current account policy. Policy changes between staging and commit are rechecked.

Renaming and recovery-code rotation preserve interactive sessions. Removing a
credential or changing its password revokes sessions bound to it. A device
invitation permits additions only, so its editing controls are narrower.

Password checks
---------------

Password setters always apply a length floor, account-aware strength estimation
and the breach list. Checks cannot be disabled. Password/TOTP has a minimum floor
of 10 characters; a separate single-factor machine password has a floor of 15.
Group policy can raise these values. The maximum is 128 characters.

Authentication attempts use replica-shared one-minute limits for the whole
directory, each network peer and each peer/account pair. Browser login, Unix
password authentication and LDAP password bind share those limits. A rejected
request returns ``Retry-After: 60`` where the protocol supports HTTP headers.
Failed proofs impose only a fixed two-second credential delay; they do not build
up to a long account lock.

The portal provides private live feedback while you type. Feedback does not stage
or save the password and does not replace validation at commit. A strong-looking
password can still fail if it includes account information, appears in the breach
list or no longer meets current policy. There are no scheduled password-rotation
rules or mandatory symbol/uppercase composition rules.

Application passwords
---------------------

An administrator first registers the LDAP application and its eligible group.
From the credentials page generate a device-labeled password for an eligible
application, copy it once into that device and revoke it when the device is lost
or retired. Each person may have at most 64 active application passwords.

The application's LDAP bind DN includes ``app=APPLICATION``. This password cannot
be reused for another application, the web portal or Unix/PAM. Losing application
membership invalidates access even if the device still holds its password.

Network and host credentials
----------------------------

Enable POSIX identity before setting a Unix password. Your administrator controls
host login groups separately from password validity. SSH keys must be complete
supported OpenSSH public keys, without authorized_keys options or private-key
material. Uploaded comments are removed.

You may generate, inspect and remove your own RADIUS secret through the portal
or CLI. A network administrator can reset somebody else's secret but cannot read
its new value through that reset operation. Changing the secret affects subsequent
network authentication; DGP does not disconnect an already established NAS session.

Interactive CLI editor
----------------------

Use::

    dgpctl person credential status alice
    dgpctl person credential update alice

The editor accepts ``status``, ``label``, ``password``, ``recovery``,
``revoke-recovery``, ``remove``, ``mfa``, ``strength``, ``unix-password``,
``remove-unix-password``, ``ssh``, ``remove-ssh``, ``commit`` and ``cancel``.
Passwords and codes are prompted privately. Commit requires ``yes``; EOF or
interruption cancels the edit. Browser passkey ceremonies remain in the portal.
Redeem an invitation privately with ``dgpctl self use-reset-token``.

Migrated primary passwords
--------------------------

An administrator or authoritative source may enroll a migration-only primary
password. Its sign-in asks for the password directly, but it does not count as
MFA and cannot satisfy an MFA/passkey policy. A background hash upgrade does not
change that assurance. Enroll a passkey or password/TOTP credential when required
by policy. The staged editor permits label changes, removal and a strong password
replacement; replacements require at least 15 characters and all normal checks.
Recovery codes are available only for MFA credentials.

External credentials
--------------------

An account administrator can enroll an external OpenID Provider subject for your
existing account. Select that credential at sign-in to continue in the browser.
External authentication satisfies only the ``any`` credential policy. It does not
inherit remote administrator roles or MFA claims. Rename or remove it through
ordinary credential editing; changing its provider or subject requires new
enrollment. See :doc:`../integrations/oidc` for setup and session behavior.
