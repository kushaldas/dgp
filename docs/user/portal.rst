Using the account portal
========================

Sign in at ``https://YOUR-DIRECTORY/ui``. The portal uses a white interface and
shares the same permissions and APIs as the CLI. It does not have a separate
privileged backend.

Sign in and enable changes
--------------------------

Enter your account name and choose an enrolled credential if prompted. Passkeys
use the browser's authenticator ceremony. Password/authenticator login asks for a
TOTP or recovery code first, then the password. A failed proof imposes a short
two-second credential delay. Repeated ceremonies from the same network peer and
account are limited for one minute without extending the victim credential's delay.

After login the session is read-only. Use **Enable changes** before saving profile
or credential changes. DGP requires the same credential used for this session.
When the write window expires, the session returns to read-only while its normal
authentication lifetime continues. If your account, credential or policy changes,
you may need to sign in again.

Profile and sessions
--------------------

The profile shows your account information and permitted editing controls. Your
organization may allow self-service login-name or email updates through specific
groups. The server enforces those rights even if a browser request is crafted by
hand. Updates use the originally displayed revision; reload after a conflict and
reapply the intended change.

Inspect active sessions and revoke sessions you no longer recognize or need.
Signing out ends the current session. Removing a credential invalidates all
sessions created with it. Password replacement also revokes sessions bound to
that password/authenticator credential.

Applications
------------

The applications view lists launch links currently authorized by your groups.
An application may ask you to approve its scopes on a consent page. Check its
identity and requested access before approving. If the page says the application
is not registered in this directory, a federation authority admitted it: the name
shown is the one it gave for itself, so check its address carefully. Declining returns an access-denied
result to the application. Application membership and directory-session validity
continue to govern tokens after consent.

Credentials and another device
------------------------------

The credentials view stages enrollments, removals and supported edits until you
choose **Commit**. See :doc:`credentials` for the different credential families.
Unsaved changes are not active.

To enroll another device, first enable changes, then create a device invitation.
Open its private link or scan its locally generated QR code on the new device.
The invitation lasts at most 15 minutes and is bound to the issuing session.
Issuing another invitation replaces the prior outstanding one.

A device invitation can only add credentials. It cannot inspect or remove existing
credentials, change SSH keys, or change the machine password. Signing out or
revoking the issuing session invalidates it. The QR image is generated locally;
no external QR service receives the capability.

Source-managed accounts
-----------------------

If another directory owns your credentials, the portal displays its configured
HTTPS credential-management link. Only yielded credential families are editable
locally. A control being unavailable can therefore reflect source ownership even
when your session has a write window.

Recovery and signup
-------------------

Recovery and public signup appear only after an administrator enables outgoing
mail and the corresponding workflow. Submit your email address to request recovery.
The form responds positively whether or not an eligible account exists, so it
cannot be used to enumerate people. A recovery address must belong unambiguously
to the account.

Signup verifies the mailbox before creating a person. The verification link leads
to credential enrollment; it does not sign you in automatically. Capability-bearing
links use URL fragments and the portal removes them from browser history after
reading them. Do not forward enrollment or recovery links.

Verify another person's account
-------------------------------

Use **Verify identity** while you and the other person are already signed in.
Select the other account, exchange the displayed verification UUID and first code
through your existing conversation, and compare the authoritative account names
and UUIDs. The other person accepts and supplies a return code, which the initiator
confirms.

Both original sessions must remain valid. Codes expire after five minutes and
permit only five incorrect attempts in total. Confirmation proves control of
those accounts; it neither grants a password reset nor authorizes a support action.

Experimental administration
---------------------------

Members of ``idm_ui_enable_experimental_features`` can open ``/ui/admin``. This
visibility flag grants no directory permissions. People, group and OAuth forms
require the same roles and write window as their API equivalents. Advanced policy,
membership and integration operations remain in the CLI/API.

Authorize an application on another device
------------------------------------------

An application on a TV, terminal or other device may show a verification URL and
a short code. Open that URL and sign in. Check the displayed account, enter the
code, and choose **Review request**. Confirm that the code, application and
requested access match the sign-in you started, then approve or deny the request.
A link containing a code still requires your explicit review and approval.

Return to the initiating device after approval. Requests expire after five
minutes. Start again if the request has expired or the application's configuration
has changed. This grants application access using your current account session;
it does not enroll a new passkey or change your account's credentials. See
:doc:`../integrations/oidc` for administrator setup.
