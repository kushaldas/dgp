Mail delivery, recovery and signup
==================================

Mail delivery is a separate worker consuming an encrypted transactional queue.
The server never needs SMTP credentials. Public recovery and signup are disabled
until explicitly enabled with outgoing mail.

Configure the server
--------------------

As an elevated domain administrator::

    dgpctl system mail show
    dgpctl system mail configure --enabled --recovery --signup

The configure command replaces the three switches; omitted switches use the
command's defaults. Review them together so an unrelated change does not disable
a workflow unexpectedly. The API is ``GET/PUT /api/v1/system/mail`` with
``enabled``, ``allow_account_recovery``, ``allow_signup`` and current ``revision``.

Provision a dedicated service account in ``idm_message_senders`` and issue a
read-write API token as its live owner. Do not use a generated HTTP password or a
person session for the delivery loop.

Worker configuration
--------------------

``deploy/mail-sender.example.toml`` is the complete starting point::

    uri = "https://identity.example.com"
    ca_path = "/etc/dgp/ca.pem"
    token_path = "/run/secrets/api-token"
    instance_display_name = "Example Identity"
    mail_from_address = "identity@example.com"
    mail_reply_to_address = "identity-desk@example.com"
    mail_relay = "smtps://smtp.example.com"
    mail_username = "identity@example.com"
    mail_password_path = "/run/secrets/smtp-password"
    poll_seconds = 5
    mail_connect_timeout_seconds = 15

Optional ``smtp_ca_path`` selects the SMTP CA. ``smtps://`` establishes verified
TLS before SMTP. ``smtp://`` requires verified STARTTLS before credentials or
message content, with no plaintext fallback. The provided systemd service uses
``CREDENTIALS_DIRECTORY`` paths; substitute mounted paths for a container.

Build the isolated worker with::

    docker build -f deploy/mail-sender.Dockerfile -t dgp-mail-sender:dev .

Run ``dgp-mail-sender CONFIG_FILE`` with read-only configuration, a private token
and private SMTP password. See the supplied Dockerfile/service for the packaged
entrypoint and installation layout.

Queue behavior
--------------

The sender claims one message for a five-minute lease. Acknowledgement or retry
requires that lease, the same claiming token, current role membership and an
unexpired lease. Administrative changes invalidate outstanding leases. A worker
crash leaves the message available after lease expiry.

Delivery is at least once, with a stable SMTP Message-ID across retries. Failed
delivery uses exponential delays capped at one hour. Retention is one week;
worker polling removes expired messages. Plan for duplicate delivery at the mail
consumer rather than assuming an exactly-once SMTP transaction.

Queue administrators in ``idm_message_admins`` inspect metadata and control retries::

    dgpctl system message-queue list
    dgpctl system message-queue get MESSAGE_UUID
    dgpctl system message-queue resend MESSAGE_UUID
    dgpctl system message-queue mark-as-sent MESSAGE_UUID
    dgpctl system message-queue send-test-message alice

Metadata omits message bodies and embedded enrollment capabilities. Sender claims
necessarily contain the delivery content and should be handled as private data.

Recovery and signup contracts
-----------------------------

Recovery and signup return an indistinguishable 202 response for missing, taken
or ineligible accounts/mailboxes and take at least 500 ms. Limits use the actual
network peer and mailbox, not forwarded headers. Shared ambiguous mailboxes are
not eligible for recovery.

Signup verifies mailbox ownership before creating the person, then provides a
single-use credential enrollment capability. It does not create an authenticated
session. Removing a recovery delivery address invalidates the linked capability.
Test a complete delivery/enrollment flow before enabling these forms for users.
