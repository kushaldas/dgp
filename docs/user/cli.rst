Command-line client
===================

The ``client/`` package supplies ``dgpctl`` and the integration worker commands.
It requires Python 3.12 or later, including stable Python 3.15. Linux packages
use the distribution's system Python; see :doc:`../development/packages`.
For a managed client environment, install with uv::

    uv tool install ./client

Run repository builds and tests in containers as described in
:doc:`../development/testing`; this installation command is for the operator's
chosen client environment.

Configure a trusted instance
----------------------------

The CLI reads ``/etc/dgp/client.toml`` and then
``~/.config/dgp/client.toml`` (under ``XDG_CONFIG_HOME`` when set). A simple file is::

    uri = "https://identity.example.com"
    ca_path = "/etc/dgp/ca.pem"

    [lab]
    uri = "https://localhost:8443"
    ca_path = "/home/alice/dgp-local-ca.crt"

Select a named table with ``--instance lab``. ``DGP_SYSTEM_CONFIG`` and
``DGP_CLIENT_CONFIG`` override the configuration file paths. The selected
instance overlays common settings; explicit options/environment override them.
TLS certificate and hostname verification are mandatory, and redirects are not
followed by the API client.

.. list-table::
   :header-rows: 1

   * - Option
     - Environment equivalent
     - Meaning
   * - ``-H``, ``--url``
     - ``DGP_URL``
     - Exact HTTPS origin
   * - ``-C``, ``--ca``
     - ``DGP_CA``
     - Trusted CA file
   * - ``-D``, ``--name``
     - ``DGP_NAME``
     - Named session selector
   * - ``-I``, ``--instance``
     - ``DGP_INSTANCE``
     - Configuration table and session namespace
   * - ``-o``, ``--output``
     - ``DGP_OUTPUT``
     - ``text`` or ``json``
   * - ``--debug``
     - None
     - Request metadata without credentials

Session lifecycle
-----------------

Use::

    dgpctl login --name alice
    dgpctl self whoami
    dgpctl reauth
    dgpctl session list
    dgpctl logout
    dgpctl session cleanup

Interactive CLI authentication supports password/TOTP and recovery codes. Passkey
ceremonies require the browser portal. Select an enrolled credential when prompted;
reauthentication must use the original session credential.

Sessions are isolated by exact origin and selected instance. The cache defaults
to ``$XDG_STATE_HOME/dgp`` or ``~/.local/state/dgp``; ``DGP_SESSION_DIR`` overrides
it. Token files must be mode 0600 and are replaced atomically. Do not copy a cache
to a shared location. ``DGP_API_TOKEN`` selects a service or bootstrap bearer for
automation and does not create an interactive session.

Explicit anonymous reads
------------------------

``--name anonymous`` deliberately selects the public reader::

    dgpctl --name anonymous self whoami
    dgpctl --name anonymous person list
    dgpctl --name anonymous group get linux_users

It never inherits a cached token or ``DGP_API_TOKEN`` and does not create a session
store. Supported reads return only the public projection. Mutations and private
commands fail locally. A failed named authentication never falls back to anonymous
access. Anonymous availability depends on the public account's current validity.

Directory work
--------------

Common commands include::

    dgpctl person list -o json
    dgpctl person search ali
    dgpctl person get alice
    dgpctl person create alice 'Alice Example'
    dgpctl person update alice --displayname 'Alice E.'
    dgpctl person update alice --mail alice@example.com --mail a@example.net
    dgpctl person validity expire-at alice now
    dgpctl person validity expire-at alice clear
    dgpctl group create linux_users 'Linux host access'
    dgpctl group add-members linux_users alice
    dgpctl group list-members linux_users
    dgpctl graph mermaid

Writes require current role authority and a write window. Names resolve to UUIDs
before mutation. Structured update commands send partial PATCH requests, preserving
omitted and unreadable fields. Setters use the revision they read or an explicitly
supplied ``--revision``; conflicts are never silently retried.

Credential, policy, integration and maintenance commands are documented in their
respective chapters. Use ``dgpctl COMMAND --help`` for the installed syntax. The
feature specifications sometimes show future commands; they are not the CLI
reference for the running implementation.

Raw requests and schema
-----------------------

Inspect supported request shapes or download OpenAPI::

    dgpctl schema class list
    dgpctl schema class get person
    dgpctl schema attribute search mail
    dgpctl system api download-schema
    dgpctl raw GET /api/v1/auth/session
    dgpctl raw PATCH '/api/v1/persons/UUID?revision=3' --data-file changes.json

``--data-file -`` reads JSON from stdin. Raw mode supports GET, POST, PUT, PATCH
and DELETE but grants no additional authority. Attribute search matches a case-insensitive prefix. Schema inspection is read-only;
custom schema mutation is not implemented. Avoid placing secret JSON in shell
arguments; use a private file or stdin where the interface supports it.

OAuth registration tester
-------------------------

``dgp-oidc-test --config FILE`` runs a single browser authorization-code/PKCE
sign-in and validates the resulting identity. It is packaged with the server
image; ``docker run ... dgp:dev oidc-test --config FILE`` needs no database or
server state key. See :doc:`../integrations/oidc` for TLS, registration and
configuration requirements and the JSON output contract.

Session and integration operations
----------------------------------

Inspect and revoke server sessions separately from the local CLI cache::

   dgpctl person session status demo_user
   dgpctl person session destroy demo_user SESSION_UUID
   dgpctl person credential softlock-reset demo_user

Session destruction and soft-lock reset require current write authority for the
account. Revocation affects the next use of that bearer. Credential management
also accepts ``person credential create-reset-token``, ``send-reset-token`` and
``use-reset-token``. The latter prompts privately; never put the invitation in
shell arguments. ``person credential update`` without an account selects the
current authenticated person.

The nested service-token spelling uses the same ownership and issuance limits as
the existing ``token-*`` commands::

   dgpctl service-account api-token status mail-sender
   dgpctl service-account api-token generate mail-sender 'mail worker' --readwrite
   dgpctl service-account api-token destroy mail-sender TOKEN_UUID

A token is printed once by generation. Ordinary service tokens remain read-only
unless ``--readwrite`` is supplied, and bootstrap cannot mint them.

Use ``schema attribute list`` to inspect all published attributes. The optional
classes in ``graph mermaid group person`` or ``graph graphviz group`` restrict
both emitted nodes and edges. Accepted classes are ``group``, ``person`` and
``service-account``; omitting classes includes all visible entries. A group can
be created without a description, and ``group set-mail GROUP ADDRESS...`` replaces
its mail array (no addresses clears it) using the observed entry revision.

Feature and denied-name changes
-------------------------------

Domain administrators can inspect and change supported feature toggles::

   dgpctl system feature list
   dgpctl system feature enable account_signup_feature
   dgpctl system feature disable account_recovery_feature
   dgpctl system feature enable hmac_name_feature

Each change preserves unrelated domain/mail settings and uses the observed
revision. Signup and recovery still require outgoing mail to be enabled first.
``system domain set-allow-account-recovery true|false`` is an equivalent spelling.
Feature flags do not replace experimental-UI group membership.

Use explicit set deltas for concurrent denied-name administration::

   dgpctl system denied-names show
   dgpctl system denied-names append support temporary
   dgpctl system denied-names remove temporary

Append/remove are atomic and idempotent, fold ASCII case and preserve unrelated
names. The final set may contain at most 4096 names. ``set`` remains an explicit
whole-list replacement; ``show`` and ``list`` are equivalent. Intrinsic reserved
names cannot be made usable by removing them from the configurable list.

The domain spellings ``set-ldap-basedn``, ``set-ldap-allow-unix-password-bind`` and
``set-ldap-queryable-attrs`` use the same revision-checked writer as ``system ldap``.
For public OAuth clients, ``disable-localhost-redirects`` restores HTTPS-only
registration after any HTTP loopback redirects have been removed.
``DGP_DEBUG=true`` enables the same credential-omitting diagnostics as ``--debug``.

Inbound federation
------------------

``system federation list|get|create|update|delete`` manages explicit inbound trust.
Creation and replacement read complete JSON configuration files; private
``--secret-file`` input keeps secrets out of command arguments. Updates require
``--revision`` and optionally ``--rediscover``.

``person credential enroll-federated ENTRY PROVIDER LABEL`` binds an existing
person to an exact external subject, prompted privately or supplied through an
owner-only ``--subject-file``. ``PROVIDER`` accepts its name or UUID. Browser
federation is documented in :doc:`../integrations/oidc`.

Custom directory schema
-----------------------

``schema attribute`` and ``schema class`` accept ``create``, ``update`` and
``delete`` for namespaced auxiliary definitions. Create/update read JSON files;
update/delete require the previously observed ``--revision``.
``system access-control`` provides the corresponding profile commands.

``person|group|service-account extensions show ENTRY`` reads the caller's permitted
fields. ``extensions patch ENTRY FILE --revision N`` changes supplied fields and
optional class assignments using the separate extension revision. The patch file
omits revision; null removes a value and omitted keys are preserved. Full examples
and permission rules are in :doc:`../admin/custom-schema`.
