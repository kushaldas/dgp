Roles and account policy
========================

Two administration silos
------------------------

``system_admins`` governs the platform and integrations; ``idm_admins`` governs
people and groups. Their protected emergency accounts are ``admin`` and
``idm_admin`` respectively. Neither silo automatically grants unrestricted control
of the other. Assign narrow built-in roles to named daily accounts and enroll
emergency credentials without using them for routine work.

The silo boundary is enforced on accounts and groups. Each silo administers
itself, and only itself:

* Resetting, importing, editing, expiring or recycling another account that is a
  member of ``system_admins`` or ``idm_admins`` requires the caller to be a
  member of every silo the account belongs to. For example,
  ``idm_people_admins`` alone cannot reset ``admin``.
* A silo member may issue credential resets for other members of the same silo
  without any people-administration role, so ``admin`` can recover another
  platform administrator after bootstrap is retired.
* Membership, metadata, manager and policy of ``system_admins``, ``idm_admins``,
  or a group nested inside either can be changed by members of that silo, and by
  no one else. No further capability is needed.

Bootstrap provisioning is exempt until retired. An account in both silos can be
administered only by someone in both.

Roles require current membership. Interactive writes also require a live write
window. Service tokens are additionally bounded by their issued role ceiling.
Entry ownership and source-yield rules can further restrict a role's operation.
Custom access profiles grant selected auxiliary attribute permissions; see
:doc:`custom-schema`. Built-in identity, credential and integration operations keep
their dedicated capability groups.

Common capabilities
-------------------

.. list-table::
   :header-rows: 1
   :widths: 45 55

   * - Group
     - Capability
   * - ``idm_people_admins``
     - Manage people and protected credential resets.
   * - ``idm_people_on_boarding``
     - Create people and issue permitted onboarding invitations.
   * - ``idm_service_desk``
     - Supported recovery and soft-lock operations for non-high-privilege people.
   * - ``idm_people_pii_read``
     - Read protected personal attributes.
   * - ``idm_people_self_name_write`` / ``idm_people_self_mail_write``
     - Permit the corresponding self-service profile change.
   * - ``idm_group_admins``
     - Manage groups.
   * - ``idm_access_control_admins``
     - Protected delegation/manager changes and custom auxiliary access profiles.
   * - ``idm_schema_admins``
     - Define typed auxiliary attributes/classes; grants no value access.
   * - ``idm_account_policy_admins``
     - Manage group policy contributions.
   * - ``idm_service_account_admins``
     - Manage service-account records.
   * - ``domain_admins``
     - Domain settings and supported domain operations.
   * - ``idm_oauth2_admins`` / ``idm_application_admins``
     - Manage OIDC clients / scoped LDAP password applications.
   * - ``idm_oauth2_client_admins`` / ``idm_oauth2_account_admins``
     - Configure inbound provider trust / enroll external account subjects.
   * - ``idm_unix_admins``
     - Manage POSIX identities and legacy machine-password imports.
   * - ``idm_unix_authentication_read``
     - Host integration reads when anonymous access is unavailable.
   * - ``idm_radius_service_admins`` / ``idm_radius_servers``
     - Network policy / restricted RADIUS integration reads.
   * - ``idm_client_certificate_admins``
     - Enroll and revoke client public-key mappings.
   * - ``idm_message_admins`` / ``idm_message_senders``
     - Queue metadata administration / dedicated message delivery.
   * - ``idm_ui_enable_experimental_features``
     - Show experimental admin UI; grants no operation permission.

Inspect built-in group descriptions through ``dgpctl group get NAME`` for the
installed catalog. ``idm_high_privilege`` and privileged ancestry protect recovery
and delegation paths; ordinary help-desk roles cannot reset those accounts.

An entry is also privileged if it, or a group it belongs to, manages a privileged
entry through ``entry_managed_by``, directly or through a chain of managed
entries. Members of a group that owns a privileged service can mint that
service's tokens, so the owner group and its members get the same protection:
changing the group needs ``idm_access_control_admins``, and help-desk roles cannot
reset its members. Enrolling a client certificate for a privileged account also
needs the authority to reset that account's credentials, in addition to
``idm_client_certificate_admins``.

``idm_account_policy_admins`` can change policy on ordinary groups. Changing the
policy of another privileged group also needs ``idm_access_control_admins``,
because a policy can lock out or weaken every member. Silo groups follow the silo
rule above.

How policies combine
--------------------

Each ordinary group contributes optional fields. The automatic people-policy
group supplies defaults. Effective policy composes all current ancestors:

.. list-table::
   :header-rows: 1

   * - Field
     - Default
     - Composition
   * - ``auth_expiry``
     - 86400 seconds
     - Lowest explicit lifetime
   * - ``privilege_expiry``
     - 600 seconds
     - Lowest explicit write window; maximum configurable value 3600
   * - ``password_minimum_length``
     - 10
     - Highest floor, also subject to credential-specific 10/15 minimum
   * - ``credential_type_minimum``
     - ``any``
     - Strongest of any, mfa, passkey, attested_passkey
   * - ``webauthn_attestation_ca_list``
     - Unrestricted ordinary passkeys
     - Intersection of explicit profile sets
   * - ``limit_search_max_results``
     - 1024
     - Lowest result ceiling
   * - ``limit_search_max_filter_test``
     - 2048
     - Lowest candidate-evaluation ceiling
   * - ``allow_primary_cred_fallback``
     - False
     - Explicit opt-in; any explicit false denies fallback

API-specific page and protocol bounds still apply even when policy permits a
larger total. Policy affects enrollment, commit, login, existing sessions and
protocol-specific decisions; changing a policy can invalidate a previously usable
session immediately.

Change policy with the CLI
--------------------------

Use the explicit policy contribution on a group::

    dgpctl group account-policy show engineering
    dgpctl group account-policy enable engineering
    dgpctl group account-policy auth-expiry engineering 3600
    dgpctl group account-policy credential-type-minimum engineering passkey
    dgpctl group account-policy password-minimum-length engineering 20
    dgpctl group account-policy reset-auth-expiry engineering

Each setter preserves other fields and uses the original revision. ``reset-FIELD``
removes that group's contribution rather than changing another group's setting.
``disable`` removes the explicit policy. Inspect effective policy with
``GET /api/v1/entries/{uuid}/policy`` before applying a change broadly.

Attestation policy
------------------

A profile list requires attestation for passkeys even when the independent minimum
strength is lower. An explicit empty list or unresolved intersection denies
passkeys. Resetting the field permits inherited ordinary-passkey behavior.
Password/TOTP may remain usable if it meets the independent minimum. Attested
credentials always need current approved trust, even without an explicit profile
restriction. See :doc:`credentials` for profile import and withdrawal.

Denied-name append/remove operations are atomic set changes under the normal
domain-administrator write authority. They do not modify intrinsic reserved names
or grant permission over existing accounts. See :doc:`../user/cli`.
