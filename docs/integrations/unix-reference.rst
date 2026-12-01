Unix daemon configuration reference
===================================

The shipped template is ``unix/unixd.example.toml``. Configuration and service
files are administrator-owned. Changing mappings or presentation requires daemon
restart; changing a cache backend requires an explicit complete cache reset.

Connection, sockets and cache
------------------------------

.. list-table::
   :header-rows: 1
   :widths: 37 63

   * - Setting
     - Meaning / example default
   * - ``uri``
     - Verified DGP HTTPS origin, required.
   * - ``ca_path``
     - PEM CA file for the DGP server.
   * - ``socket_path``
     - Local Unix socket, ``/run/dgp/unixd.sock`` in the template.
   * - ``cache_path``
     - Private cache directory, ``/var/lib/dgp-unixd``.
   * - ``cache_timeout``
     - Refresh interval; template 300 seconds.
   * - ``offline_timeout``
     - Maximum original proof age; template 86400 seconds, at most seven days.
   * - ``request_timeout``
     - Online request deadline; template 5 seconds.
   * - ``hsm_type``
     - ``tpm_if_possible``, ``tpm`` or ``soft``; existing backend is immutable.
   * - ``hsm_pin_path``
     - Optional private daemon-owned TPM authorization file.
   * - ``tpm_tcti_name``
     - Administrator-trusted TPM transport; normally ``device:/dev/tpmrm0``.
   * - ``tpm_helper_path``
     - Root-managed helper, normally ``/usr/local/libexec/dgp-tpm``.
   * - ``tasks_socket_path``
     - Root-only preparation socket, ``/run/dgp/unixd-tasks.sock``.
   * - ``tasks_state_path``
     - Private alias tracking state, ``/var/lib/dgp-unixd-tasks``.

Presentation and homes
----------------------

.. list-table::
   :header-rows: 1
   :widths: 37 63

   * - Setting
     - Meaning / example default
   * - ``uid_attr_map``
     - Account presentation: ``name`` or ``spn``.
   * - ``gid_attr_map``
     - Group presentation: ``name`` or ``spn`` independently.
   * - ``default_shell``
     - Fallback shell; template ``/bin/sh``.
   * - ``home_attr``
     - Backing-directory identity: ``uuid`` (stable), ``name`` or ``spn``.
   * - ``home_prefix``
     - Backing-home parent; template ``/home``.
   * - ``home_alias``
     - ``none``, ``name`` or ``spn``; template ``none``.
   * - ``home_strategy``
     - ``symlink`` or ``bind``; template ``symlink``.
   * - ``home_mount_prefix``
     - Visible bind-home parent when separate from backing prefix.
   * - ``use_etc_skel``
     - Copy a trusted skeleton for new homes; template true.
   * - ``skel_path``
     - Optional skeleton override; normally ``/etc/skel``.
   * - ``selinux``
     - Request policy labeling; automatically inactive without SELinux.

Provider rules
--------------

.. code-block:: toml

   [provider]
   pam_allowed_login_groups = ["linux_users"]
   service_account_token_path = "/etc/dgp/unixd-token"

   [[provider.map_group]]
   local = "libvirt"
   with = "virt-admins"

An empty allowed-group list denies login. The token file is needed when public
anonymous reads are unavailable; use a normal service token with the host reader
role. ``map_group`` changes supplementary local group membership, not the allowed
login policy. Consult :doc:`unix` before integrating PAM or changing home strategy.

Configuration example
---------------------

.. code-block:: toml

   uri = "https://identity.example.com"
   ca_path = "/etc/dgp/ca.pem"
   socket_path = "/run/dgp/unixd.sock"
   cache_path = "/var/lib/dgp-unixd"
   hsm_type = "tpm_if_possible"
   cache_timeout = 300
   offline_timeout = 86400
   request_timeout = 5
   uid_attr_map = "name"
   gid_attr_map = "name"
   home_attr = "uuid"
   home_prefix = "/home"
   home_alias = "none"
   home_strategy = "symlink"
   use_etc_skel = true
   selinux = true
   tasks_socket_path = "/run/dgp/unixd-tasks.sock"
   tasks_state_path = "/var/lib/dgp-unixd-tasks"
   default_shell = "/bin/sh"

   [provider]
   pam_allowed_login_groups = ["linux_users"]
