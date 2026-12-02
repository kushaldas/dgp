DGP documentation
=================

DGP is an identity directory built on the Tunnelbana Rust application runtime,
SeaORM and PostgreSQL 18. It manages people, groups, credentials and service
identities, and supplies identities to web applications, Linux hosts, LDAP
clients and network access servers.

This manual describes the implemented application. The feature specifications in
``features/`` also contain planned work; see :doc:`reference/status` before
planning a rollout. The default portal and this manual use a simple white design.

Start with :doc:`getting-started` for a disposable local instance,
:doc:`user/portal` for everyday account use, or :doc:`admin/deployment` for runtime
configuration. HTTP clients should read :doc:`reference/api-conventions` before
using the complete :doc:`reference/http-api`.

.. toctree::
   :maxdepth: 2
   :caption: Getting started

   getting-started
   concepts
   user/portal
   user/credentials
   user/cli

.. toctree::
   :maxdepth: 2
   :caption: Administration

   admin/deployment
   admin/directory
   admin/access-policy
   admin/custom-schema
   admin/service-accounts
   admin/credentials
   admin/mail
   admin/branding
   admin/maintenance
   admin/monitoring
   admin/declarative

.. toctree::
   :maxdepth: 2
   :caption: Integrations

   integrations/oidc
   integrations/ldap
   integrations/unix
   integrations/freebsd
   integrations/unix-reference
   integrations/ssh
   integrations/radius
   integrations/sync

.. toctree::
   :maxdepth: 2
   :caption: Reference and development

   reference/api-conventions
   reference/http-api
   reference/status
   reference/troubleshooting
   development/architecture
   development/testing
   development/packages
   development/documentation
   development/decisions

Indices
-------

* :ref:`genindex`
* :ref:`search`
