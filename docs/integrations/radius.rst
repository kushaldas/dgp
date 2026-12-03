RADIUS and client certificates
==============================

DGP stores network-only secrets and live group policy. The packaged FreeRADIUS
integration performs PAP, PEAP/MSCHAPv2 and EAP-TLS using a dedicated read-only
service API token. Network sessions already established at a NAS are outside the
API's revocation/disconnect scope.

Network policy
--------------

An elevated ``idm_radius_service_admins`` operator replaces a versioned policy
using ``dgpctl system radius configure POLICY.json``. For example:

.. code-block:: json

   {
     "allowed_groups": ["GROUP_UUID"],
     "vlan_rules": [{"group": "GROUP_UUID", "vlan": 317}],
     "reply_attributes": {"Filter-Id": "staff"}
   }

An empty allowed-group list denies all network login. Membership is transitive,
and the first matching VLAN rule wins. VLANs range from 1 to 4094. Supported
literal reply attributes are Filter-Id, Reply-Message, Session-Timeout,
Idle-Timeout and Class; expressions are not expanded. Inspect with
``dgpctl system radius show``.

People manage a distinct network secret::

    dgpctl person radius generate-secret alice
    dgpctl person radius show-secret alice
    dgpctl person radius delete-secret alice

Only the subject's interactive session can read it. An elevated network
administrator may reset/delete another person's secret but does not receive its
plaintext from the reset. Service accounts cannot hold network secrets.

FreeRADIUS worker
-----------------

Create a service account in ``idm_radius_servers`` and issue a read-only normal
API token. Writable tokens, generated HTTP passwords, bootstrap and interactive
sessions cannot use the restricted integration routes.

Build and configure the worker::

    docker build -f radius/Dockerfile -t dgp-radius:dev .
    docker compose -f radius/compose.yaml up -d

Copy ``radius/example.toml`` to ``radius/data/radius.toml`` and provide its token,
DGP CA, server certificate/key and client CA files. Mounted files must be readable
by UID/GID 10001 and private where they contain secrets. Define each NAS address
and random shared secret in ``radius_clients``. Optional ``client_crl_path`` names
an OpenSSL hashed trust/CRL directory. Restart after changing mounted trust or
configuration.

The worker verifies DGP HTTPS, requires NAS Message-Authenticator and disables TLS
session caching. Configure clients to validate both the RADIUS CA and server name.
Use the immutable account UUID as the EAP-TLS identity. DGP rechecks current network
groups, account validity and mapped key ownership at authentication time.

Enroll client certificates
--------------------------

Elevated ``idm_client_certificate_admins`` members can enroll one currently valid
client leaf certificate for a person or service. For a high-privilege account the
caller also needs authority to reset that account's credentials (normally
``idm_people_admins`` and, for a silo member, that silo); an administrator may
always enroll for their own account::

    dgpctl person certificate create alice alice-client.pem 'Hardware certificate'
    dgpctl person certificate status alice
    dgpctl person certificate delete alice MAPPING_UUID

The preview commands also exist for service accounts. A mapping matches the
SHA-256 digest of SubjectPublicKeyInfo, not a subject name or SAN. Same-key renewal
therefore continues to match. A public key cannot move to another account, even
after revocation; explicit re-enrollment to the same account is allowed. At most
64 mappings may be active per account.

HTTP mutual TLS
---------------

Configure trusted client CAs in ``[tls.client_auth]`` with ``ca_paths`` and optional
``crl_paths``. ``required = false`` allows both ordinary and certificate clients.
TLS chain validation and directory enrollment are independent requirements.
Forwarded certificate headers cannot select an identity.

A verified enrolled key gives read-only HTTP identity without a session cookie.
It does not satisfy a passkey-required policy or enable writes. Interactive login
and same-credential reauthentication are required for changes. Mapping revocation
and account/certificate expiry are checked per request; CA/CRL updates govern new
TLS handshakes.
