# ADR 0013: Network-only secrets and verified certificate identities

Status: accepted.

## Decision

DGP owns network credential lifecycle and authorization. FreeRADIUS owns RADIUS,
PAP, PEAP/MSCHAPv2 and EAP-TLS protocol processing. A separately packaged Debian
container generates a minimal private configuration from mounted TOML. It runs
as UID/GID 10001, verifies the DGP HTTPS CA and hostname, and accepts only explicitly
configured NAS clients with separate shared secrets and Message-Authenticator.

Network passwords are 256-bit random values encrypted with account-bound AAD.
Only a named interactive person may read their own secret; a network administrator
may reset or delete another person's secret but cannot read the old or replacement
value. Services cannot hold network passwords. These credentials cannot become
HTTP, LDAP, Unix, OAuth or interactive sign-in credentials.

## Authority boundaries

| Operation | Authority | Enforcement |
| --- | --- | --- |
| Self generate/delete | Elevated interactive account | Live session, account and write window |
| Self retrieve | Interactive account | Live session and exact account UUID |
| Reset another person | Elevated `idm_radius_service_admins` | New secret never returned |
| Network lookup | Read-only `svc_` token with `idm_radius_servers` | Source validity/epoch/current roles intersected with issuance ceiling |
| Certificate enrollment/revocation | Elevated `idm_client_certificate_admins` | Live account, global key uniqueness and graph mutation lock |
| HTTP certificate identity | Runtime-verified TLS leaf | Live key mapping, account validity, certificate expiry and minimum credential policy |
| EAP-TLS network identity | FreeRADIUS verified leaf and dedicated service token | SPKI mapping, immutable EAP UUID, account validity and allowed groups |

An empty network allow-group list denies access. Membership is transitive and
resolved on each lookup. Ordered VLAN rules use the first matching group; a small
allowlist of additional reply attributes excludes authentication/control fields.
Every response value disables FreeRADIUS expression expansion. The REST module
performs URI component encoding itself, avoiding an extra expression module or
double encoding. See the [upstream URI builder](https://github.com/FreeRADIUS/freeradius-server/blob/v3.2.x/src/modules/rlm_rest/rest.c).

Authorization reads use repeatable-read snapshots. Writes use the existing graph
transaction boundary. Revocation affects the next authentication; already established
Wi-Fi/VPN sessions need NAS reauthentication or disconnect handling. No RADIUS
credential failure updates interactive credential soft locks.

## Certificate authentication

Certificate enrollment stores SHA-256 over DER SubjectPublicKeyInfo, not a subject,
SAN or serial number. Reissuing a trusted certificate with the same key preserves
the mapping. A different key with the same subject gets no authority. A key cannot
be assigned to another immutable account, including after revocation. A revoked
mapping may be explicitly re-enrolled to its original account.

HTTP reads Tunnelbana's `VerifiedPeerCertificate` connection data only. Enrollment
does not add a CA to TLS trust. Forwarded certificate headers are ignored. Explicit
bearer or session credentials take precedence, and failures never silently fall
back to a certificate. Certificate identities are stateless, read-only and cannot
step up or mint sessions. Their strength is capped at MFA for policy purposes;
passkey-only and attested-passkey-only accounts cannot bypass those requirements.
Certificate expiry and mapping revocation are checked on each HTTP request,
including requests on a connection established before revocation. Trust/CRL reload
controls new TLS handshakes; existing TLS connections retain their negotiated trust.

For EAP-TLS, FreeRADIUS verifies the chain, then invokes a private verifier with its
own temporary leaf certificate. The helper computes the same SPKI digest and asks
DGP whether it belongs to the outer EAP identity, which must be the account UUID.
This prevents account rename/reassignment races. The helper sends a dedicated
service token over verified HTTPS, refuses redirects, bounds response size and
fails closed. FreeRADIUS [invokes this callback during certificate verification](https://github.com/FreeRADIUS/freeradius-server/blob/v3.2.x/src/main/tls.c).
Session caching is disabled so later authentications recheck mapping revocation.
The certificate virtual server obtains current VLAN replies separately, then
accepts. Password-free service identities use this same path. A service response
is a network authorization decision and never becomes HTTP certificate proof.

## Operations and verification

Mount configuration, private token and TLS material read-only. The generated
configuration and certificate-verification settings are private temporary files.
Restart the RADIUS container after changing its token, certificates, CA/CRLs or NAS
clients. Normal authentication logs omit supplied and expected passwords. Debug
protocol tracing is not enabled by the packaged entrypoint.

Container tests use real `radclient` and `eapol_test` processes, inspect VLAN TLVs
in Access-Accept packets, and exercise password rotation, live groups, TLS server
name validation, EAP-TLS key/UUID binding, service identities and revocation.
Independent X.509 issuance tests HTTP connection identity, same-key renewal,
untrusted CAs, lookalike subjects, policy restrictions and revocation on an already
open connection. Browser and CLI tests exercise self-service secret lifecycle.
