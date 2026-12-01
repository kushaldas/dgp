# ADR 0011: Service credentials and machine OAuth grants

Status: accepted.

Machine OAuth authority must remain bounded by the credential that authorized it.
A service API token already has a stable subject, explicit expiry, a read/write
flag, an issuance-time group ceiling and live revocation. DGP reuses those
properties instead of creating an independent service identity inside OIDC.

## Authority and transitions

RFC 8693 token exchange authenticates only the supplied `svc_` subject token.
It rejects client secrets, Authorization credentials, actor tokens, unsupported
token types and targets other than the selected application. Every requested
scope must be granted by the application's scope map, using the source token's
original ceiling intersected with current membership. Supplemental scopes do not
authorize entry. Access, ID and refresh artifacts retain the source credential
reference and stop at its/account's deadline. Refresh still authenticates the
owning OAuth client and rechecks the original service credential.

Client credentials requires a confidential OAuth registration and an explicit
service binding. Setting that binding requires two authorities: an elevated
OAuth administrator and possession of a live service API credential. Only its
digest is stored. The client secret authenticates subsequent grant requests;
the bound service token supplies subject and scope authority. No ID or refresh
token is issued for this grant, and `openid` is rejected. Replacing/removing the
binding invalidates its outstanding grants without revoking unrelated service
API tokens or token-exchange grants.

Both grants use grindvakt's existing token minting and signature machinery. DGP
constructs an internal, typed code only after checking machine authority, with
an exact registration fingerprint and generated S256 proof. That code never
leaves the process. Its replay reservation and output artifacts share the
locked issuance transaction. There is no browser consent assertion or external
authorization code being trusted on this path.

Ordering is explicit: a graph, binding or source revocation committed before a
grant makes issuance fail. If issuance commits first, the next UserInfo,
introspection or refresh checks the revocation and fails. Removing a binding
cannot leave authority alive through the secondary introspection path.

## Generated integration passwords

An owner can generate one high-entropy, read-only HTTP password per service.
It has a separate `spw_` namespace and is returned once; only its digest is
stored. Regeneration revokes the previous password in the same transaction.
It inherits the same live policy and issuance ceiling as API credentials, but
cannot act as a token-exchange subject or service binding and is not an LDAP or
Unix password. HTTP Basic additionally binds the supplied username to the live
service name. Bearer use is also accepted for HTTP clients that support it.
Interactive person sign-in is unchanged. Metadata labels distinguish generated
passwords from ordinary API tokens, which retain independent lifecycle.

## Validation

Container tests cover source issuance ceilings, live source revocation, strict
credential/target rejection, independent ID-token verification, refresh,
client-binding removal and read-only Basic authentication. They also exercise
CLI binding from a private token file, generated-password rotation, incorrect
Basic usernames and isolation from interactive sign-in and token exchange.
