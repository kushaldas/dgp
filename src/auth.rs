//! Authenticated principals and the canonical, live capability evaluator.
//!
//! Extractors establish identity. Mutations resolve that identity again inside
//! the graph-serialized transaction; an earlier read cannot authorize a later write.

use crate::{
    api::AppState,
    error::ApiError,
    groups,
    policy::{CredentialClass, EffectivePolicy},
    sql,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::{DateTime, Duration, Utc};
use sea_orm::{ConnectionTrait, FromQueryResult};
use std::{collections::BTreeSet, future::Future, pin::Pin};
use subtle::ConstantTimeEq;
use tunnelbana_runtime::actix_web::{FromRequest, HttpRequest, dev::Payload, web};
use uuid::Uuid;

/// Administration silo heads. Neither silo automatically controls members of the other.
pub const SILOS: [&str; 2] = ["system_admins", "idm_admins"];

/// Ceiling marker for an entry a service directly managed when its token was issued.
/// Group names cannot contain `:`, so markers never match a role name.
const MANAGED_MARKER: &str = "manages:";

/// Encode an issuance-time direct-manager grant in a service token ceiling.
pub fn managed_marker(entry: Uuid) -> String {
    format!("{MANAGED_MARKER}{entry}")
}

/// Whether `holds` covers every administration silo named in `target`.
pub fn within_silos<'a>(
    holds: impl Fn(&str) -> bool,
    target: impl IntoIterator<Item = &'a str>,
) -> bool {
    target
        .into_iter()
        .filter(|name| SILOS.contains(name))
        .all(holds)
}

/// Whether the target is in at least one silo and `holds` covers all of them. Silo
/// members administer their own silo without the other silo's capabilities.
pub fn silo_peer<'a>(
    holds: impl Fn(&str) -> bool,
    target: impl IntoIterator<Item = &'a str>,
) -> bool {
    let mut silos = target
        .into_iter()
        .filter(|name| SILOS.contains(name))
        .peekable();
    silos.peek().is_some() && silos.all(holds)
}

/// How a group mutation is authorized beyond the silo boundary.
#[derive(Debug, PartialEq, Eq)]
pub enum Protection {
    /// Ordinary group: group administration or delegated management.
    Ordinary,
    /// Holds or delegates high privilege: access-control administration.
    Privileged,
    /// A silo head or a group nested in one, changed by a member of that silo.
    OwnSilo,
}

/// Provisioning credential; disabled persistently once named administrators exist.
pub struct BootstrapToken(String);
impl BootstrapToken {
    /// Require a 256-bit hexadecimal provisioning secret.
    pub fn parse(value: &str) -> anyhow::Result<Self> {
        let value = value.trim();
        anyhow::ensure!(
            value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit()),
            "bootstrap token must be 64 hexadecimal characters"
        );
        Ok(Self(value.to_owned()))
    }
    /// Constant-time comparison without logging either value.
    fn matches(&self, value: &str) -> bool {
        bool::from(self.0.as_bytes().ct_eq(value.as_bytes()))
    }
}

/// An authenticated credential reference; carries no cached authorization grants.
#[derive(Clone)]
pub enum Operator {
    /// Initial provisioning, until explicitly retired.
    Bootstrap,
    /// Runtime-verified client certificate with a live account/key mapping.
    Certificate(crate::certificates::Proof),
    /// Digest of a domain-signed opaque session token.
    Session(String),
    /// Digest of an independently revocable machine API token.
    Service(String),
}

/// Current authority, evaluated from live session, credential, account and graph.
pub struct Access {
    /// A named person, or none during initial provisioning.
    pub person: Option<Uuid>,
    /// Stable session identifier, safe to show in administrative status.
    pub session: Option<Uuid>,
    /// Original credential, required again for step-up.
    pub credential: Option<Uuid>,
    /// Whether short-lived write privilege currently applies.
    pub writable: bool,
    /// Current transitive privilege groups.
    pub roles: BTreeSet<String>,
    /// Current restrictive policy for all consumers.
    pub policy: EffectivePolicy,
    /// Entries a service token may control as their direct manager, fixed at
    /// issuance like its role ceiling; `None` for interactive principals.
    pub managed: Option<BTreeSet<Uuid>>,
}
impl Access {
    /// Bootstrap is explicit; named callers need the current capability group.
    pub fn has(&self, role: &str) -> bool {
        self.person.is_none() || self.roles.contains(role)
    }
    /// Non-PII actor identifier for durable audit records.
    pub fn actor(&self) -> String {
        self.person
            .map(|id| id.to_string())
            .unwrap_or_else(|| "bootstrap".into())
    }
    /// Full personal data is visible to the subject or the PII-reading role.
    pub fn pii(&self, target: Uuid) -> bool {
        self.person == Some(target)
            || self.has("idm_people_pii_read")
            || self.has("idm_people_admins")
    }
    /// Mail has its own integration capability without granting legal-name access.
    pub fn mail(&self, target: Uuid) -> bool {
        self.pii(target) || self.has("idm_account_mail_read") || self.has("idm_mail_servers")
    }
    /// Direct ownership of `entry` by `manager`, bounded by a service token's ceiling.
    pub fn direct_manager(&self, manager: Uuid, entry: Uuid) -> bool {
        self.person == Some(manager)
            && self
                .managed
                .as_ref()
                .is_none_or(|managed| managed.contains(&entry))
    }
    /// The caller must already belong to every administration silo the target is in.
    pub fn spans_silos<'a>(&self, target: impl IntoIterator<Item = &'a str>) -> bool {
        within_silos(|silo| self.has(silo), target)
    }
    /// Require both the capability and a live, same-credential write window.
    pub fn write(&self, role: &str) -> Result<(), ApiError> {
        if self.writable && self.has(role) {
            Ok(())
        } else {
            Err(ApiError::Forbidden)
        }
    }
}

/// Row shape intentionally excludes password material and token plaintext.
#[derive(FromQueryResult)]
struct SessionRow {
    id: Uuid,
    person_id: Uuid,
    credential_id: Uuid,
    created_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    elevated_at: Option<DateTime<Utc>>,
    kind: String,
    material: serde_json::Value,
}

impl Operator {
    /// Resolve current session and policy. Call again after acquiring the write lock.
    pub async fn access<C: ConnectionTrait>(&self, db: &C) -> Result<Access, ApiError> {
        match self {
            Self::Certificate(proof) => crate::certificates::access(db, proof).await,
            Self::Bootstrap => {
                let enabled: bool = sql::one(
                    db,
                    "SELECT bootstrap_enabled FROM domain_security WHERE singleton",
                    vec![],
                )
                .await?
                .ok_or(ApiError::Unavailable)?
                .try_get("", "bootstrap_enabled")?;
                if !enabled {
                    return Err(ApiError::Unauthorized);
                }
                Ok(Access {
                    person: None,
                    session: None,
                    credential: None,
                    writable: true,
                    roles: BTreeSet::new(),
                    policy: crate::policy::resolve(&[]),
                    managed: None,
                })
            }
            Self::Service(hash) => {
                let row = sql::one(db,"SELECT t.id,t.service_id,t.writable,t.roles FROM service_token t JOIN service_account s ON s.id=t.service_id CROSS JOIN domain_security d WHERE t.token_hash=$1 AND t.revoked_at IS NULL AND (t.expires_at IS NULL OR t.expires_at>now()) AND s.deleted_at IS NULL AND (s.valid_from IS NULL OR s.valid_from<=now()) AND (s.expires_at IS NULL OR s.expires_at>now()) AND t.epoch=d.session_epoch",vec![hash.clone().into()]).await?.ok_or(ApiError::Unauthorized)?;
                let subject = row.try_get("", "service_id")?;
                let ceiling: BTreeSet<String> = serde_json::from_value(row.try_get("", "roles")?)
                    .map_err(|_| ApiError::Unavailable)?;
                let roles = groups::memberships(db, subject)
                    .await?
                    .into_iter()
                    .map(|g| g.name)
                    .filter(|name| ceiling.contains(name))
                    .collect();
                Ok(Access {
                    person: Some(subject),
                    session: Some(row.try_get("", "id")?),
                    credential: None,
                    writable: row.try_get("", "writable")?,
                    roles,
                    policy: groups::effective_policy(db, subject).await?,
                    managed: Some(managed_entries(&ceiling)),
                })
            }
            Self::Session(hash) => {
                let row = sql::one(db, "SELECT s.id,s.person_id,s.credential_id,s.created_at,s.expires_at,s.elevated_at,c.kind,c.material FROM user_session s JOIN credential c ON c.id=s.credential_id JOIN person p ON p.id=s.person_id CROSS JOIN domain_security d WHERE s.token_hash=$1 AND s.revoked_at IS NULL AND c.revoked_at IS NULL AND p.deleted_at IS NULL AND (p.valid_from IS NULL OR p.valid_from<=now()) AND (p.expires_at IS NULL OR p.expires_at>now()) AND s.epoch=d.session_epoch", vec![hash.clone().into()]).await?.ok_or(ApiError::Unauthorized)?;
                let row = SessionRow::from_query_result(&row, "")?;
                let policy = groups::effective_policy(db, row.person_id).await?;
                let now = Utc::now();
                let trust = crate::attestation::trust(db, &policy).await?;
                if row.expires_at <= now
                    || row.created_at + Duration::seconds(policy.auth_expiry.into()) <= now
                    || !crate::attestation::permitted(&row.kind, &row.material, &policy, &trust)
                    || (row.kind == "federated"
                        && !crate::federation::available(db, row.credential_id).await?)
                {
                    return Err(ApiError::Unauthorized);
                }
                let writable = row
                    .elevated_at
                    .is_some_and(|at| at + Duration::seconds(policy.privilege_expiry.into()) > now);
                let roles = groups::memberships(db, row.person_id)
                    .await?
                    .into_iter()
                    .map(|g| g.name)
                    .collect();
                Ok(Access {
                    person: Some(row.person_id),
                    session: Some(row.id),
                    credential: Some(row.credential_id),
                    writable,
                    roles,
                    policy,
                    managed: None,
                })
            }
        }
    }

    /// Check a group mutation, including taint propagation and delegated managers.
    pub async fn group_write<C: ConnectionTrait>(
        &self,
        db: &C,
        group: Uuid,
        manager_change: bool,
    ) -> Result<Access, ApiError> {
        let access = self.access(db).await?;
        if !access.writable {
            return Err(ApiError::Forbidden);
        }
        let row = sql::one(
            db,
            "SELECT name,entry_managed_by FROM directory_group WHERE id=$1 AND deleted_at IS NULL",
            vec![group.into()],
        )
        .await?
        .ok_or(ApiError::NotFound)?;
        let name: String = row.try_get("", "name")?;
        let protection = protected_group(db, &access, group, &name).await?;
        if protection == Protection::OwnSilo {
            // Each silo manages its own membership and delegation.
        } else if manager_change || protection == Protection::Privileged {
            access.write("idm_access_control_admins")?;
        } else if !access.has("idm_group_admins") {
            let manager: Option<Uuid> = row.try_get("", "entry_managed_by")?;
            let delegated = if let (Some(manager), Some(person)) = (manager, access.person) {
                access.direct_manager(manager, group)
                    || groups::memberships(db, person)
                        .await?
                        .iter()
                        .any(|g| g.uuid == manager && access.roles.contains(&g.name))
            } else {
                false
            };
            if !delegated {
                return Err(ApiError::Forbidden);
            }
        }
        Ok(access)
    }

    /// Reset/delegated recovery may not cross the privileged-account boundary, and
    /// people administration may not take over the other administration silo.
    pub async fn credential_write<C: ConnectionTrait>(
        &self,
        db: &C,
        target: Uuid,
        allow_self: bool,
    ) -> Result<Access, ApiError> {
        let access = self.access(db).await?;
        if !access.writable {
            return Err(ApiError::Forbidden);
        }
        if allow_self && access.person == Some(target) {
            return Ok(access);
        }
        let peer = account_write(db, &access, target).await?;
        if peer || access.has("idm_people_admins") {
            return Ok(access);
        }
        if !groups::privileged(db, target).await?
            && (access.has("idm_people_on_boarding") || access.has("idm_service_desk"))
        {
            Ok(access)
        } else {
            Err(ApiError::Forbidden)
        }
    }

    /// Public-key enrollment binds a login credential, so privileged targets also
    /// need the credential-reset authority that would let the caller enroll one.
    pub async fn certificate_write<C: ConnectionTrait>(
        &self,
        db: &C,
        target: Uuid,
    ) -> Result<Access, ApiError> {
        let access = self.access(db).await?;
        access.write("idm_client_certificate_admins")?;
        if groups::privileged(db, target).await? {
            self.credential_write(db, target, true).await?;
        }
        Ok(access)
    }
}

/// Recover issuance-time direct-manager grants from a service token ceiling.
fn managed_entries(ceiling: &BTreeSet<String>) -> BTreeSet<Uuid> {
    ceiling
        .iter()
        .filter_map(|role| role.strip_prefix(MANAGED_MARKER))
        .filter_map(|id| Uuid::parse_str(id).ok())
        .collect()
}

/// Administrative changes to another account may not cross an administration silo.
/// Returns whether the caller is a member of the target's silo, which lets silo
/// members recover each other without people-administration roles.
pub async fn account_write<C: ConnectionTrait>(
    db: &C,
    access: &Access,
    target: Uuid,
) -> Result<bool, ApiError> {
    let groups = groups::memberships(db, target).await?;
    let names = || groups.iter().map(|g| g.name.as_str());
    if access.spans_silos(names()) {
        Ok(silo_peer(|silo| access.has(silo), names()))
    } else {
        Err(ApiError::Forbidden)
    }
}

/// Apply the protected-group boundary shared by every group mutation, including
/// policy. A group granting a silo can be changed only by members of that silo,
/// who need nothing more; other groups that hold or delegate high privilege need
/// access-control administration.
pub async fn protected_group<C: ConnectionTrait>(
    db: &C,
    access: &Access,
    group: Uuid,
    name: &str,
) -> Result<Protection, ApiError> {
    let ancestors = groups::memberships(db, group).await?;
    let granted = || std::iter::once(name).chain(ancestors.iter().map(|g| g.name.as_str()));
    if !access.spans_silos(granted()) {
        return Err(ApiError::Forbidden);
    }
    Ok(if silo_peer(|silo| access.has(silo), granted()) {
        Protection::OwnSilo
    } else if groups::privileged(db, group).await? {
        Protection::Privileged
    } else {
        Protection::Ordinary
    })
}

/// Map stored credential types to a policy strength without trusting client claims.
pub fn credential_class(kind: &str) -> Result<CredentialClass, ApiError> {
    match kind {
        "password" | "federated" => Ok(CredentialClass::Any),
        "mfa" => Ok(CredentialClass::Mfa),
        "passkey" => Ok(CredentialClass::Passkey),
        "attested_passkey" => Ok(CredentialClass::AttestedPasskey),
        _ => Err(ApiError::Unauthorized),
    }
}

impl FromRequest for Operator {
    type Error = ApiError;
    type Future = Pin<Box<dyn Future<Output = Result<Self, Self::Error>>>>;
    fn from_request(request: &HttpRequest, _: &mut Payload) -> Self::Future {
        let state = request.app_data::<web::Data<AppState>>().cloned();
        let supplied = extract_token(request);
        // Explicit bearer/cookie authentication takes precedence; invalid credentials
        // must never silently fall back to another identity on the same connection.
        let certificate = if !request.headers().contains_key("authorization")
            && request.cookie("__Host-dgp-session").is_none()
        {
            crate::certificates::from_connection(request)
        } else {
            Ok(None)
        };
        let basic = basic_credentials(request).map(|pair| pair.map(|(name, _)| name));
        Box::pin(async move {
            let state = state.ok_or(ApiError::Unavailable)?;
            if let Some(proof) = certificate? {
                let principal = Self::Certificate(proof);
                principal.access(&state.db).await?;
                return Ok(principal);
            }
            let value = supplied?;
            let principal = if state.token.matches(&value) {
                Self::Bootstrap
            } else if value
                .strip_prefix("svc_")
                .or_else(|| value.strip_prefix("spw_"))
                .is_some_and(|token| state.secrets.verify_session(token))
            {
                Self::Service(crate::security::token_hash(&value))
            } else if state.secrets.verify_session(&value) {
                Self::Session(crate::security::token_hash(&value))
            } else {
                return Err(ApiError::Unauthorized);
            };
            let access = principal.access(&state.db).await?;
            if let Some(name) = basic? {
                let matches = sql::one(
                    &state.db,
                    "SELECT id FROM service_account WHERE id=$1 AND name=$2 AND deleted_at IS NULL",
                    vec![
                        access.person.ok_or(ApiError::Unauthorized)?.into(),
                        name.into(),
                    ],
                )
                .await?
                .is_some();
                if !matches {
                    return Err(ApiError::Unauthorized);
                }
            }
            Ok(principal)
        })
    }
}

/// One unambiguous bearer header, or a same-origin Secure session cookie.
pub(crate) fn extract_token(request: &HttpRequest) -> Result<String, ApiError> {
    let mut headers = request.headers().get_all("authorization");
    if let Some(first) = headers.next() {
        if headers.next().is_some() {
            return Err(ApiError::Unauthorized);
        }
        if let Some((_, password)) = basic_credentials(request)? {
            return Ok(password);
        }
        return first
            .to_str()
            .ok()
            .and_then(|v| v.strip_prefix("Bearer "))
            .filter(|v| v.len() <= 256)
            .map(str::to_owned)
            .ok_or(ApiError::Unauthorized);
    }
    // SameSite is defense in depth; explicitly reject cross-origin unsafe requests.
    if !matches!(request.method().as_str(), "GET" | "HEAD" | "OPTIONS")
        && let Some(origin) = request.headers().get("origin")
    {
        let state = request
            .app_data::<web::Data<AppState>>()
            .ok_or(ApiError::Unavailable)?;
        if origin.to_str().ok() != Some(state.origin.as_str()) {
            return Err(ApiError::Forbidden);
        }
    }
    request
        .cookie("__Host-dgp-session")
        .map(|c| c.value().to_owned())
        .ok_or(ApiError::Unauthorized)
}

/// HTTP Basic is restricted to generated service passwords, never user passwords
/// or generic API tokens. Its username must match the authenticated live service.
fn basic_credentials(request: &HttpRequest) -> Result<Option<(String, String)>, ApiError> {
    let mut values = request.headers().get_all("authorization");
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(ApiError::Unauthorized);
    }
    let value = value.to_str().map_err(|_| ApiError::Unauthorized)?;
    let Some((scheme, encoded)) = value.split_once(' ') else {
        return Ok(None);
    };
    if !scheme.eq_ignore_ascii_case("Basic") {
        return Ok(None);
    }
    if encoded.len() > 512 {
        return Err(ApiError::Unauthorized);
    }
    let decoded = String::from_utf8(
        STANDARD
            .decode(encoded)
            .map_err(|_| ApiError::Unauthorized)?,
    )
    .map_err(|_| ApiError::Unauthorized)?;
    let (name, password) = decoded.split_once(':').ok_or(ApiError::Unauthorized)?;
    if name.len() > 64 || !password.starts_with("spw_") || password.len() > 128 {
        return Err(ApiError::Unauthorized);
    }
    Ok(Some((name.to_string(), password.to_string())))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn access(person: Option<Uuid>, roles: &[&str], managed: Option<&[Uuid]>) -> Access {
        Access {
            person,
            session: None,
            credential: None,
            writable: true,
            roles: roles.iter().map(|r| (*r).to_owned()).collect(),
            policy: crate::policy::resolve(&[]),
            managed: managed.map(|m| m.iter().copied().collect()),
        }
    }

    #[test]
    fn silos_protect_each_other() {
        let people = access(
            Some(Uuid::new_v4()),
            &["idm_admins", "idm_people_admins"],
            None,
        );
        let platform = access(Some(Uuid::new_v4()), &["system_admins"], None);
        assert!(!people.spans_silos(["idm_all_persons", "system_admins"]));
        assert!(people.spans_silos(["idm_all_persons", "idm_admins"]));
        assert!(!platform.spans_silos(["idm_admins"]));
        assert!(platform.spans_silos(["system_admins", "domain_admins"]));
        assert!(people.spans_silos(["idm_people_admins", "idm_high_privilege"]));
        let both = access(Some(Uuid::new_v4()), &["system_admins", "idm_admins"], None);
        assert!(both.spans_silos(["system_admins", "idm_admins"]));
        // Bootstrap provisioning holds every silo until retired.
        assert!(access(None, &[], None).spans_silos(SILOS));
        assert!(!within_silos(|_| false, ["system_admins"]));
        // Silo members administer their own silo, never one they are not in.
        let holds = |held: &'static [&'static str]| move |silo: &str| held.contains(&silo);
        assert!(silo_peer(
            holds(&["system_admins"]),
            ["system_admins", "domain_admins"]
        ));
        assert!(!silo_peer(holds(&["system_admins"]), ["idm_admins"]));
        assert!(!silo_peer(
            holds(&["system_admins"]),
            ["system_admins", "idm_admins"]
        ));
        assert!(silo_peer(holds(&["system_admins", "idm_admins"]), SILOS));
        assert!(!silo_peer(holds(&["system_admins"]), ["idm_service_desk"]));
        assert!(within_silos(|_| false, ["idm_service_desk"]));
    }

    #[test]
    fn service_direct_management_is_bounded_by_issuance() {
        let service = Uuid::new_v4();
        let (old, new) = (Uuid::new_v4(), Uuid::new_v4());
        let ceiling: BTreeSet<String> = [
            "idm_radius_servers".to_owned(),
            managed_marker(old),
            "manages:not-a-uuid".to_owned(),
        ]
        .into();
        let managed = managed_entries(&ceiling);
        assert_eq!(managed, [old].into());
        let token = access(Some(service), &[], Some(&[old]));
        assert!(token.direct_manager(service, old));
        assert!(!token.direct_manager(service, new));
        assert!(!token.direct_manager(Uuid::new_v4(), old));
        let session = access(Some(service), &[], None);
        assert!(session.direct_manager(service, new));
        assert!(!access(None, &[], None).direct_manager(service, old));
        // Markers can never satisfy a role check.
        assert!(
            !managed_marker(old)
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "_.-".contains(c))
        );
    }
}
