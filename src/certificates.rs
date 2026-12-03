//! Public-key certificate mappings shared by verified HTTP mTLS and EAP-TLS.
//!
//! Enrollment is not CA trust. Tunnelbana must authenticate the presented chain
//! before its connection data can become an HTTP principal; request headers never
//! supply certificate identity. The RADIUS adapter has its own read-only authority.
use crate::{
    api::AppState,
    auth::{Access, Operator},
    error::ApiError,
    groups,
    policy::CredentialClass,
    sql, system,
};
use chrono::{DateTime, Utc};
use sea_orm::{ConnectionTrait, TransactionTrait};
use serde::Deserialize;
use serde_json::json;
use tunnelbana_runtime::actix_web::{HttpRequest, HttpResponse, web};
use uuid::Uuid;
use x509_parser::prelude::*;

/// Register certificate management for account identities, including services.
pub fn configure(routes: &mut web::ServiceConfig) {
    routes
        .route("/entries/{id}/certificates", web::get().to(status))
        .route("/entries/{id}/certificates", web::post().to(enroll))
        .route(
            "/entries/{id}/certificates/{certificate}",
            web::delete().to(revoke),
        );
}
/// A verified leaf binds a key and current validity; no secret is retained here.
#[derive(Clone)]
pub struct Proof {
    /// SHA-256 of DER SubjectPublicKeyInfo, not a subject name or certificate serial.
    pub spki_hash: String,
    /// Rechecked even on an already authenticated TLS connection.
    pub expires_at: DateTime<Utc>,
}
/// Parse an end-entity certificate suitable for client authentication.
fn proof(der: &[u8]) -> Result<Proof, ApiError> {
    let (tail, cert) = X509Certificate::from_der(der)
        .map_err(|_| ApiError::Invalid("invalid X.509 certificate"))?;
    if !tail.is_empty()
        || cert.is_ca()
        || !cert.validity().is_valid()
        || cert
            .key_usage()
            .map_err(|_| ApiError::Invalid("invalid key usage"))?
            .is_some_and(|k| !k.value.digital_signature())
        || cert
            .extended_key_usage()
            .map_err(|_| ApiError::Invalid("invalid extended key usage"))?
            .is_some_and(|k| !k.value.client_auth && !k.value.any)
    {
        return Err(ApiError::Invalid(
            "a currently valid client certificate is required",
        ));
    }
    let spki_hash = ring::digest::digest(&ring::digest::SHA256, cert.public_key().raw)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let expires_at = DateTime::from_timestamp(cert.validity().not_after.timestamp(), 0)
        .ok_or(ApiError::Invalid("invalid certificate expiry"))?;
    Ok(Proof {
        spki_hash,
        expires_at,
    })
}
/// Read only runtime-authenticated connection data, never a forwarded certificate header.
pub fn from_connection(request: &HttpRequest) -> Result<Option<Proof>, ApiError> {
    request
        .conn_data::<tunnelbana_runtime::core::context::VerifiedPeerCertificate>()
        .map(|verified| {
            proof(verified.chain.first().ok_or(ApiError::Unauthorized)?)
                .map_err(|_| ApiError::Unauthorized)
        })
        .transpose()
}
/// Map a current key reference to a live account for either certificate consumer.
pub async fn account<C: ConnectionTrait>(db: &C, hash: &str) -> Result<(Uuid, Uuid), ApiError> {
    let row=sql::one(db,"SELECT c.id,c.entry_id FROM account_certificate c JOIN dgp_live_account a ON a.id=c.entry_id WHERE c.spki_hash=$1 AND c.revoked_at IS NULL AND (a.valid_from IS NULL OR a.valid_from<=now()) AND (a.expires_at IS NULL OR a.expires_at>now())",vec![hash.into()]).await?.ok_or(ApiError::Unauthorized)?;
    Ok((row.try_get("", "entry_id")?, row.try_get("", "id")?))
}
/// Certificate requests are always read-only and cannot satisfy a passkey-only policy.
pub async fn access<C: ConnectionTrait>(db: &C, proof: &Proof) -> Result<Access, ApiError> {
    if proof.expires_at <= Utc::now() {
        return Err(ApiError::Unauthorized);
    }
    let (id, certificate) = account(db, &proof.spki_hash).await?;
    let policy = groups::effective_policy(db, id).await?;
    if policy.credential_type_minimum > CredentialClass::Mfa {
        return Err(ApiError::Unauthorized);
    }
    let roles = groups::memberships(db, id)
        .await?
        .into_iter()
        .map(|g| g.name)
        .collect();
    Ok(Access {
        person: Some(id),
        session: None,
        credential: Some(certificate),
        writable: false,
        roles,
        policy,
        managed: None,
    })
}
/// Safe enrollment metadata is visible to the account itself and certificate administrators.
async fn status(
    actor: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
) -> Result<HttpResponse, ApiError> {
    let access = actor.access(&state.db).await?;
    if access.person != Some(*id) && !access.has("idm_client_certificate_admins") {
        return Err(ApiError::Forbidden);
    }
    let rows=sql::all(&state.db,"SELECT id,spki_hash,label,created_at,revoked_at FROM account_certificate WHERE entry_id=$1 ORDER BY created_at",vec![(*id).into()]).await?;
    let items=rows.iter().map(|r|Ok(json!({"uuid":r.try_get::<Uuid>("","id")?,"spki_sha256":r.try_get::<String>("","spki_hash")?,"label":r.try_get::<String>("","label")?,"created_at":r.try_get::<DateTime<Utc>>("","created_at")?,"revoked_at":r.try_get::<Option<DateTime<Utc>>>("","revoked_at")?}))).collect::<Result<Vec<_>,ApiError>>()?;
    Ok(HttpResponse::Ok().json(json!({"items":items})))
}
/// Public PEM input; private keys and certificate bundles are not accepted.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Enrollment {
    certificate_pem: String,
    label: String,
}
/// Bind one public key to an immutable account under an explicit administrative capability.
/// Privileged targets also require the authority to reset that account's credentials.
async fn enroll(
    actor: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
    input: web::Json<Enrollment>,
) -> Result<HttpResponse, ApiError> {
    if input.label.trim().is_empty()
        || input.label.len() > 64
        || input.label.chars().any(char::is_control)
        || input.certificate_pem.len() > 12000
    {
        return Err(ApiError::Invalid("invalid certificate or label"));
    }
    let (tail, pem) = x509_parser::pem::parse_x509_pem(input.certificate_pem.as_bytes())
        .map_err(|_| ApiError::Invalid("expected a PEM certificate"))?;
    if pem.label != "CERTIFICATE" || !tail.iter().all(u8::is_ascii_whitespace) {
        return Err(ApiError::Invalid("provide exactly one public certificate"));
    }
    let proof = proof(&pem.contents)?;
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let access = actor.certificate_write(&tx, *id).await?;
    sql::one(&tx,"SELECT id FROM directory_entry WHERE id=$1 AND kind IN ('person','service') AND name<>'anonymous' AND deleted_at IS NULL",vec![(*id).into()]).await?.ok_or(ApiError::NotFound)?;
    let count:i64=sql::one(&tx,"SELECT count(*) AS count FROM account_certificate WHERE entry_id=$1 AND revoked_at IS NULL",vec![(*id).into()]).await?.ok_or(ApiError::Unavailable)?.try_get("","count")?;
    if count >= 64 {
        return Err(ApiError::Invalid("at most 64 active certificates"));
    }
    let row=sql::one(&tx,"INSERT INTO account_certificate(id,entry_id,spki_hash,label) VALUES($1,$2,$3,$4) ON CONFLICT(spki_hash) DO UPDATE SET revoked_at=NULL,label=EXCLUDED.label,created_at=now() WHERE account_certificate.entry_id=EXCLUDED.entry_id AND account_certificate.revoked_at IS NOT NULL RETURNING id",vec![Uuid::new_v4().into(),(*id).into(),proof.spki_hash.clone().into(),input.label.clone().into()]).await?.ok_or(ApiError::Conflict)?;
    system::audit(&tx, &access.actor(), "certificate.enroll").await?;
    tx.commit().await?;
    Ok(HttpResponse::Created().json(json!({"uuid":row.try_get::<Uuid>("","id")?,"spki_sha256":proof.spki_hash,"label":input.label})))
}
/// Revocation immediately blocks future HTTP requests and network handshakes using this key.
async fn revoke(
    actor: Operator,
    state: web::Data<AppState>,
    path: web::Path<(Uuid, Uuid)>,
) -> Result<HttpResponse, ApiError> {
    let (id, certificate) = path.into_inner();
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let access = actor.access(&tx).await?;
    access.write("idm_client_certificate_admins")?;
    if sql::exec(&tx,"UPDATE account_certificate SET revoked_at=now() WHERE id=$1 AND entry_id=$2 AND revoked_at IS NULL",vec![certificate.into(),id.into()]).await?.rows_affected()!=1{return Err(ApiError::NotFound);}
    system::audit(&tx, &access.actor(), "certificate.revoke").await?;
    tx.commit().await?;
    Ok(HttpResponse::NoContent().finish())
}
