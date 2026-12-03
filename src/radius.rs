//! Isolated network secrets and live authorization for a dedicated RADIUS service.
use crate::{
    api::AppState,
    auth::{Access, Operator},
    error::ApiError,
    groups, security, sql, system,
};
use sea_orm::{ConnectionTrait, TransactionTrait};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use tunnelbana_runtime::actix_web::{HttpResponse, web};
use uuid::Uuid;

/// Bind self-service secrets and the narrowly authorized FreeRADIUS adapter.
pub fn configure(routes: &mut web::ServiceConfig) {
    routes
        .route("/persons/{id}/radius", web::get().to(show))
        .route("/persons/{id}/radius", web::post().to(generate))
        .route("/persons/{id}/radius", web::delete().to(delete))
        .route("/system/radius", web::get().to(settings))
        .route("/system/radius", web::put().to(set_settings))
        .route("/radius/accounts/{entry}", web::get().to(authorize))
        .route(
            "/radius/certificates/{fingerprint}",
            web::get().to(certificate),
        )
        .route("/radius/identities/{id}", web::get().to(identity));
}
/// Rules are ordered: the first currently matching group selects the VLAN.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Vlan {
    group: Uuid,
    vlan: u16,
}
/// Empty allowed groups deny all access, even if a credential has been generated.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Config {
    allowed_groups: Vec<Uuid>,
    vlan_rules: Vec<Vlan>,
    reply_attributes: BTreeMap<String, String>,
}
/// Current settings and revision share one stable administrative representation.
async fn settings(actor: Operator, state: web::Data<AppState>) -> Result<HttpResponse, ApiError> {
    if !actor
        .access(&state.db)
        .await?
        .has("idm_radius_service_admins")
    {
        return Err(ApiError::Forbidden);
    }
    let row = sql::one(&state.db, "SELECT * FROM radius_config", vec![])
        .await?
        .ok_or(ApiError::Unavailable)?;
    Ok(HttpResponse::Ok().json(json!({"config":row.try_get::<Value>("","config")?,"revision":row.try_get::<i64>("","revision")?})))
}
/// Revision replacement prevents lost updates to network access policy.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    config: Config,
    revision: i64,
}
/// Validate references and a small set of non-authentication reply attributes.
async fn set_settings(
    actor: Operator,
    state: web::Data<AppState>,
    input: web::Json<Settings>,
) -> Result<HttpResponse, ApiError> {
    let config = &input.config;
    if config.allowed_groups.len() > 64
        || config.vlan_rules.len() > 64
        || config.reply_attributes.len() > 16
        || config
            .vlan_rules
            .iter()
            .any(|r| !(1..=4094).contains(&r.vlan))
        || config.reply_attributes.iter().any(|(key, value)| {
            !matches!(
                key.as_str(),
                "Filter-Id" | "Reply-Message" | "Session-Timeout" | "Idle-Timeout" | "Class"
            ) || value.len() > 253
                || value.chars().any(char::is_control)
                || (matches!(key.as_str(), "Session-Timeout" | "Idle-Timeout")
                    && value.parse::<u32>().is_err())
        })
    {
        return Err(ApiError::Invalid(
            "invalid RADIUS groups, VLAN or reply attributes",
        ));
    }
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let access = actor.access(&tx).await?;
    access.write("idm_radius_service_admins")?;
    for id in config
        .allowed_groups
        .iter()
        .chain(config.vlan_rules.iter().map(|r| &r.group))
    {
        sql::one(
            &tx,
            "SELECT id FROM directory_group WHERE id=$1 AND deleted_at IS NULL",
            vec![(*id).into()],
        )
        .await?
        .ok_or(ApiError::Invalid("RADIUS groups must exist"))?;
    }
    if sql::exec(
        &tx,
        "UPDATE radius_config SET config=$1,revision=revision+1 WHERE revision=$2",
        vec![json!(config).into(), input.revision.into()],
    )
    .await?
    .rows_affected()
        != 1
    {
        return Err(ApiError::Conflict);
    }
    system::audit(&tx, &access.actor(), "radius.settings.update").await?;
    tx.commit().await?;
    Ok(HttpResponse::Ok().json(json!({"revision":input.revision+1})))
}
/// Prove current self identity or an explicit network-credential administrator for writes.
async fn manage<C: ConnectionTrait>(
    db: &C,
    actor: &Operator,
    id: Uuid,
    write: bool,
) -> Result<Access, ApiError> {
    let access = actor.access(db).await?;
    let own = matches!(actor, Operator::Session(_)) && access.person == Some(id);
    if (!own && (!write || !access.has("idm_radius_service_admins"))) || (write && !access.writable)
    {
        return Err(ApiError::Forbidden);
    }
    sql::one(
        db,
        "SELECT id FROM person WHERE id=$1 AND deleted_at IS NULL",
        vec![id.into()],
    )
    .await?
    .ok_or(ApiError::NotFound)?;
    Ok(access)
}
/// A person can retrieve their own recoverable secret for enrolling another device.
async fn show(
    actor: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
) -> Result<HttpResponse, ApiError> {
    manage(&state.db, &actor, *id, false).await?;
    let row = sql::one(
        &state.db,
        "SELECT material,changed_at FROM radius_secret WHERE person_id=$1",
        vec![(*id).into()],
    )
    .await?
    .ok_or(ApiError::NotFound)?;
    let secret: String = state.secrets.open(
        &format!("radius:{id}"),
        &row.try_get::<String>("", "material")?,
    )?;
    Ok(HttpResponse::Ok().json(json!({"secret":secret,"changed_at":row.try_get::<chrono::DateTime<chrono::Utc>>("","changed_at")?})))
}
/// Resetting another person's secret never discloses the newly generated material.
async fn generate(
    actor: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
) -> Result<HttpResponse, ApiError> {
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let access = manage(&tx, &actor, *id, true).await?;
    let secret = format!("rad_{}", security::token()?);
    let material = state.secrets.seal(&format!("radius:{id}"), &secret)?;
    sql::exec(&tx,"INSERT INTO radius_secret(person_id,material) VALUES($1,$2) ON CONFLICT(person_id) DO UPDATE SET material=EXCLUDED.material,changed_at=now()",vec![(*id).into(),material.into()]).await?;
    system::audit(&tx, &access.actor(), "radius.secret.generate").await?;
    tx.commit().await?;
    if access.person == Some(*id) {
        Ok(HttpResponse::Created().json(json!({"secret":secret})))
    } else {
        Ok(HttpResponse::NoContent().finish())
    }
}
/// Removing the secret affects network authentication only.
async fn delete(
    actor: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
) -> Result<HttpResponse, ApiError> {
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let access = manage(&tx, &actor, *id, true).await?;
    sql::exec(
        &tx,
        "DELETE FROM radius_secret WHERE person_id=$1",
        vec![(*id).into()],
    )
    .await?;
    system::audit(&tx, &access.actor(), "radius.secret.delete").await?;
    tx.commit().await?;
    Ok(HttpResponse::NoContent().finish())
}
/// Only an independently revocable, read-only service API token may read network secrets.
async fn reader<C: ConnectionTrait>(db: &C, actor: &Operator) -> Result<(), ApiError> {
    let Operator::Service(hash) = actor else {
        return Err(ApiError::Forbidden);
    };
    let access = actor.access(db).await?;
    if access.writable || !access.has("idm_radius_servers") {
        return Err(ApiError::Forbidden);
    }
    sql::one(
        db,
        "SELECT id FROM service_token WHERE token_hash=$1 AND NOT generated_password",
        vec![hash.clone().into()],
    )
    .await?
    .ok_or(ApiError::Forbidden)?;
    Ok(())
}
/// Use literal values; FreeRADIUS must not expand response strings as configuration.
fn attribute(value: String) -> Value {
    json!({"op":":=","value":[value],"do_xlat":false})
}
/// Return FreeRADIUS control/reply attributes after checking current network membership.
async fn authorize(
    actor: Operator,
    state: web::Data<AppState>,
    entry: web::Path<String>,
) -> Result<HttpResponse, ApiError> {
    let tx = state
        .db
        .begin_with_config(
            Some(sea_orm::IsolationLevel::RepeatableRead),
            Some(sea_orm::AccessMode::ReadOnly),
        )
        .await?;
    reader(&tx, &actor).await?;
    let origin = url::Url::parse(&state.origin).map_err(|_| ApiError::Unavailable)?;
    let entry = if let Some((name, host)) = entry.split_once('@') {
        if Some(host) != origin.host_str() {
            return Err(ApiError::NotFound);
        }
        name
    } else {
        &entry
    };
    let entry = entry.to_ascii_lowercase();
    let (column, value) = crate::domain::EntrySelector::parse(&entry).bind("p.id", "p.name", None);
    let row=sql::one(&tx,&format!("SELECT p.id,s.material FROM person p JOIN radius_secret s ON s.person_id=p.id WHERE {column}=$1 AND p.deleted_at IS NULL AND (p.valid_from IS NULL OR p.valid_from<=now()) AND (p.expires_at IS NULL OR p.expires_at>now())"),vec![value]).await?.ok_or(ApiError::NotFound)?;
    let id: Uuid = row.try_get("", "id")?;
    let secret: String = state.secrets.open(
        &format!("radius:{id}"),
        &row.try_get::<String>("", "material")?,
    )?;
    let mut response = network_policy(&tx, id).await?;
    response.insert("control:Cleartext-Password".into(), attribute(secret));
    tx.commit().await?;
    Ok(HttpResponse::Ok().json(response))
}

/// Produce group/VLAN replies without requiring or returning a password credential.
async fn network_policy<C: ConnectionTrait>(
    db: &C,
    id: Uuid,
) -> Result<BTreeMap<String, Value>, ApiError> {
    let groups = groups::memberships(db, id)
        .await?
        .into_iter()
        .map(|g| g.uuid)
        .collect::<BTreeSet<_>>();
    let config: Config = serde_json::from_value(
        sql::one(db, "SELECT config FROM radius_config", vec![])
            .await?
            .ok_or(ApiError::Unavailable)?
            .try_get("", "config")?,
    )
    .map_err(|_| ApiError::Unavailable)?;
    if !config.allowed_groups.iter().any(|g| groups.contains(g)) {
        return Err(ApiError::Forbidden);
    }
    let mut response = BTreeMap::new();
    if let Some(rule) = config.vlan_rules.iter().find(|r| groups.contains(&r.group)) {
        for (key, value) in [
            ("Tunnel-Type", "VLAN".into()),
            ("Tunnel-Medium-Type", "IEEE-802".into()),
            ("Tunnel-Private-Group-Id", rule.vlan.to_string()),
        ] {
            response.insert(format!("reply:{key}"), attribute(value));
        }
    }
    for (key, value) in config.reply_attributes {
        response.insert(format!("reply:{key}"), attribute(value));
    }
    Ok(response)
}
/// EAP-TLS uses an immutable UUID as its outer identity to avoid rename races.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CertificateIdentity {
    identity: Uuid,
}
/// A trusted RADIUS verifier asks whether this verified key belongs to its claimed UUID.
async fn certificate(
    actor: Operator,
    state: web::Data<AppState>,
    fingerprint: web::Path<String>,
    input: web::Query<CertificateIdentity>,
) -> Result<HttpResponse, ApiError> {
    if fingerprint.len() != 64 || !fingerprint.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ApiError::Invalid("expected a SHA-256 SPKI fingerprint"));
    }
    let tx = state
        .db
        .begin_with_config(
            Some(sea_orm::IsolationLevel::RepeatableRead),
            Some(sea_orm::AccessMode::ReadOnly),
        )
        .await?;
    reader(&tx, &actor).await?;
    let (id, _) = crate::certificates::account(&tx, &fingerprint.to_ascii_lowercase()).await?;
    if id != input.identity {
        return Err(ApiError::Forbidden);
    }
    let attributes = network_policy(&tx, id).await?;
    tx.commit().await?;
    Ok(HttpResponse::Ok().json(json!({"uuid":id,"attributes":attributes})))
}
/// After EAP proof validation, the certificate virtual server obtains current VLAN replies.
async fn identity(
    actor: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
) -> Result<HttpResponse, ApiError> {
    let tx = state
        .db
        .begin_with_config(
            Some(sea_orm::IsolationLevel::RepeatableRead),
            Some(sea_orm::AccessMode::ReadOnly),
        )
        .await?;
    reader(&tx, &actor).await?;
    sql::one(&tx,"SELECT id FROM dgp_live_account WHERE id=$1 AND (valid_from IS NULL OR valid_from<=now()) AND (expires_at IS NULL OR expires_at>now())",vec![(*id).into()]).await?.ok_or(ApiError::NotFound)?;
    let attributes = network_policy(&tx, *id).await?;
    tx.commit().await?;
    Ok(HttpResponse::Ok().json(attributes))
}
