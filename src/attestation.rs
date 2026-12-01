//! Named manufacturer trust sets and live attestation policy enforcement.
use crate::{api::AppState, auth::Operator, error::ApiError, groups, policy::EffectivePolicy, sql};
use crypto_glue::traits::EncodeDer;
use sea_orm::{ConnectionTrait, DatabaseTransaction, TransactionTrait};
use serde::Deserialize;
use serde_json::{Value, json};
use tunnelbana_runtime::actix_web::{HttpResponse, web};
use uuid::Uuid;
use webauthn_rs::prelude::{AttestationCaList, AttestationMetadata, AttestedPasskey};
use x509_parser::prelude::{FromDer, X509Certificate};

/// Imported roots use the canonical JSON emitted by fido-mds-tool.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Create {
    name: String,
    trust: AttestationCaList,
}
/// Original revision prevents a policy operator overwriting another trust update.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Update {
    revision: i64,
    trust: AttestationCaList,
}
/// Deletion uses the same optimistic precondition as replacement.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Revision {
    revision: i64,
}

/// Trust imports have a bounded larger body than ordinary account metadata.
pub fn configure(routes: &mut web::ServiceConfig) {
    let json = || {
        web::JsonConfig::default()
            .limit(1024 * 1024)
            .error_handler(|_, _| {
                ApiError::Invalid("invalid attestation JSON (maximum 1 MiB)").into()
            })
    };
    routes
        .service(
            web::resource("/system/attestation")
                .app_data(json())
                .route(web::get().to(list))
                .route(web::post().to(create)),
        )
        .service(
            web::resource("/system/attestation/{name}")
                .app_data(json())
                .route(web::get().to(get))
                .route(web::put().to(replace))
                .route(web::delete().to(remove)),
        );
}
/// System administrators approve trust anchors; account policy administrators select them.
async fn admin<C: ConnectionTrait>(
    db: &C,
    actor: &Operator,
    write: bool,
) -> Result<crate::auth::Access, ApiError> {
    let access = actor.access(db).await?;
    if write {
        access.write("system_admins")?;
    } else if !access.has("system_admins") {
        return Err(ApiError::Forbidden);
    }
    Ok(access)
}
/// Validate trust structure, root identities and CA usage before persisting it.
fn validate(trust: &AttestationCaList) -> Result<(), ApiError> {
    if trust.is_empty() || trust.len() > 64 {
        return Err(ApiError::Invalid(
            "a trust profile requires 1..64 certificate authorities",
        ));
    }
    let mut models = 0;
    for (kid, ca) in trust.cas() {
        if ca
            .get_kid()
            .map_err(|_| ApiError::Invalid("invalid attestation CA"))?
            != *kid
        {
            return Err(ApiError::Invalid(
                "attestation CA fingerprint does not match its certificate",
            ));
        }
        let der = ca
            .ca()
            .to_der()
            .map_err(|_| ApiError::Invalid("invalid attestation CA"))?;
        let (_, cert) = X509Certificate::from_der(&der)
            .map_err(|_| ApiError::Invalid("invalid attestation CA"))?;
        if !cert.is_ca()
            || cert
                .key_usage()
                .map_err(|_| ApiError::Invalid("invalid CA key usage"))?
                .is_some_and(|usage| !usage.value.key_cert_sign())
        {
            return Err(ApiError::Invalid(
                "attestation roots must be certificate authorities",
            ));
        }
        if !ca.blanket_allow() && ca.aaguids().is_empty() {
            return Err(ApiError::Invalid(
                "a model-restricted CA requires at least one AAGUID",
            ));
        }
        models += ca.aaguids().len();
        if models > 4096 {
            return Err(ApiError::Invalid("at most 4096 models per trust profile"));
        }
    }
    Ok(())
}
/// Audit trust changes without copying certificates or model metadata into event logs.
async fn audit(
    tx: &DatabaseTransaction,
    id: Uuid,
    actor: &str,
    operation: &str,
    revision: i64,
) -> Result<(), ApiError> {
    sql::exec(tx,"INSERT INTO attestation_event(id,profile_id,actor,operation,revision) VALUES($1,$2,$3,$4,$5)",vec![Uuid::new_v4().into(),id.into(),actor.into(),operation.into(),revision.into()]).await?;
    Ok(())
}
/// List metadata only, keeping even a full catalog response bounded.
async fn list(actor: Operator, state: web::Data<AppState>) -> Result<HttpResponse, ApiError> {
    admin(&state.db, &actor, false).await?;
    let rows = sql::all(
        &state.db,
        "SELECT id,name,revision FROM attestation_profile WHERE deleted_at IS NULL ORDER BY name",
        vec![],
    )
    .await?;
    let result=rows.into_iter().map(|r|Ok(json!({"uuid":r.try_get::<Uuid>("","id")?,"name":r.try_get::<String>("","name")?,"revision":r.try_get::<i64>("","revision")?}))).collect::<Result<Vec<_>,sea_orm::DbErr>>()?;
    Ok(HttpResponse::Ok().json(result))
}
/// Return the exact public trust document for an authorized policy operator.
async fn get(
    actor: Operator,
    state: web::Data<AppState>,
    name: web::Path<String>,
) -> Result<HttpResponse, ApiError> {
    admin(&state.db, &actor, false).await?;
    let row=sql::one(&state.db,"SELECT id,name,trust,revision FROM attestation_profile WHERE name=$1 AND deleted_at IS NULL",vec![name.into_inner().into()]).await?.ok_or(ApiError::NotFound)?;
    Ok(HttpResponse::Ok().json(json!({"uuid":row.try_get::<Uuid>("","id")?,"name":row.try_get::<String>("","name")?,"trust":row.try_get::<Value>("","trust")?,"revision":row.try_get::<i64>("","revision")?})))
}
/// Add a named trust set; creation never silently revives a deleted profile name.
async fn create(
    actor: Operator,
    state: web::Data<AppState>,
    input: web::Json<Create>,
) -> Result<HttpResponse, ApiError> {
    if input.name.is_empty()
        || input.name.len() > 64
        || !input.name.as_bytes()[0].is_ascii_lowercase()
        || !input
            .name
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"_.-".contains(&c))
    {
        return Err(ApiError::Invalid("invalid trust profile name"));
    }
    validate(&input.trust)?;
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let access = admin(&tx, &actor, true).await?;
    let count: i64 = sql::one(
        &tx,
        "SELECT count(*) AS n FROM attestation_profile WHERE deleted_at IS NULL",
        vec![],
    )
    .await?
    .ok_or(ApiError::Unavailable)?
    .try_get("", "n")?;
    if count >= 64 {
        return Err(ApiError::Invalid("at most 64 active trust profiles"));
    }
    let id = Uuid::new_v4();
    sql::exec(
        &tx,
        "INSERT INTO attestation_profile(id,name,trust) VALUES($1,$2,$3)",
        vec![
            id.into(),
            input.name.clone().into(),
            json!(input.trust).into(),
        ],
    )
    .await?;
    audit(&tx, id, &access.actor(), "create", 1).await?;
    tx.commit().await?;
    Ok(HttpResponse::Created()
        .json(json!({"uuid":id,"name":input.name,"revision":1,"trust":input.trust})))
}
/// Replace the complete trust set under its observed revision and live authority.
async fn replace(
    actor: Operator,
    state: web::Data<AppState>,
    name: web::Path<String>,
    input: web::Json<Update>,
) -> Result<HttpResponse, ApiError> {
    validate(&input.trust)?;
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let access = admin(&tx, &actor, true).await?;
    let row=sql::one(&tx,"UPDATE attestation_profile SET trust=$2,revision=revision+1 WHERE name=$1 AND revision=$3 AND deleted_at IS NULL RETURNING id,revision",vec![name.as_str().into(),json!(input.trust).into(),input.revision.into()]).await?.ok_or(ApiError::Conflict)?;
    let id = row.try_get("", "id")?;
    let revision: i64 = row.try_get("", "revision")?;
    audit(&tx, id, &access.actor(), "replace", revision).await?;
    tx.commit().await?;
    Ok(HttpResponse::Ok()
        .json(json!({"uuid":id,"name":name.as_str(),"revision":revision,"trust":input.trust})))
}
/// Removing trust takes effect on the next credential, session or OAuth validation.
async fn remove(
    actor: Operator,
    state: web::Data<AppState>,
    name: web::Path<String>,
    revision: web::Query<Revision>,
) -> Result<HttpResponse, ApiError> {
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let access = admin(&tx, &actor, true).await?;
    let row=sql::one(&tx,"UPDATE attestation_profile SET deleted_at=now(),revision=revision+1 WHERE name=$1 AND revision=$2 AND deleted_at IS NULL RETURNING id,revision",vec![name.as_str().into(),revision.revision.into()]).await?.ok_or(ApiError::Conflict)?;
    audit(
        &tx,
        row.try_get("", "id")?,
        &access.actor(),
        "delete",
        row.try_get("", "revision")?,
    )
    .await?;
    tx.commit().await?;
    Ok(HttpResponse::NoContent().finish())
}
/// Combine only currently permitted profiles, after group-list intersection.
pub(crate) async fn trust<C: ConnectionTrait>(
    db: &C,
    policy: &EffectivePolicy,
) -> Result<AttestationCaList, ApiError> {
    let selected = policy
        .webauthn_attestation_ca_list
        .as_ref()
        .map(|names| json!(names));
    let rows=sql::all(db,"SELECT trust FROM attestation_profile WHERE deleted_at IS NULL AND ($1::jsonb IS NULL OR $1::jsonb ? name)",vec![selected.into()]).await?;
    let mut trust = AttestationCaList::default();
    for row in rows {
        let next: AttestationCaList =
            serde_json::from_value(row.try_get("", "trust")?).map_err(|_| ApiError::Unavailable)?;
        trust.union(&next);
    }
    Ok(trust)
}
/// Revalidate both certificate chain and current model permission.
///
/// The library's revalidation API verifies the chain, but model checks occur
/// separately at initial registration. Repeat them here after policy changes.
pub(crate) fn verify(key: &AttestedPasskey, trust: &AttestationCaList) -> bool {
    let Ok(ca) = key.verify_attestation(trust) else {
        return false;
    };
    ca.blanket_allow()
        || match &key.attestation().metadata {
            AttestationMetadata::Packed { aaguid } | AttestationMetadata::Tpm { aaguid, .. } => {
                ca.aaguids().contains_key(aaguid)
            }
            _ => false,
        }
}
/// Apply credential strength and passkey-specific manufacturer restrictions together.
pub(crate) fn permitted(
    kind: &str,
    material: &Value,
    policy: &EffectivePolicy,
    trust: &AttestationCaList,
) -> bool {
    if !crate::auth::credential_class(kind)
        .is_ok_and(|class| class >= policy.credential_type_minimum)
    {
        return false;
    }
    match kind {
        "attested_passkey" => serde_json::from_value::<AttestedPasskey>(material.clone())
            .is_ok_and(|key| verify(&key, trust)),
        "passkey" => policy.webauthn_attestation_ca_list.is_none(),
        _ => true,
    }
}
