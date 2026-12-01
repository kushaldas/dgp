//! Group-gated application passwords, isolated from HTTP and machine credentials.

use crate::{api::AppState, auth::Operator, error::ApiError, groups, security, sql, system};
use sea_orm::{ConnectionTrait, TransactionTrait};
use serde::Deserialize;
use serde_json::{Value, json};
use tunnelbana_runtime::actix_web::{HttpResponse, web};
use uuid::Uuid;

/// Bind application administration and named-person self service.
pub fn configure(routes: &mut web::ServiceConfig) {
    routes
        .route("/system/application", web::get().to(list))
        .route("/system/application", web::post().to(create))
        .route("/system/application/{name}", web::put().to(update))
        .route("/system/application/{name}", web::delete().to(delete))
        .route("/self/application-passwords", web::get().to(status))
        .route("/self/application-passwords", web::post().to(generate))
        .route("/self/application-passwords/{id}", web::delete().to(revoke));
}

/// Registration names are also safe literal LDAP application RDN values.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApplicationInput {
    name: String,
    display_name: String,
    allow_group: Uuid,
}

/// Validate the small namespace independently of person/account reserved names.
fn validate(input: &ApplicationInput) -> Result<(), ApiError> {
    if input.name.is_empty()
        || input.name.len() > 64
        || !input
            .name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_-".contains(&b))
        || input.display_name.trim().is_empty()
        || input.display_name.len() > 256
        || input.display_name.chars().any(char::is_control)
    {
        return Err(ApiError::Invalid(
            "invalid application name or display name",
        ));
    }
    Ok(())
}
/// Keep list/status shapes identical without exposing credential digests.
fn value(row: &sea_orm::QueryResult) -> Result<Value, ApiError> {
    Ok(
        json!({"uuid":row.try_get::<Uuid>("","id")?,"name":row.try_get::<String>("","name")?,"display_name":row.try_get::<String>("","display_name")?,"allow_group":row.try_get::<Uuid>("","allow_group")?,"revision":row.try_get::<i64>("","revision")?}),
    )
}
/// Application registries are administered by a separate capability.
async fn list(actor: Operator, state: web::Data<AppState>) -> Result<HttpResponse, ApiError> {
    if !actor.access(&state.db).await?.has("idm_application_admins") {
        return Err(ApiError::Forbidden);
    }
    let rows = sql::all(
        &state.db,
        "SELECT * FROM password_application WHERE deleted_at IS NULL ORDER BY name",
        vec![],
    )
    .await?;
    Ok(HttpResponse::Ok()
        .json(json!({"items":rows.iter().map(value).collect::<Result<Vec<_>,_>>()?})))
}
/// Registration and group existence are checked inside the graph mutation boundary.
async fn create(
    actor: Operator,
    state: web::Data<AppState>,
    input: web::Json<ApplicationInput>,
) -> Result<HttpResponse, ApiError> {
    validate(&input)?;
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let access = actor.access(&tx).await?;
    access.write("idm_application_admins")?;
    live_group(&tx, input.allow_group).await?;
    let row=sql::one(&tx,"INSERT INTO password_application(id,name,display_name,allow_group) VALUES($1,$2,$3,$4) RETURNING *",vec![Uuid::new_v4().into(),input.name.clone().into(),input.display_name.clone().into(),input.allow_group.into()]).await?.ok_or(ApiError::Unavailable)?;
    system::audit(&tx, &access.actor(), "application.create").await?;
    tx.commit().await?;
    Ok(HttpResponse::Created().json(value(&row)?))
}
/// A live group is mandatory, including after a deleted group is referenced by UUID.
async fn live_group<C: ConnectionTrait>(db: &C, id: Uuid) -> Result<(), ApiError> {
    sql::one(
        db,
        "SELECT id FROM directory_group WHERE id=$1 AND deleted_at IS NULL",
        vec![id.into()],
    )
    .await?
    .ok_or(ApiError::Invalid("allow group must exist"))?;
    Ok(())
}
/// Revision replacement excludes renaming, so a saved application base remains stable.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Change {
    display_name: String,
    allow_group: Uuid,
    revision: i64,
}
/// Changing authorization group revokes existing passwords permanently.
async fn update(
    actor: Operator,
    state: web::Data<AppState>,
    name: web::Path<String>,
    input: web::Json<Change>,
) -> Result<HttpResponse, ApiError> {
    validate(&ApplicationInput {
        name: name.to_string(),
        display_name: input.display_name.clone(),
        allow_group: input.allow_group,
    })?;
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let access = actor.access(&tx).await?;
    access.write("idm_application_admins")?;
    live_group(&tx, input.allow_group).await?;
    let old=sql::one(&tx,"SELECT id,allow_group FROM password_application WHERE name=$1 AND revision=$2 AND deleted_at IS NULL",vec![name.to_string().into(),input.revision.into()]).await?.ok_or(ApiError::Conflict)?;
    let id: Uuid = old.try_get("", "id")?;
    if old.try_get::<Uuid>("", "allow_group")? != input.allow_group {
        sql::exec(&tx,"UPDATE application_password SET revoked_at=now() WHERE application_id=$1 AND revoked_at IS NULL",vec![id.into()]).await?;
    }
    let row=sql::one(&tx,"UPDATE password_application SET display_name=$2,allow_group=$3,revision=revision+1 WHERE id=$1 RETURNING *",vec![id.into(),input.display_name.clone().into(),input.allow_group.into()]).await?.ok_or(ApiError::Unavailable)?;
    system::audit(&tx, &access.actor(), "application.update").await?;
    tx.commit().await?;
    Ok(HttpResponse::Ok().json(value(&row)?))
}
/// Destructive operations also require optimistic concurrency.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Revision {
    revision: i64,
}
/// Preserve the name and revoke every device credential when an application is removed.
async fn delete(
    actor: Operator,
    state: web::Data<AppState>,
    name: web::Path<String>,
    revision: web::Query<Revision>,
) -> Result<HttpResponse, ApiError> {
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let access = actor.access(&tx).await?;
    access.write("idm_application_admins")?;
    let row=sql::one(&tx,"UPDATE password_application SET deleted_at=now(),revision=revision+1 WHERE name=$1 AND revision=$2 AND deleted_at IS NULL RETURNING id",vec![name.to_string().into(),revision.revision.into()]).await?.ok_or(ApiError::Conflict)?;
    sql::exec(&tx,"UPDATE application_password SET revoked_at=now() WHERE application_id=$1 AND revoked_at IS NULL",vec![row.try_get::<Uuid>("","id")?.into()]).await?;
    system::audit(&tx, &access.actor(), "application.delete").await?;
    tx.commit().await?;
    Ok(HttpResponse::NoContent().finish())
}
/// Only a real interactive person may generate or inspect their application passwords.
async fn person<C: ConnectionTrait>(
    db: &C,
    actor: &Operator,
    write: bool,
) -> Result<Uuid, ApiError> {
    if !matches!(actor, Operator::Session(_)) {
        return Err(ApiError::Forbidden);
    }
    let access = actor.access(db).await?;
    if write && !access.writable {
        return Err(ApiError::Forbidden);
    }
    access.person.ok_or(ApiError::Forbidden)
}
/// Show eligible applications plus revocable device metadata; never repeat passwords.
async fn status(actor: Operator, state: web::Data<AppState>) -> Result<HttpResponse, ApiError> {
    let id = person(&state.db, &actor, false).await?;
    let apps=sql::all(&state.db,"SELECT a.* FROM password_application a JOIN dgp_memberof($1) m ON m.id=a.allow_group WHERE a.deleted_at IS NULL ORDER BY a.name",vec![id.into()]).await?;
    let credentials=sql::all(&state.db,"SELECT p.id,p.label,p.created_at,a.name AS application FROM application_password p JOIN password_application a ON a.id=p.application_id WHERE p.person_id=$1 AND p.revoked_at IS NULL AND a.deleted_at IS NULL ORDER BY p.created_at",vec![id.into()]).await?;
    let items=credentials.iter().map(|r|Ok(json!({"uuid":r.try_get::<Uuid>("","id")?,"label":r.try_get::<String>("","label")?,"created_at":r.try_get::<chrono::DateTime<chrono::Utc>>("","created_at")?,"application":r.try_get::<String>("","application")?}))).collect::<Result<Vec<_>,ApiError>>()?;
    Ok(HttpResponse::Ok().json(
        json!({"applications":apps.iter().map(value).collect::<Result<Vec<_>,_>>()?,"items":items}),
    ))
}
/// Explicit app and device label prevent accidental credential sharing.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Generate {
    application: String,
    label: String,
}
/// Return 256 random bits once; neither an admin nor a later read can recover them.
async fn generate(
    actor: Operator,
    state: web::Data<AppState>,
    input: web::Json<Generate>,
) -> Result<HttpResponse, ApiError> {
    if input.label.trim().is_empty()
        || input.label.len() > 64
        || input.label.chars().any(char::is_control)
    {
        return Err(ApiError::Invalid("label must be 1..64 printable bytes"));
    }
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let id = person(&tx, &actor, true).await?;
    let app=sql::one(&tx,"SELECT a.id FROM password_application a JOIN dgp_memberof($1) m ON m.id=a.allow_group WHERE a.name=$2 AND a.deleted_at IS NULL",vec![id.into(),input.application.clone().into()]).await?.ok_or(ApiError::Forbidden)?.try_get::<Uuid>("","id")?;
    let count:i64=sql::one(&tx,"SELECT count(*) AS count FROM application_password WHERE person_id=$1 AND revoked_at IS NULL",vec![id.into()]).await?.ok_or(ApiError::Unavailable)?.try_get("","count")?;
    if count >= 64 {
        return Err(ApiError::Invalid("at most 64 application passwords"));
    }
    let credential = Uuid::new_v4();
    let password = format!("app_{}", security::token()?);
    sql::exec(&tx,"INSERT INTO application_password(id,person_id,application_id,label,password_hash) VALUES($1,$2,$3,$4,$5)",vec![credential.into(),id.into(),app.into(),input.label.clone().into(),security::token_hash(&password).into()]).await?;
    system::audit(&tx, &id.to_string(), "application.password.create").await?;
    tx.commit().await?;
    Ok(HttpResponse::Created().json(json!({"uuid":credential,"application":input.application,"label":input.label,"password":password})))
}
/// Revocation does not require current application membership, allowing cleanup after removal.
async fn revoke(
    actor: Operator,
    state: web::Data<AppState>,
    credential: web::Path<Uuid>,
) -> Result<HttpResponse, ApiError> {
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let id = person(&tx, &actor, true).await?;
    if sql::exec(&tx,"UPDATE application_password SET revoked_at=now() WHERE id=$1 AND person_id=$2 AND revoked_at IS NULL",vec![(*credential).into(),id.into()]).await?.rows_affected()!=1{return Err(ApiError::NotFound);}
    system::audit(&tx, &id.to_string(), "application.password.revoke").await?;
    tx.commit().await?;
    Ok(HttpResponse::NoContent().finish())
}
