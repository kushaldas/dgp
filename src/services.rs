//! Owned machine identities and individually scoped, revocable API credentials.

use crate::{
    api::AppState,
    auth::{Access, Operator},
    domain::PersonInput,
    error::ApiError,
    groups, security, sql,
};
use chrono::{DateTime, Utc};
use sea_orm::{ConnectionTrait, DatabaseTransaction, FromQueryResult, TransactionTrait};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tunnelbana_runtime::actix_web::{HttpResponse, web};
use uuid::Uuid;

/// Shared-namespace service identity; secrets are stored in separate tables.
#[derive(FromQueryResult, Serialize)]
struct Service {
    #[serde(rename = "uuid")]
    id: Uuid,
    name: String,
    display_name: String,
    name_history: Value,
    mail: Value,
    entry_managed_by: Uuid,
    valid_from: Option<DateTime<Utc>>,
    expires_at: Option<DateTime<Utc>>,
    deleted_at: Option<DateTime<Utc>>,
    revision: i64,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

/// Creation requires an explicit owner; ordinary updates cannot change that owner.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Create {
    name: String,
    display_name: String,
    #[serde(default)]
    mail: Vec<String>,
    entry_managed_by: Uuid,
    valid_from: Option<DateTime<Utc>>,
    expires_at: Option<DateTime<Utc>>,
}
/// Complete editable metadata replacement with no hidden ownership mutations.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Details {
    name: String,
    display_name: String,
    #[serde(default)]
    mail: Vec<String>,
    valid_from: Option<DateTime<Utc>>,
    expires_at: Option<DateTime<Utc>>,
}
/// Existing records require an optimistic version precondition.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Revision {
    revision: i64,
}
/// Stable bounded listing; accounts with secrets never bypass this projection.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Page {
    after: Option<Uuid>,
    limit: Option<u32>,
}

/// Register service identity and credential endpoints under the versioned API.
pub fn configure(routes: &mut web::ServiceConfig) {
    routes
        .route("/service-accounts", web::post().to(create))
        .route("/service-accounts", web::get().to(list))
        .route("/service-accounts/{id}", web::get().to(get))
        .route("/service-accounts/{id}", web::put().to(update))
        .route("/service-accounts/{id}", web::patch().to(patch))
        .route("/service-accounts/{id}", web::delete().to(delete))
        .route("/service-accounts/{id}/manager", web::put().to(manager))
        .route(
            "/service-accounts/{id}/generated-password",
            web::post().to(generate_password),
        )
        .route(
            "/service-accounts/{id}/generated-password",
            web::delete().to(delete_password),
        )
        .route("/service-accounts/{id}/tokens", web::post().to(issue))
        .route("/service-accounts/{id}/tokens", web::get().to(tokens))
        .route(
            "/service-accounts/{id}/tokens/{token}",
            web::delete().to(revoke),
        );
}

/// Resolve a live account, preserving shared lifecycle semantics.
async fn account<C: ConnectionTrait>(db: &C, id: Uuid) -> Result<Service, ApiError> {
    let row = sql::one(
        db,
        "SELECT * FROM service_account WHERE id=$1 AND deleted_at IS NULL",
        vec![id.into()],
    )
    .await?
    .ok_or(ApiError::NotFound)?;
    Ok(Service::from_query_result(&row, "")?)
}

/// Managers are live directory entries; a missing/deleted owner cannot receive rights.
async fn owner_exists<C: ConnectionTrait>(db: &C, owner: Uuid) -> Result<(), ApiError> {
    sql::one(
        db,
        "SELECT id FROM directory_entry WHERE id=$1 AND deleted_at IS NULL",
        vec![owner.into()],
    )
    .await?
    .ok_or(ApiError::NotFound)?;
    Ok(())
}

/// Check direct ownership of `entry` or live transitive membership in the owner group.
/// Both forms are bounded by a service token's issuance ceiling.
pub async fn owns<C: ConnectionTrait>(
    db: &C,
    access: &Access,
    entry: Uuid,
    owner: Uuid,
) -> Result<bool, ApiError> {
    let Some(subject) = access.person else {
        return Ok(false);
    };
    Ok(access.direct_manager(owner, entry)
        || groups::memberships(db, subject)
            .await?
            .iter()
            .any(|g| g.uuid == owner && access.roles.contains(&g.name)))
}

/// Issuance ceiling: current groups plus entries the service directly manages now.
/// Later memberships or manager assignments need a newly issued credential.
async fn ceiling(tx: &DatabaseTransaction, id: Uuid) -> Result<Vec<String>, ApiError> {
    let mut roles = groups::memberships(tx, id)
        .await?
        .into_iter()
        .map(|g| g.name)
        .collect::<Vec<_>>();
    let managed = sql::all(
        tx,
        "SELECT id FROM directory_group WHERE entry_managed_by=$1 AND deleted_at IS NULL UNION SELECT id FROM service_account WHERE entry_managed_by=$1 AND deleted_at IS NULL",
        vec![id.into()],
    )
    .await?;
    for row in managed {
        roles.push(crate::auth::managed_marker(row.try_get("", "id")?));
    }
    Ok(roles)
}

/// Administrative service edits and delegated token management have distinct authority.
async fn manage(
    tx: &DatabaseTransaction,
    actor: &Operator,
    service: &Service,
    token_operation: bool,
    write: bool,
) -> Result<Access, ApiError> {
    if service.name == "anonymous" {
        return Err(ApiError::Forbidden);
    }
    let access = actor.access(tx).await?;
    if write && !access.writable {
        return Err(ApiError::Forbidden);
    }
    let owner = owns(tx, &access, service.id, service.entry_managed_by).await?;
    if token_operation {
        // Provisioning and named break-glass identities never mint machine credentials.
        if !owner || access.person.is_none() {
            return Err(ApiError::Forbidden);
        }
        if let Some(subject) = access.person {
            let row = sql::one(
                tx,
                "SELECT name FROM directory_entry WHERE id=$1",
                vec![subject.into()],
            )
            .await?
            .ok_or(ApiError::Unauthorized)?;
            if matches!(
                row.try_get::<String>("", "name")?.as_str(),
                "admin" | "idm_admin"
            ) {
                return Err(ApiError::Forbidden);
            }
        }
    } else if !owner && !access.has("idm_service_account_admins") {
        return Err(ApiError::Forbidden);
    }
    Ok(access)
}

/// Shared person normalization also enforces reserved login names and mail syntax.
fn normalize(input: Details) -> Result<PersonInput, ApiError> {
    PersonInput {
        name: input.name,
        display_name: input.display_name,
        legal_name: None,
        mail: input.mail,
        valid_from: input.valid_from,
        expires_at: input.expires_at,
    }
    .validate()
}

/// Apply the same mail projection on collection, detail and mutation responses.
fn visible(service: Service, access: &Access) -> Value {
    let id = service.id;
    let mut value = json!(service);
    if !access.mail(id)
        && let Some(fields) = value.as_object_mut()
    {
        fields.remove("mail");
    }
    value
}

/// Audit machine changes without exposing token labels, secret values or PII.
async fn audit(
    tx: &DatabaseTransaction,
    id: Uuid,
    access: &Access,
    action: &str,
    revision: i64,
) -> Result<(), ApiError> {
    sql::exec(
        tx,
        "INSERT INTO directory_audit(id,entry_id,actor,action,revision) VALUES($1,$2,$3,$4,$5)",
        vec![
            Uuid::new_v4().into(),
            id.into(),
            access.actor().into(),
            action.into(),
            revision.into(),
        ],
    )
    .await?;
    Ok(())
}

/// Create an owned service in the same namespace as people and groups.
async fn create(
    actor: Operator,
    state: web::Data<AppState>,
    input: web::Json<Create>,
) -> Result<HttpResponse, ApiError> {
    let input = input.into_inner();
    let owner = input.entry_managed_by;
    let input = normalize(Details {
        name: input.name,
        display_name: input.display_name,
        mail: input.mail,
        valid_from: input.valid_from,
        expires_at: input.expires_at,
    })?;
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let access = actor.access(&tx).await?;
    access.write("idm_service_account_admins")?;
    owner_exists(&tx, owner).await?;
    let id = Uuid::new_v4();
    crate::system::reserve(&tx, &state.secrets, id, &input.name).await?;
    sql::exec(&tx,"INSERT INTO service_account(id,name,display_name,mail,entry_managed_by,valid_from,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7)",vec![id.into(),input.name.into(),input.display_name.into(),json!(input.mail).into(),owner.into(),input.valid_from.into(),input.expires_at.into()]).await?;
    audit(&tx, id, &access, "service.create", 1).await?;
    let result = account(&tx, id).await?;
    tx.commit().await?;
    Ok(HttpResponse::Created().json(visible(result, &access)))
}

/// List machine metadata with bounded stable pagination and policy limits.
async fn list(
    actor: Operator,
    state: web::Data<AppState>,
    page: web::Query<Page>,
) -> Result<HttpResponse, ApiError> {
    let access = actor.access(&state.db).await?;
    let limit = page.limit.unwrap_or(50);
    if !(1..=100).contains(&limit) {
        return Err(ApiError::Invalid("limit must be 1..100"));
    }
    let limit = limit
        .min(access.policy.limit_search_max_results)
        .min(access.policy.limit_search_max_filter_test);
    let rows = sql::all(&state.db,"SELECT * FROM service_account WHERE deleted_at IS NULL AND ($1::uuid IS NULL OR id>$1) ORDER BY id LIMIT $2",vec![page.after.into(),(i64::from(limit)+1).into()]).await?;
    let mut items = rows
        .iter()
        .map(|r| Service::from_query_result(r, ""))
        .collect::<Result<Vec<_>, _>>()?;
    let next = if items.len() > limit as usize {
        items.pop();
        items.last().map(|s| s.id)
    } else {
        None
    };
    Ok(HttpResponse::Ok().json(json!({"items":items.into_iter().map(|s| visible(s,&access)).collect::<Vec<_>>(),"next":next})))
}

/// Fetch a live service without disclosing any token material.
async fn get(
    actor: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
) -> Result<HttpResponse, ApiError> {
    Ok(HttpResponse::Ok().json(visible(
        account(&state.db, *id).await?,
        &actor.access(&state.db).await?,
    )))
}

/// Owner edits cannot silently replace ownership or grant capabilities.
async fn update(
    actor: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
    revision: web::Query<Revision>,
    input: web::Json<Details>,
) -> Result<HttpResponse, ApiError> {
    let input = normalize(input.into_inner())?;
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let current = account(&tx, *id).await?;
    let access = manage(&tx, &actor, &current, false, true).await?;
    if current.revision != revision.revision {
        return Err(ApiError::Conflict);
    }
    if current.name != input.name {
        crate::system::reserve(&tx, &state.secrets, *id, &input.name).await?;
    }
    sql::exec(&tx,"UPDATE service_account SET name_history=CASE WHEN name<>$2 THEN name_history || jsonb_build_array(name) ELSE name_history END,name=$2,display_name=$3,mail=$4,valid_from=$5,expires_at=$6,revision=revision+1,updated_at=now() WHERE id=$1",vec![(*id).into(),input.name.into(),input.display_name.into(),json!(input.mail).into(),input.valid_from.into(),input.expires_at.into()]).await?;
    let result = account(&tx, *id).await?;
    audit(&tx, *id, &access, "service.update", result.revision).await?;
    tx.commit().await?;
    Ok(HttpResponse::Ok().json(visible(result, &access)))
}

/// Preserve omitted metadata while retaining the existing owner and write checks.
async fn patch(
    actor: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
    revision: web::Query<Revision>,
    input: web::Json<Value>,
) -> Result<HttpResponse, ApiError> {
    let current = account(&state.db, *id).await?;
    if current.revision != revision.revision {
        return Err(ApiError::Conflict);
    }
    let merged = crate::domain::overlay_metadata(
        json!({
            "name":current.name, "display_name":current.display_name, "mail":current.mail,
            "valid_from":current.valid_from, "expires_at":current.expires_at,
        }),
        input.into_inner(),
    )?;
    let input = serde_json::from_value(merged)
        .map_err(|_| ApiError::Invalid("invalid service metadata"))?;
    update(actor, state, id, revision, web::Json(input)).await
}

/// Soft-deleting an identity immediately invalidates all of its outstanding tokens.
async fn delete(
    actor: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
    revision: web::Query<Revision>,
) -> Result<HttpResponse, ApiError> {
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let current = account(&tx, *id).await?;
    let access = manage(&tx, &actor, &current, false, true).await?;
    if current.revision != revision.revision {
        return Err(ApiError::Conflict);
    }
    sql::exec(&tx,"UPDATE service_account SET deleted_at=now(),revision=revision+1,updated_at=now() WHERE id=$1",vec![(*id).into()]).await?;
    audit(&tx, *id, &access, "service.delete", current.revision + 1).await?;
    tx.commit().await?;
    Ok(HttpResponse::NoContent().finish())
}

/// Owner replacement is a separate, explicit operation.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manager {
    entry_managed_by: Uuid,
}

/// High-privilege service ownership may only be reassigned by access administrators.
async fn manager(
    actor: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
    revision: web::Query<Revision>,
    input: web::Json<Manager>,
) -> Result<HttpResponse, ApiError> {
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let current = account(&tx, *id).await?;
    let access = if groups::privileged(&tx, *id).await? {
        let access = actor.access(&tx).await?;
        access.write("idm_access_control_admins")?;
        access
    } else {
        manage(&tx, &actor, &current, false, true).await?
    };
    if current.revision != revision.revision {
        return Err(ApiError::Conflict);
    }
    owner_exists(&tx, input.entry_managed_by).await?;
    if input.entry_managed_by == *id {
        return Err(ApiError::Invalid("a service cannot be its own manager"));
    }
    sql::exec(&tx,"UPDATE service_account SET entry_managed_by=$2,revision=revision+1,updated_at=now() WHERE id=$1",vec![(*id).into(),input.entry_managed_by.into()]).await?;
    let result = account(&tx, *id).await?;
    audit(&tx, *id, &access, "service.manager", result.revision).await?;
    tx.commit().await?;
    Ok(HttpResponse::Ok().json(visible(result, &access)))
}

/// Tokens are read-only unless the manager deliberately requests write capability.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Issue {
    label: String,
    expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    readwrite: bool,
    #[serde(default)]
    compact: bool,
}

/// Return a secret once, storing its digest and the issued capability ceiling.
async fn issue(
    actor: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
    input: web::Json<Issue>,
) -> Result<HttpResponse, ApiError> {
    if input.label.trim().is_empty()
        || input.label.chars().count() > 128
        || input.label.chars().any(char::is_control)
        || input.expires_at.is_some_and(|at| at <= Utc::now())
    {
        return Err(ApiError::Invalid(
            "a printable label and future expiry are required",
        ));
    }
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let current = account(&tx, *id).await?;
    let access = manage(&tx, &actor, &current, true, true).await?;
    let roles = ceiling(&tx, *id).await?;
    let token = format!("svc_{}", state.secrets.session_token()?);
    // Both representations are intentionally compact; callers can request this contract.
    let _compact = input.compact;
    let token_id = Uuid::new_v4();
    sql::exec(&tx,"INSERT INTO service_token(id,service_id,token_hash,label,writable,roles,expires_at,epoch) SELECT $1,$2,$3,$4,$5,$6,$7,session_epoch FROM domain_security",vec![token_id.into(),(*id).into(),security::token_hash(&token).into(),input.label.clone().into(),input.readwrite.into(),json!(roles).into(),input.expires_at.into()]).await?;
    audit(&tx, *id, &access, "service.token_issued", current.revision).await?;
    tx.commit().await?;
    Ok(HttpResponse::Created().json(json!({"uuid":token_id,"token":token,"label":input.label,"readwrite":input.readwrite,"expires_at":input.expires_at})))
}

/// Managers see revocation metadata, never a previously issued token's value.
async fn tokens(
    actor: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
) -> Result<HttpResponse, ApiError> {
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let current = account(&tx, *id).await?;
    manage(&tx, &actor, &current, true, false).await?;
    let rows = sql::all(&tx,"SELECT id,label,writable,expires_at,created_at,revoked_at,generated_password FROM service_token WHERE service_id=$1 ORDER BY created_at DESC LIMIT 100",vec![(*id).into()]).await?;
    let mut results = Vec::new();
    for r in rows {
        results.push(json!({"uuid":r.try_get::<Uuid>("","id")?,"label":r.try_get::<String>("","label")?,"generated_password":r.try_get::<bool>("","generated_password")?,"readwrite":r.try_get::<bool>("","writable")?,"expires_at":r.try_get::<Option<DateTime<Utc>>>("","expires_at")?,"created_at":r.try_get::<DateTime<Utc>>("","created_at")?,"revoked_at":r.try_get::<Option<DateTime<Utc>>>("","revoked_at")?}));
    }
    tx.commit().await?;
    Ok(HttpResponse::Ok().json(results))
}

/// Revoke one token independently, leaving the machine's other consumers intact.
async fn revoke(
    actor: Operator,
    state: web::Data<AppState>,
    path: web::Path<(Uuid, Uuid)>,
) -> Result<HttpResponse, ApiError> {
    let (id, token) = path.into_inner();
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let current = account(&tx, id).await?;
    let access = manage(&tx, &actor, &current, true, true).await?;
    if sql::exec(
        &tx,
        "UPDATE service_token SET revoked_at=now() WHERE id=$1 AND service_id=$2",
        vec![token.into(), id.into()],
    )
    .await?
    .rows_affected()
        != 1
    {
        return Err(ApiError::NotFound);
    }
    audit(&tx, id, &access, "service.token_revoked", current.revision).await?;
    tx.commit().await?;
    Ok(HttpResponse::NoContent().finish())
}

/// Optional expiry for a generated, read-only HTTP integration credential.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GeneratedPassword {
    expires_at: Option<DateTime<Utc>>,
}
/// Regenerate one high-entropy password without creating an interactive identity.
async fn generate_password(
    actor: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
    input: web::Json<GeneratedPassword>,
) -> Result<HttpResponse, ApiError> {
    if input.expires_at.is_some_and(|at| at <= Utc::now()) {
        return Err(ApiError::Invalid("future expiry required"));
    }
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let current = account(&tx, *id).await?;
    let access = manage(&tx, &actor, &current, true, true).await?;
    let roles = ceiling(&tx, *id).await?;
    sql::exec(&tx,"UPDATE service_token SET revoked_at=now() WHERE service_id=$1 AND generated_password AND revoked_at IS NULL",vec![(*id).into()]).await?;
    let password = format!("spw_{}", state.secrets.session_token()?);
    let token_id = Uuid::new_v4();
    sql::exec(&tx,"INSERT INTO service_token(id,service_id,token_hash,label,writable,roles,expires_at,epoch,generated_password) SELECT $1,$2,$3,'Generated HTTP password',false,$4,$5,session_epoch,true FROM domain_security",vec![token_id.into(),(*id).into(),security::token_hash(&password).into(),json!(roles).into(),input.expires_at.into()]).await?;
    audit(
        &tx,
        *id,
        &access,
        "service.password_generated",
        current.revision,
    )
    .await?;
    tx.commit().await?;
    Ok(HttpResponse::Created()
        .json(json!({"uuid":token_id,"password":password,"expires_at":input.expires_at})))
}
/// Revocation leaves ordinary API tokens and isolated Unix credentials intact.
async fn delete_password(
    actor: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
) -> Result<HttpResponse, ApiError> {
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let current = account(&tx, *id).await?;
    let access = manage(&tx, &actor, &current, true, true).await?;
    sql::exec(&tx,"UPDATE service_token SET revoked_at=now() WHERE service_id=$1 AND generated_password AND revoked_at IS NULL",vec![(*id).into()]).await?;
    audit(
        &tx,
        *id,
        &access,
        "service.password_revoked",
        current.revision,
    )
    .await?;
    tx.commit().await?;
    Ok(HttpResponse::NoContent().finish())
}
