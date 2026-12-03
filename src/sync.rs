//! Source-scoped SCIM batches with atomic checkpoints and database-enforced ownership.
mod host;

use crate::{
    api::AppState, auth::Operator, domain::PersonInput, error::ApiError, groups, security, sql,
};
use chrono::{DateTime, Utc};
use sea_orm::{ConnectionTrait, DatabaseTransaction, TransactionTrait};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use tunnelbana_runtime::actix_web::{HttpRequest, HttpResponse, web};
use uuid::Uuid;

const ATTRIBUTES: &[&str] = &[
    "name",
    "display_name",
    "legal_name",
    "mail",
    "valid_from",
    "expires_at",
    "description",
    "entry_managed_by",
    "policy",
    "member",
    "posix",
    "ssh_public_keys",
    "passkeys",
    "primary_password",
    "unix_password",
    "application_passwords",
    "radius_secret",
    "certificates",
    "custom_attributes",
];
/// Register source administration under the ordinary authenticated API.
pub fn configure(routes: &mut web::ServiceConfig) {
    routes
        .route("/system/sync", web::get().to(list))
        .route("/system/sync", web::post().to(create))
        .route("/system/sync/{id}", web::get().to(get))
        .route("/system/sync/{id}", web::put().to(update))
        .route("/system/sync/{id}/tokens", web::post().to(token))
        .route("/system/sync/{id}/tokens", web::delete().to(revoke_tokens))
        .route("/system/sync/{id}/force-refresh", web::post().to(refresh))
        .route("/system/sync/{id}/finalise", web::post().to(finalise))
        .route("/system/sync/{id}/terminate", web::post().to(terminate))
        .route("/persons/{id}/sync", web::get().to(person_source));
}
/// Dedicated token authentication and a bounded bulk body; no browser cookies.
pub fn configure_scim(routes: &mut web::ServiceConfig) {
    routes.service(
        web::scope("/scim/v2")
            .app_data(web::JsonConfig::default().limit(2 * 1024 * 1024))
            .route("/SyncState", web::get().to(checkpoint))
            .route("/Bulk", web::post().to(bulk)),
    );
}
/// Public configuration excludes source state and token material.
async fn view<C: ConnectionTrait>(db: &C, id: Uuid) -> Result<Value, ApiError> {
    let row=sql::one(db,"SELECT jsonb_build_object('uuid',id,'name',name,'yield_attributes',yield_attributes,'credential_portal',credential_portal,'revision',revision,'status',status) AS value FROM sync_account WHERE id=$1",vec![id.into()]).await?.ok_or(ApiError::NotFound)?;
    Ok(row.try_get("", "value")?)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewSource {
    name: String,
}
async fn create(
    actor: Operator,
    state: web::Data<AppState>,
    input: web::Json<NewSource>,
) -> Result<HttpResponse, ApiError> {
    let name = PersonInput {
        name: input.name.clone(),
        display_name: "Source".into(),
        legal_name: None,
        mail: vec![],
        valid_from: None,
        expires_at: None,
    }
    .validate()?
    .name;
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    actor.access(&tx).await?.write("system_admins")?;
    let id = Uuid::new_v4();
    sql::exec(
        &tx,
        "INSERT INTO sync_account(id,name) VALUES($1,$2)",
        vec![id.into(), name.into()],
    )
    .await?;
    let result = view(&tx, id).await?;
    tx.commit().await?;
    Ok(HttpResponse::Created().json(result))
}
async fn list(actor: Operator, state: web::Data<AppState>) -> Result<HttpResponse, ApiError> {
    actor.access(&state.db).await?.write("system_admins")?;
    let rows = sql::all(
        &state.db,
        "SELECT id FROM sync_account ORDER BY name LIMIT 1000",
        vec![],
    )
    .await?;
    let mut items = Vec::new();
    for row in rows {
        items.push(view(&state.db, row.try_get("", "id")?).await?);
    }
    Ok(HttpResponse::Ok().json(json!({"items":items})))
}
async fn get(
    actor: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
) -> Result<HttpResponse, ApiError> {
    actor.access(&state.db).await?.write("system_admins")?;
    Ok(HttpResponse::Ok().json(view(&state.db, *id).await?))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    revision: i64,
    yield_attributes: BTreeSet<String>,
    credential_portal: Option<String>,
}
async fn update(
    actor: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
    input: web::Json<Settings>,
) -> Result<HttpResponse, ApiError> {
    if input
        .yield_attributes
        .iter()
        .any(|a| !ATTRIBUTES.contains(&a.as_str()))
    {
        return Err(ApiError::Invalid("unknown yielded attribute"));
    }
    if let Some(portal) = &input.credential_portal {
        let uri =
            url::Url::parse(portal).map_err(|_| ApiError::Invalid("invalid credential portal"))?;
        if portal.len() > 2048
            || uri.scheme() != "https"
            || uri.host_str().is_none()
            || !uri.username().is_empty()
            || uri.password().is_some()
        {
            return Err(ApiError::Invalid("credential portal must use HTTPS"));
        }
    }
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    actor.access(&tx).await?.write("system_admins")?;
    let count=sql::exec(&tx,"UPDATE sync_account SET yield_attributes=$2,credential_portal=$3,revision=revision+1 WHERE id=$1 AND revision=$4 AND status='active'",vec![(*id).into(),json!(input.yield_attributes).into(),input.credential_portal.clone().into(),input.revision.into()]).await?.rows_affected();
    if count != 1 {
        return Err(ApiError::Conflict);
    }
    let result = view(&tx, *id).await?;
    tx.commit().await?;
    Ok(HttpResponse::Ok().json(result))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TokenInput {
    label: String,
}
async fn token(
    actor: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
    input: web::Json<TokenInput>,
) -> Result<HttpResponse, ApiError> {
    if input.label.trim().is_empty()
        || input.label.len() > 128
        || input.label.chars().any(char::is_control)
    {
        return Err(ApiError::Invalid(
            "label must contain 1..128 printable characters",
        ));
    }
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    actor.access(&tx).await?.write("system_admins")?;
    active(&tx, *id).await?;
    let id_token = Uuid::new_v4();
    let value = format!("syn_{}", security::token()?);
    sql::exec(
        &tx,
        "INSERT INTO sync_token(id,source_id,label,token_hash) VALUES($1,$2,$3,$4)",
        vec![
            id_token.into(),
            (*id).into(),
            input.label.clone().into(),
            security::token_hash(&value).into(),
        ],
    )
    .await?;
    tx.commit().await?;
    Ok(HttpResponse::Created().json(json!({"uuid":id_token,"token":value})))
}
async fn revoke_tokens(
    actor: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
) -> Result<HttpResponse, ApiError> {
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    actor.access(&tx).await?.write("system_admins")?;
    active(&tx, *id).await?;
    sql::exec(
        &tx,
        "UPDATE sync_token SET revoked_at=now() WHERE source_id=$1 AND revoked_at IS NULL",
        vec![(*id).into()],
    )
    .await?;
    tx.commit().await?;
    Ok(HttpResponse::NoContent().finish())
}
async fn active<C: ConnectionTrait>(db: &C, id: Uuid) -> Result<(), ApiError> {
    sql::one(
        db,
        "SELECT id FROM sync_account WHERE id=$1 AND status='active'",
        vec![id.into()],
    )
    .await?
    .ok_or(ApiError::NotFound)?;
    Ok(())
}
async fn refresh(
    actor: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
) -> Result<HttpResponse, ApiError> {
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    actor.access(&tx).await?.write("system_admins")?;
    active(&tx, *id).await?;
    sql::exec(
        &tx,
        "UPDATE sync_account SET state=NULL,revision=revision+1 WHERE id=$1",
        vec![(*id).into()],
    )
    .await?;
    let result = view(&tx, *id).await?;
    tx.commit().await?;
    Ok(HttpResponse::Ok().json(result))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Confirmation {
    confirm: String,
    revision: i64,
}
async fn finalise(
    actor: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
    input: web::Json<Confirmation>,
) -> Result<HttpResponse, ApiError> {
    end(actor, &state, *id, input.into_inner(), false).await
}
async fn terminate(
    actor: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
    input: web::Json<Confirmation>,
) -> Result<HttpResponse, ApiError> {
    end(actor, &state, *id, input.into_inner(), true).await
}
async fn end(
    actor: Operator,
    state: &AppState,
    id: Uuid,
    input: Confirmation,
    terminate: bool,
) -> Result<HttpResponse, ApiError> {
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    actor.access(&tx).await?.write("system_admins")?;
    active(&tx, id).await?;
    let current = view(&tx, id).await?;
    if current["name"] != input.confirm || current["revision"] != input.revision {
        return Err(ApiError::Conflict);
    }
    if terminate {
        source_context(&tx, id).await?;
        for row in sql::all(
            &tx,
            "SELECT entry_id FROM sync_entry WHERE source_id=$1",
            vec![id.into()],
        )
        .await?
        {
            remove(&tx, row.try_get("", "entry_id")?).await?;
        }
    } else {
        sql::exec(
            &tx,
            "DELETE FROM sync_entry WHERE source_id=$1",
            vec![id.into()],
        )
        .await?;
    }
    sql::exec(
        &tx,
        "UPDATE sync_token SET revoked_at=now() WHERE source_id=$1",
        vec![id.into()],
    )
    .await?;
    sql::exec(
        &tx,
        "UPDATE sync_account SET status=$2,state=NULL,revision=revision+1 WHERE id=$1",
        vec![
            id.into(),
            if terminate { "terminated" } else { "finalised" }.into(),
        ],
    )
    .await?;
    let result = view(&tx, id).await?;
    tx.commit().await?;
    Ok(HttpResponse::Ok().json(result))
}
async fn person_source(
    actor: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
) -> Result<HttpResponse, ApiError> {
    let access = actor.access(&state.db).await?;
    if access.person != Some(*id) && !access.has("system_admins") {
        return Err(ApiError::Forbidden);
    }
    let value=sql::one(&state.db,"SELECT jsonb_build_object('source',a.name,'credential_portal',a.credential_portal,'yield_attributes',a.yield_attributes) AS value FROM sync_entry e JOIN sync_account a ON a.id=e.source_id WHERE e.entry_id=$1 AND a.status='active'",vec![(*id).into()]).await?.map(|r|r.try_get::<Value>("","value")).transpose()?;
    Ok(HttpResponse::Ok().json(value))
}
/// Authentication never accepts a source identifier in lieu of token possession.
fn token_hash(request: &HttpRequest) -> Result<String, ApiError> {
    let value = request
        .headers()
        .get("Authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .filter(|v| v.starts_with("syn_") && v.len() == 47)
        .ok_or(ApiError::Unauthorized)?;
    Ok(security::token_hash(value))
}
async fn source<C: ConnectionTrait>(db: &C, hash: &str) -> Result<Uuid, ApiError> {
    Ok(sql::one(db,"SELECT a.id FROM sync_token t JOIN sync_account a ON a.id=t.source_id WHERE t.token_hash=$1 AND t.revoked_at IS NULL AND a.status='active'",vec![hash.into()]).await?.ok_or(ApiError::Unauthorized)?.try_get("","id")?)
}
async fn source_context(tx: &DatabaseTransaction, id: Uuid) -> Result<(), ApiError> {
    sql::one(
        tx,
        "SELECT set_config('dgp.sync_source',$1,true)",
        vec![id.to_string().into()],
    )
    .await?;
    Ok(())
}
async fn checkpoint(
    request: HttpRequest,
    state: web::Data<AppState>,
) -> Result<HttpResponse, ApiError> {
    let hash = token_hash(&request)?;
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let id = source(&tx, &hash).await?;
    let row = sql::one(
        &tx,
        "SELECT state,revision FROM sync_account WHERE id=$1",
        vec![id.into()],
    )
    .await?
    .ok_or(ApiError::Unauthorized)?;
    let entries=sql::all(&tx,"SELECT jsonb_build_object('id',e.entry_id,'externalId',e.external_id,'kind',d.kind,'deleted',d.deleted_at IS NOT NULL) AS value FROM sync_entry e JOIN directory_entry d ON d.id=e.entry_id WHERE e.source_id=$1 ORDER BY e.entry_id LIMIT 10001",vec![id.into()]).await?;
    if entries.len() > 10000 {
        return Err(ApiError::Invalid("source exceeds 10000 entries"));
    }
    let entries = entries
        .into_iter()
        .map(|r| r.try_get::<Value>("", "value"))
        .collect::<Result<Vec<_>, _>>()?;
    let response = json!({"source":id,"revision":row.try_get::<i64>("","revision")?,"state":row.try_get::<Option<String>>("","state")?,"entries":entries});
    tx.commit().await?;
    Ok(HttpResponse::Ok()
        .insert_header(("Cache-Control", "no-store"))
        .json(response))
}
#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct Batch {
    schemas: Vec<String>,
    batch_id: Uuid,
    from_state: i64,
    to_state: String,
    #[serde(rename = "Operations")]
    operations: Vec<Operation>,
}
#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct Operation {
    method: String,
    path: String,
    data: Option<Value>,
}
/// One all-or-nothing transaction replaces SCIM's optional partial-success behavior.
async fn bulk(
    request: HttpRequest,
    state: web::Data<AppState>,
    input: web::Json<Batch>,
) -> Result<HttpResponse, ApiError> {
    let hash = token_hash(&request)?;
    let input = input.into_inner();
    if input.schemas != ["urn:ietf:params:scim:api:messages:2.0:BulkRequest"]
        || input.operations.len() > 1000
        || input.to_state.len() > 65536
    {
        return Err(ApiError::Invalid("invalid SCIM batch or bounds"));
    }
    let serialized = serde_json::to_string(&input).map_err(|_| ApiError::Unavailable)?;
    // Password-bearing batches must not leave an offline verifier in the replay ledger.
    let digest = format!(
        "hmac-sha256:{}",
        state
            .secrets
            .name_hash(&format!("dgp:sync-batch:{serialized}"))
    );
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let source_id = source(&tx, &hash).await?;
    if let Some(row) = sql::one(
        &tx,
        "SELECT digest,response FROM sync_batch WHERE source_id=$1 AND id=$2",
        vec![source_id.into(), input.batch_id.into()],
    )
    .await?
    {
        let previous: String = row.try_get("", "digest")?;
        // Pre-import releases stored only metadata batches with an unkeyed digest.
        let matches = previous == digest
            || (!previous.starts_with("hmac-sha256:")
                && previous == security::token_hash(&serialized));
        if !matches {
            return Err(ApiError::Conflict);
        }
        return Ok(HttpResponse::Ok()
            .insert_header(("Cache-Control", "no-store"))
            .json(row.try_get::<Value>("", "response")?));
    }
    let config = view(&tx, source_id).await?;
    if config["revision"] != input.from_state {
        return Err(ApiError::Conflict);
    }
    source_context(&tx, source_id).await?;
    let yielded: BTreeSet<String> = serde_json::from_value(config["yield_attributes"].clone())
        .map_err(|_| ApiError::Unavailable)?;
    let mut seen = BTreeSet::new();
    let mut memberships = Vec::new();
    for operation in &input.operations {
        let (kind, id) = operation_path(&operation.path)?;
        if !seen.insert(id) {
            return Err(ApiError::Invalid("duplicate entry in batch"));
        }
        let owned=sql::one(&tx,"SELECT e.external_id,d.kind,d.deleted_at FROM sync_entry e JOIN directory_entry d ON d.id=e.entry_id WHERE e.entry_id=$1 AND e.source_id=$2",vec![id.into(),source_id.into()]).await?;
        if sql::one(
            &tx,
            "SELECT id FROM directory_entry WHERE id=$1",
            vec![id.into()],
        )
        .await?
        .is_some()
            && owned.is_none()
        {
            return Err(ApiError::Forbidden);
        }
        if owned
            .as_ref()
            .is_some_and(|r| r.try_get::<String>("", "kind").is_ok_and(|k| k != kind))
        {
            return Err(ApiError::Conflict);
        }
        match operation.method.as_str() {
            "DELETE" => {
                if operation.data.is_some() {
                    return Err(ApiError::Invalid("DELETE must not contain data"));
                }
                if owned.is_some() {
                    remove(&tx, id).await?;
                }
            }
            "PUT" => {
                let data = operation
                    .data
                    .as_ref()
                    .ok_or(ApiError::Invalid("SCIM data required"))?;
                let external = data
                    .get("externalId")
                    .and_then(Value::as_str)
                    .filter(|v| !v.is_empty() && v.len() <= 256 && !v.chars().any(char::is_control))
                    .ok_or(ApiError::Invalid("externalId required"))?;
                if owned.as_ref().is_some_and(|r| {
                    r.try_get::<String>("", "external_id")
                        .is_ok_and(|v| v != external)
                }) {
                    return Err(ApiError::Conflict);
                }
                if owned.as_ref().is_some_and(|r| {
                    r.try_get::<Option<DateTime<Utc>>>("", "deleted_at")
                        .is_ok_and(|v| v.is_some())
                }) {
                    return Err(ApiError::Conflict);
                }
                let mut attrs = scim_attributes(kind, data)?;
                let host_attrs = host::take(&mut attrs);
                apply_entry(
                    &tx,
                    &state,
                    id,
                    kind,
                    attrs,
                    &yielded,
                    owned.is_none(),
                    &mut memberships,
                )
                .await?;
                host::apply(&tx, &state, id, kind, host_attrs, &yielded).await?;
                if owned.is_none() {
                    sql::exec(
                        &tx,
                        "INSERT INTO sync_entry(entry_id,source_id,external_id) VALUES($1,$2,$3)",
                        vec![id.into(), source_id.into(), external.into()],
                    )
                    .await?;
                }
            }
            _ => return Err(ApiError::Invalid("only PUT and DELETE are supported")),
        }
    }
    // A source group that holds or delegates high privilege (for example, the owner
    // of a privileged service) is protected like any other: changing its members
    // needs access-control authority, which a source never has. Unchanged member
    // sets still reconcile so routine refreshes keep working.
    let mut protected = Vec::new();
    for (id, _) in &memberships {
        if groups::privileged(&tx, *id).await? {
            let current = sql::all(
                &tx,
                "SELECT member_id FROM directory_edges WHERE group_id=$1",
                vec![(*id).into()],
            )
            .await?
            .iter()
            .map(|row| row.try_get::<Uuid>("", "member_id"))
            .collect::<Result<BTreeSet<_>, _>>()?;
            protected.push((*id, current));
        }
    }
    // Evaluate the final batch graph, including edge reversals between existing
    // groups, without treating edges scheduled for replacement as a cycle.
    for (id, _) in &memberships {
        sql::exec(
            &tx,
            "DELETE FROM group_member WHERE group_id=$1",
            vec![(*id).into()],
        )
        .await?;
    }
    for (id, members) in memberships {
        let mut ids = Vec::new();
        for reference in members {
            let member = Uuid::parse_str(&reference)
                .map_err(|_| ApiError::Invalid("SCIM members must be UUIDs"))?;
            if sql::one(&tx,"SELECT e.entry_id FROM sync_entry e JOIN directory_entry d ON d.id=e.entry_id WHERE e.source_id=$1 AND e.entry_id=$2 AND d.deleted_at IS NULL",vec![source_id.into(),member.into()]).await?.is_none(){return Err(ApiError::Forbidden);}
            ids.push(member);
        }
        if protected
            .iter()
            .any(|(group, current)| *group == id && *current != ids.iter().copied().collect())
        {
            return Err(ApiError::Forbidden);
        }
        replace_members(&tx, id, ids).await?;
    }
    let count: i64 = sql::one(
        &tx,
        "SELECT count(*) AS count FROM sync_entry WHERE source_id=$1",
        vec![source_id.into()],
    )
    .await?
    .ok_or(ApiError::Unavailable)?
    .try_get("", "count")?;
    if count > 10000 {
        return Err(ApiError::Invalid("source exceeds 10000 entries"));
    }
    let revision = input.from_state.checked_add(1).ok_or(ApiError::Conflict)?;
    sql::exec(
        &tx,
        "UPDATE sync_account SET state=$2,revision=$3 WHERE id=$1",
        vec![
            source_id.into(),
            input.to_state.clone().into(),
            revision.into(),
        ],
    )
    .await?;
    let response = json!({"schemas":["urn:ietf:params:scim:api:messages:2.0:BulkResponse"],"batch_id":input.batch_id,"revision":revision,"state":input.to_state});
    sql::exec(
        &tx,
        "INSERT INTO sync_batch(source_id,id,digest,response) VALUES($1,$2,$3,$4)",
        vec![
            source_id.into(),
            input.batch_id.into(),
            digest.into(),
            response.clone().into(),
        ],
    )
    .await?;
    tx.commit().await?;
    Ok(HttpResponse::Ok()
        .insert_header(("Cache-Control", "no-store"))
        .json(response))
}
fn operation_path(path: &str) -> Result<(&'static str, Uuid), ApiError> {
    let (kind, id) = if let Some(id) = path.strip_prefix("/Users/") {
        ("person", id)
    } else if let Some(id) = path.strip_prefix("/Groups/") {
        ("group", id)
    } else {
        return Err(ApiError::Invalid("unsupported SCIM path"));
    };
    Ok((
        kind,
        Uuid::parse_str(id).map_err(|_| ApiError::Invalid("SCIM path requires UUID"))?,
    ))
}
/// Normalize the documented SCIM subset; unsupported fields fail the whole batch.
fn scim_attributes(kind: &str, data: &Value) -> Result<Value, ApiError> {
    let object = data
        .as_object()
        .ok_or(ApiError::Invalid("SCIM data must be an object"))?;
    let allowed = if kind == "person" {
        &[
            "schemas",
            "externalId",
            "userName",
            "displayName",
            "emails",
            "active",
            "urn:dgp:params:scim:schemas:extension:1.0:Account",
        ][..]
    } else {
        &[
            "schemas",
            "externalId",
            "displayName",
            "members",
            "urn:dgp:params:scim:schemas:extension:1.0:Group",
        ][..]
    };
    if object.keys().any(|k| !allowed.contains(&k.as_str())) {
        return Err(ApiError::Invalid("unsupported SCIM attribute"));
    }
    let expected = if kind == "person" {
        "urn:ietf:params:scim:schemas:core:2.0:User"
    } else {
        "urn:ietf:params:scim:schemas:core:2.0:Group"
    };
    let schemas = data["schemas"]
        .as_array()
        .ok_or(ApiError::Invalid("SCIM schemas required"))?;
    if !schemas.iter().any(|v| v == expected)
        || schemas.iter().any(|v| {
            v != expected
                && v != "urn:dgp:params:scim:schemas:extension:1.0:Account"
                && v != "urn:dgp:params:scim:schemas:extension:1.0:Group"
        })
    {
        return Err(ApiError::Invalid("unsupported SCIM schema"));
    }
    let mut attrs = json!({});
    if kind == "person" {
        if let Some(value) = data.get("userName") {
            attrs["name"] = value.clone();
        }
        if let Some(value) = data.get("displayName") {
            attrs["display_name"] = value.clone();
        }
        if let Some(emails) = data.get("emails") {
            let emails = emails
                .as_array()
                .ok_or(ApiError::Invalid("emails must be an array"))?;
            let mut values = Vec::new();
            let mut primary = None;
            for email in emails {
                let value = email["value"]
                    .as_str()
                    .ok_or(ApiError::Invalid("invalid email"))?
                    .to_owned();
                if email.get("primary").is_some_and(|v| v == true) {
                    if primary.replace(value).is_some() {
                        return Err(ApiError::Invalid("multiple primary emails"));
                    }
                } else {
                    values.push(value);
                }
            }
            if let Some(primary) = primary {
                values.insert(0, primary);
            }
            attrs["mail"] = json!(values);
        }
        if let Some(active) = data.get("active") {
            attrs["expires_at"] = match active.as_bool() {
                Some(true) => Value::Null,
                Some(false) => json!("1970-01-01T00:00:00Z"),
                None => return Err(ApiError::Invalid("active must be boolean")),
            };
        }
    } else {
        if let Some(value) = data.get("displayName") {
            attrs["name"] = value.clone();
        }
        if let Some(value) = data.get("members") {
            let members = value
                .as_array()
                .ok_or(ApiError::Invalid("members must be an array"))?
                .iter()
                .map(|v| {
                    v["value"]
                        .as_str()
                        .map(str::to_owned)
                        .ok_or(ApiError::Invalid("invalid member"))
                })
                .collect::<Result<Vec<_>, _>>()?;
            attrs["member"] = json!(members);
        }
    }
    let extension = if kind == "person" {
        "urn:dgp:params:scim:schemas:extension:1.0:Account"
    } else {
        "urn:dgp:params:scim:schemas:extension:1.0:Group"
    };
    if let Some(extra) = data.get(extension) {
        for (key, value) in extra
            .as_object()
            .ok_or(ApiError::Invalid("extension must be an object"))?
        {
            let allowed = if kind == "person" {
                &[
                    "legal_name",
                    "valid_from",
                    "expires_at",
                    "posix",
                    "ssh_public_keys",
                    "unix_password",
                    "primary_password",
                ][..]
            } else {
                &["description", "posix"][..]
            };
            if !allowed.contains(&key.as_str()) || attrs.get(key).is_some() {
                return Err(ApiError::Invalid(
                    "unsupported or duplicate extension attribute",
                ));
            }
            attrs[key] = value.clone();
        }
    }
    Ok(attrs)
}
/// Apply validated metadata inside a caller-owned transaction. Yielded values survive imports.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn apply_entry(
    tx: &DatabaseTransaction,
    state: &AppState,
    id: Uuid,
    kind: &str,
    mut attrs: Value,
    yielded: &BTreeSet<String>,
    new: bool,
    memberships: &mut Vec<(Uuid, Vec<String>)>,
) -> Result<(), ApiError> {
    let object = attrs
        .as_object_mut()
        .ok_or(ApiError::Invalid("attributes must be an object"))?;
    if !new {
        for key in yielded {
            object.remove(key);
        }
    }
    let mut current = if new {
        json!({"name":null,"display_name":null,"legal_name":null,"mail":[],"valid_from":null,"expires_at":null,"description":""})
    } else {
        let query = if kind == "person" {
            "SELECT to_jsonb(p) AS value FROM person p WHERE id=$1 AND deleted_at IS NULL"
        } else {
            "SELECT to_jsonb(g) AS value FROM directory_group g WHERE id=$1 AND deleted_at IS NULL AND NOT builtin"
        };
        sql::one(tx, query, vec![id.into()])
            .await?
            .ok_or(ApiError::Forbidden)?
            .try_get::<Value>("", "value")?
    };
    let allowed = if kind == "person" {
        &[
            "name",
            "display_name",
            "legal_name",
            "mail",
            "valid_from",
            "expires_at",
        ][..]
    } else {
        &["name", "description", "mail", "member"][..]
    };
    for (key, value) in object {
        if !allowed.contains(&key.as_str()) {
            return Err(ApiError::Invalid("unsupported entry attribute"));
        }
        current[key] = value.clone();
    }
    if current["mail"].is_null() {
        current["mail"] = json!([]);
    }
    let input = PersonInput {
        name: current["name"]
            .as_str()
            .ok_or(ApiError::Invalid("name required"))?
            .into(),
        display_name: if kind == "person" {
            current["display_name"]
                .as_str()
                .ok_or(ApiError::Invalid("display_name required"))?
                .into()
        } else {
            "Group".into()
        },
        legal_name: serde_json::from_value(current["legal_name"].clone())
            .map_err(|_| ApiError::Invalid("invalid legal_name"))?,
        mail: serde_json::from_value(current["mail"].clone())
            .map_err(|_| ApiError::Invalid("invalid mail"))?,
        valid_from: serde_json::from_value(current["valid_from"].clone())
            .map_err(|_| ApiError::Invalid("invalid valid_from"))?,
        expires_at: serde_json::from_value(current["expires_at"].clone())
            .map_err(|_| ApiError::Invalid("invalid expires_at"))?,
    }
    .validate_for((!new && kind == "person").then_some(id))?;
    crate::system::reserve(tx, &state.secrets, id, &input.name).await?;
    if kind == "person" {
        sql::exec(tx,if new {"INSERT INTO person(id,name,display_name,legal_name,mail,valid_from,expires_at,revision,created_at,updated_at) VALUES($1,$2,$3,$4,$5,$6,$7,1,now(),now())"} else {"UPDATE person SET name=$2,display_name=$3,legal_name=$4,mail=$5,valid_from=$6,expires_at=$7,name_history=CASE WHEN name<>$2 THEN name_history || to_jsonb(name) ELSE name_history END,revision=revision+1,updated_at=now() WHERE id=$1"},vec![id.into(),input.name.into(),input.display_name.into(),input.legal_name.into(),json!(input.mail).into(),input.valid_from.into(),input.expires_at.into()]).await?;
        sql::exec(tx,"INSERT INTO audit_event(id,person_id,actor,action,revision,occurred_at) SELECT $1,id,COALESCE('sync:' || NULLIF(current_setting('dgp.sync_source',true),''),'declarative'),CASE WHEN revision=1 THEN 'create' ELSE 'update' END,revision,now() FROM person WHERE id=$2",vec![Uuid::new_v4().into(),id.into()]).await?;
    } else {
        let description = if current["description"].is_null() {
            ""
        } else {
            current["description"]
                .as_str()
                .ok_or(ApiError::Invalid("description must be text"))?
        };
        if description.len() > 2048 || description.chars().any(char::is_control) {
            return Err(ApiError::Invalid("invalid description"));
        }
        sql::exec(tx,if new {"INSERT INTO directory_group(id,name,description,mail) VALUES($1,$2,$3,$4)"} else {"UPDATE directory_group SET name=$2,description=$3,mail=$4,revision=revision+1,updated_at=now() WHERE id=$1"},vec![id.into(),input.name.into(),description.into(),json!(input.mail).into()]).await?;
        if let Some(members) = attrs.get("member") {
            let values = if members.is_null() {
                Vec::new()
            } else {
                serde_json::from_value::<Vec<String>>(members.clone())
                    .map_err(|_| ApiError::Invalid("members must be references"))?
            };
            if values.len() > 512 {
                return Err(ApiError::Invalid("maximum 512 direct members"));
            }
            memberships.push((id, values));
        }
        sql::exec(tx,"INSERT INTO directory_audit(id,entry_id,actor,action,revision) SELECT $1,id,COALESCE('sync:' || NULLIF(current_setting('dgp.sync_source',true),''),'declarative'),'sync.apply',revision FROM directory_group WHERE id=$2",vec![Uuid::new_v4().into(),id.into()]).await?;
    }
    Ok(())
}
/// Replace edges and validate the resulting graph before the transaction commits.
pub(crate) async fn replace_members(
    tx: &DatabaseTransaction,
    id: Uuid,
    members: Vec<Uuid>,
) -> Result<(), ApiError> {
    let unique = members.iter().copied().collect::<BTreeSet<_>>();
    if unique.len() != members.len() || unique.len() > 512 || unique.contains(&id) {
        return Err(ApiError::Invalid("invalid or duplicate members"));
    }
    sql::exec(
        tx,
        "DELETE FROM group_member WHERE group_id=$1",
        vec![id.into()],
    )
    .await?;
    for member in unique {
        groups::require_live(tx, member).await?;
        sql::exec(
            tx,
            "INSERT INTO group_member(group_id,member_id) VALUES($1,$2)",
            vec![id.into(), member.into()],
        )
        .await?;
    }
    if groups::memberships(tx, id)
        .await?
        .iter()
        .any(|g| g.uuid == id)
    {
        return Err(ApiError::Invalid("membership would create a cycle"));
    }
    Ok(())
}
/// Soft deletion preserves UUID and namespace reservations and immediately removes access.
pub(crate) async fn remove(tx: &DatabaseTransaction, id: Uuid) -> Result<(), ApiError> {
    let entry = sql::one(
        tx,
        "SELECT kind FROM directory_entry WHERE id=$1 AND deleted_at IS NULL",
        vec![id.into()],
    )
    .await?;
    if let Some(entry) = entry {
        match entry.try_get::<String>("","kind")?.as_str(){
        "person"=>{sql::exec(tx,"UPDATE person SET deleted_at=now(),revision=revision+1,updated_at=now() WHERE id=$1",vec![id.into()]).await?;sql::exec(tx,"INSERT INTO audit_event(id,person_id,actor,action,revision,occurred_at) SELECT $1,id,COALESCE('sync:' || NULLIF(current_setting('dgp.sync_source',true),''),'declarative'),'recycle',revision,now() FROM person WHERE id=$2",vec![Uuid::new_v4().into(),id.into()]).await?;},
        "group"=>{if sql::exec(tx,"UPDATE directory_group SET deleted_at=now(),revision=revision+1,updated_at=now() WHERE id=$1 AND NOT builtin",vec![id.into()]).await?.rows_affected()!=1{return Err(ApiError::Forbidden);}},
        _=>return Err(ApiError::Invalid("unsupported imported kind")),
    }
    }
    Ok(())
}
