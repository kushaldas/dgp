//! Domain settings, immutable name memorials and the public directory projection.

use crate::{
    api::AppState, auth::Operator, domain::EntrySelector, error::ApiError, groups,
    security::Secrets, sql,
};
use chrono::{DateTime, Utc};
use sea_orm::{ConnectionTrait, DatabaseTransaction, TransactionTrait};
use serde::Deserialize;
use serde_json::{Value, json};
use tunnelbana_runtime::actix_web::{HttpRequest, HttpResponse, web};
use uuid::Uuid;

/// Register administrative settings under the versioned authenticated scope.
pub fn configure(routes: &mut web::ServiceConfig) {
    routes
        .route("/system/domain", web::get().to(domain))
        .route("/system/domain", web::put().to(set_domain))
        .route("/system/denied-names", web::get().to(denied_names))
        .route("/system/denied-names", web::put().to(set_denied_names))
        .route("/system/denied-names", web::patch().to(change_denied_names))
        .route("/system/anonymous", web::get().to(anonymous))
        .route("/system/anonymous", web::put().to(set_anonymous))
        .route(
            "/system/breached-passwords",
            web::post().to(import_breaches),
        )
        .route("/system/breached-passwords", web::get().to(list_breaches))
        .route("/public/session", web::get().to(public_session))
        .route("/public/persons", web::get().to(public_people))
        .route("/public/persons/{entry}", web::get().to(public_person))
        .route("/public/groups", web::get().to(public_groups))
        .route("/public/groups/{entry}", web::get().to(public_group));
}

/// Public presentation contains no private settings or directory data.
pub async fn branding(state: web::Data<AppState>) -> Result<HttpResponse, ApiError> {
    let row = sql::one(
        &state.db,
        "SELECT display_name,allow_easter_eggs,EXISTS(SELECT 1 FROM branding_image WHERE owner='domain') AS has_image FROM domain_config",
        vec![],
    )
    .await?
    .ok_or(ApiError::Unavailable)?;
    Ok(HttpResponse::Ok().json(json!({"display_name":row.try_get::<String>("","display_name")?,"allow_easter_eggs":row.try_get::<bool>("","allow_easter_eggs")?,"has_image":row.try_get::<bool>("","has_image")?})))
}

/// Return domain policy to authenticated platform administrators.
async fn domain(actor: Operator, state: web::Data<AppState>) -> Result<HttpResponse, ApiError> {
    if !actor.access(&state.db).await?.has("domain_admins") {
        return Err(ApiError::Forbidden);
    }
    let row = sql::one(&state.db, "SELECT *,EXISTS(SELECT 1 FROM branding_image WHERE owner='domain') AS has_image FROM domain_config", vec![])
        .await?
        .ok_or(ApiError::Unavailable)?;
    Ok(HttpResponse::Ok().json(json!({"display_name":row.try_get::<String>("","display_name")?,"allow_easter_eggs":row.try_get::<bool>("","allow_easter_eggs")?,"has_image":row.try_get::<bool>("","has_image")?,"hmac_name_feature":row.try_get::<bool>("","hmac_names")?,"revision":row.try_get::<i64>("","revision")?,"origin":state.origin})))
}

/// Explicit optimistic replacement of ordinary domain settings.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Domain {
    display_name: String,
    #[serde(default)]
    allow_easter_eggs: bool,
    #[serde(default)]
    hmac_name_feature: bool,
    revision: i64,
}

/// Enable name memorials atomically and protect current names immediately.
async fn set_domain(
    actor: Operator,
    state: web::Data<AppState>,
    input: web::Json<Domain>,
) -> Result<HttpResponse, ApiError> {
    if input.display_name.trim().is_empty()
        || input.display_name.chars().count() > 256
        || input.display_name.chars().any(char::is_control)
    {
        return Err(ApiError::Invalid(
            "display name must be 1..256 printable characters",
        ));
    }
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let access = actor.access(&tx).await?;
    access.write("domain_admins")?;
    let result = sql::exec(&tx,"UPDATE domain_config SET display_name=$1,allow_easter_eggs=$2,hmac_names=$3,revision=revision+1 WHERE revision=$4",vec![input.display_name.clone().into(),input.allow_easter_eggs.into(),input.hmac_name_feature.into(),input.revision.into()]).await?;
    if result.rows_affected() != 1 {
        return Err(ApiError::Conflict);
    }
    if input.hmac_name_feature {
        let rows = sql::all(
            &tx,
            "SELECT id,name FROM directory_entry WHERE kind IN ('person','service')",
            vec![],
        )
        .await?;
        for row in rows {
            remember(
                &tx,
                &state.secrets,
                row.try_get("", "id")?,
                &row.try_get::<String>("", "name")?,
            )
            .await?;
        }
    }
    audit(&tx, &access.actor(), "domain.update").await?;
    tx.commit().await?;
    Ok(HttpResponse::Ok().json(json!({"revision":input.revision+1})))
}

/// Enforce blocked names and preserve existing memorials even when new recording is disabled.
pub async fn reserve<C: ConnectionTrait>(
    db: &C,
    secrets: &Secrets,
    id: Uuid,
    name: &str,
) -> Result<(), ApiError> {
    if sql::one(
        db,
        "SELECT name FROM denied_name WHERE name=$1",
        vec![name.into()],
    )
    .await?
    .is_some()
    {
        return Err(ApiError::Invalid("name is denied by domain policy"));
    }
    let hash = secrets.name_hash(name);
    if let Some(row) = sql::one(
        db,
        "SELECT owner FROM name_memorial WHERE name_hash=$1",
        vec![hash.into()],
    )
    .await?
        && row.try_get::<Uuid>("", "owner")? != id
    {
        return Err(ApiError::Conflict);
    }
    let enabled: bool = sql::one(db, "SELECT hmac_names FROM domain_config", vec![])
        .await?
        .ok_or(ApiError::Unavailable)?
        .try_get("", "hmac_names")?;
    if enabled {
        remember(db, secrets, id, name).await?;
    }
    Ok(())
}

/// Memorial rows have no plaintext name and survive later entry purging.
async fn remember<C: ConnectionTrait>(
    db: &C,
    secrets: &Secrets,
    id: Uuid,
    name: &str,
) -> Result<(), ApiError> {
    let hash = secrets.name_hash(name);
    let row = sql::one(db,"INSERT INTO name_memorial(name_hash,owner) VALUES($1,$2) ON CONFLICT(name_hash) DO UPDATE SET owner=name_memorial.owner RETURNING owner",vec![hash.into(),id.into()]).await?.ok_or(ApiError::Unavailable)?;
    if row.try_get::<Uuid>("", "owner")? != id {
        return Err(ApiError::Conflict);
    }
    Ok(())
}

/// Audit settings without storing personal configuration values in the event stream.
pub(crate) async fn audit(
    tx: &DatabaseTransaction,
    actor: &str,
    action: &str,
) -> Result<(), ApiError> {
    sql::exec(
        tx,
        "INSERT INTO directory_audit(id,entry_id,actor,action,revision) VALUES($1,$2,$3,$4,1)",
        vec![
            Uuid::new_v4().into(),
            Uuid::nil().into(),
            actor.into(),
            action.into(),
        ],
    )
    .await?;
    Ok(())
}

/// List configurable denied names; intrinsic reserved identifiers cannot be removed.
async fn denied_names(
    actor: Operator,
    state: web::Data<AppState>,
) -> Result<HttpResponse, ApiError> {
    if !actor.access(&state.db).await?.has("domain_admins") {
        return Err(ApiError::Forbidden);
    }
    let rows = sql::all(
        &state.db,
        "SELECT name FROM denied_name ORDER BY name LIMIT 4096",
        vec![],
    )
    .await?;
    let names = rows
        .iter()
        .map(|r| r.try_get::<String>("", "name"))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(HttpResponse::Ok().json(
        json!({"names":names,"reserved":["admin","idm_admin","anonymous","root","token","idm_*"]}),
    ))
}
/// Replace the configurable list in one transaction.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Names {
    names: Vec<String>,
}

/// Domain administrators can deny names without changing existing identities.
async fn set_denied_names(
    actor: Operator,
    state: web::Data<AppState>,
    input: web::Json<Names>,
) -> Result<HttpResponse, ApiError> {
    validate_names(&input.names)?;
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let access = actor.access(&tx).await?;
    access.write("domain_admins")?;
    sql::exec(&tx, "DELETE FROM denied_name", vec![]).await?;
    for name in &input.names {
        sql::exec(
            &tx,
            "INSERT INTO denied_name(name) VALUES($1) ON CONFLICT DO NOTHING",
            vec![name.to_ascii_lowercase().into()],
        )
        .await?;
    }
    audit(&tx, &access.actor(), "domain.denied_names").await?;
    tx.commit().await?;
    Ok(HttpResponse::NoContent().finish())
}

/// Anonymous access can be disabled or time-bounded without changing directory content.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Validity {
    valid_from: Option<DateTime<Utc>>,
    expires_at: Option<DateTime<Utc>>,
}

/// Inspect the credential-less reader's current validity window.
async fn anonymous(actor: Operator, state: web::Data<AppState>) -> Result<HttpResponse, ApiError> {
    if !actor.access(&state.db).await?.has("domain_admins") {
        return Err(ApiError::Forbidden);
    }
    let row = sql::one(
        &state.db,
        "SELECT id,valid_from,expires_at FROM service_account WHERE name='anonymous'",
        vec![],
    )
    .await?
    .ok_or(ApiError::Unavailable)?;
    Ok(HttpResponse::Ok().json(json!({"uuid":row.try_get::<Uuid>("","id")?,"name":"anonymous","valid_from":row.try_get::<Option<DateTime<Utc>>>("","valid_from")?,"expires_at":row.try_get::<Option<DateTime<Utc>>>("","expires_at")?})))
}

/// Require platform authority for anonymous visibility changes.
async fn set_anonymous(
    actor: Operator,
    state: web::Data<AppState>,
    input: web::Json<Validity>,
) -> Result<HttpResponse, ApiError> {
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let access = actor.access(&tx).await?;
    access.write("domain_admins")?;
    sql::exec(&tx,"UPDATE service_account SET valid_from=$1,expires_at=$2,revision=revision+1,updated_at=now() WHERE name='anonymous'",vec![input.valid_from.into(),input.expires_at.into()]).await?;
    audit(&tx, &access.actor(), "anonymous.validity").await?;
    tx.commit().await?;
    Ok(HttpResponse::NoContent().finish())
}

/// Public queries have an explicit allowlist, independent of authenticated PII projections.
pub async fn public_access(
    state: &AppState,
    actor: Option<&Operator>,
    request: &HttpRequest,
) -> Result<(), ApiError> {
    if let Some(actor) = actor {
        let access = actor.access(&state.db).await?;
        if access.has("idm_unix_authentication_read") {
            return Ok(());
        }
    } else if request.headers().contains_key("authorization") {
        return Err(ApiError::Unauthorized);
    }
    anonymous_identity(&state.db).await?;
    Ok(())
}

/// Consult the credential-free account's current validity for each public request.
async fn anonymous_identity<C: ConnectionTrait>(db: &C) -> Result<Uuid, ApiError> {
    let row = sql::one(db,"SELECT id FROM service_account WHERE name='anonymous' AND deleted_at IS NULL AND (valid_from IS NULL OR valid_from<=now()) AND (expires_at IS NULL OR expires_at>now())",vec![]).await?.ok_or(ApiError::Unauthorized)?;
    Ok(row.try_get("", "id")?)
}

/// Report public-reader availability without creating a session or elevating it.
async fn public_session(
    request: HttpRequest,
    state: web::Data<AppState>,
) -> Result<HttpResponse, ApiError> {
    // This endpoint deliberately describes anonymous access, not an authenticated
    // caller. Never turn a supplied, possibly invalid bearer into anonymous success.
    if request.headers().contains_key("authorization") {
        return Err(ApiError::Unauthorized);
    }
    let id = anonymous_identity(&state.db).await?;
    Ok(HttpResponse::Ok()
        .json(json!({"uuid":id,"name":"anonymous","authenticated":false,"writable":false})))
}

/// Bounded literal-prefix search with stable UUID pagination.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Page {
    limit: Option<u32>,
    after: Option<Uuid>,
    q: Option<String>,
}

/// Project stable public identities; mail, legal names and history are never selected.
async fn public_list(state: &AppState, page: Page, kind: &str) -> Result<HttpResponse, ApiError> {
    let limit = page.limit.unwrap_or(50);
    if !(1..=100).contains(&limit) {
        return Err(ApiError::Invalid("limit must be 1..100"));
    }
    let q = page.q.unwrap_or_default();
    if q.len() > 64 || !q.is_ascii() {
        return Err(ApiError::Invalid(
            "prefix must be at most 64 ASCII characters",
        ));
    }
    let q = q
        .to_ascii_lowercase()
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_")
        + "%";
    let mut rows = sql::all(&state.db,"SELECT id,name FROM directory_entry WHERE kind=$1 AND deleted_at IS NULL AND name LIKE $2 AND ($3::uuid IS NULL OR id>$3) ORDER BY id LIMIT $4",vec![kind.into(),q.into(),page.after.into(),(i64::from(limit)+1).into()]).await?;
    let next = if rows.len() > limit as usize {
        rows.pop();
        rows.last()
            .map(|r| r.try_get::<Uuid>("", "id"))
            .transpose()?
    } else {
        None
    };
    let mut items = Vec::new();
    for row in rows {
        items.push(public_entry(state, &row.try_get::<Uuid>("", "id")?.to_string(), kind).await?);
    }
    Ok(HttpResponse::Ok().json(json!({"items":items,"next":next})))
}

/// Fetch a public entry by immutable UUID or its current canonical name.
async fn public_entry(state: &AppState, entry: &str, kind: &str) -> Result<Value, ApiError> {
    if entry.len() > 64 {
        return Err(ApiError::NotFound);
    }
    let entry = entry.to_ascii_lowercase();
    let (column, value) = EntrySelector::parse(&entry).bind("id", "name", None);
    let row = sql::one(&state.db,&format!("SELECT id,name FROM directory_entry WHERE kind=$1 AND deleted_at IS NULL AND {column}=$2"),vec![kind.into(),value]).await?.ok_or(ApiError::NotFound)?;
    let id: Uuid = row.try_get("", "id")?;
    let mut result = json!({"uuid":id,"name":row.try_get::<String>("","name")?});
    if kind == "person" {
        let row = sql::one(
            &state.db,
            "SELECT display_name FROM person WHERE id=$1",
            vec![id.into()],
        )
        .await?
        .ok_or(ApiError::NotFound)?;
        result["display_name"] = json!(row.try_get::<String>("", "display_name")?);
        result["memberof"] = json!(groups::memberships(&state.db, id).await?);
    } else {
        let rows = sql::all(&state.db,"SELECT e.id,e.name,e.kind FROM directory_edges m JOIN directory_entry e ON e.id=m.member_id WHERE m.group_id=$1 ORDER BY e.id LIMIT 513",vec![id.into()]).await?;
        let truncated = rows.len() > 512;
        let mut members = Vec::new();
        for row in rows.into_iter().take(512) {
            members.push(json!({"uuid":row.try_get::<Uuid>("","id")?,"name":row.try_get::<String>("","name")?,"kind":row.try_get::<String>("","kind")?}));
        }
        result["members"] = json!(members);
        result["members_truncated"] = json!(truncated);
    }
    Ok(result)
}

/// Public person search uses only the anonymous allowlist.
async fn public_people(
    actor: Option<Operator>,
    request: HttpRequest,
    state: web::Data<AppState>,
    page: web::Query<Page>,
) -> Result<HttpResponse, ApiError> {
    public_access(&state, actor.as_ref(), &request).await?;
    public_list(&state, page.into_inner(), "person").await
}
/// Public person details never inherit ordinary authenticated PII rights.
async fn public_person(
    actor: Option<Operator>,
    request: HttpRequest,
    state: web::Data<AppState>,
    entry: web::Path<String>,
) -> Result<HttpResponse, ApiError> {
    public_access(&state, actor.as_ref(), &request).await?;
    Ok(HttpResponse::Ok().json(public_entry(&state, &entry, "person").await?))
}
/// Public group search exposes identifiers and membership only.
async fn public_groups(
    actor: Option<Operator>,
    request: HttpRequest,
    state: web::Data<AppState>,
    page: web::Query<Page>,
) -> Result<HttpResponse, ApiError> {
    public_access(&state, actor.as_ref(), &request).await?;
    public_list(&state, page.into_inner(), "group").await
}
/// Public group details are safe for unauthenticated name-resolution clients.
async fn public_group(
    actor: Option<Operator>,
    request: HttpRequest,
    state: web::Data<AppState>,
    entry: web::Path<String>,
) -> Result<HttpResponse, ApiError> {
    public_access(&state, actor.as_ref(), &request).await?;
    Ok(HttpResponse::Ok().json(public_entry(&state, &entry, "group").await?))
}

/// Import one-way digests, never a plaintext password database.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Breaches {
    sha256: Vec<String>,
}

/// Administrators can extend, but cannot disable, breached-password rejection.
async fn import_breaches(
    actor: Operator,
    state: web::Data<AppState>,
    input: web::Json<Breaches>,
) -> Result<HttpResponse, ApiError> {
    if input.sha256.len() > 128
        || input
            .sha256
            .iter()
            .any(|hash| hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(ApiError::Invalid(
            "provide at most 128 SHA-256 hexadecimal digests",
        ));
    }
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let access = actor.access(&tx).await?;
    access.write("domain_admins")?;
    for hash in &input.sha256 {
        sql::exec(
            &tx,
            "INSERT INTO breached_password(hash) VALUES($1) ON CONFLICT DO NOTHING",
            vec![hash.to_ascii_lowercase().into()],
        )
        .await?;
    }
    audit(&tx, &access.actor(), "password.breach_import").await?;
    tx.commit().await?;
    Ok(HttpResponse::NoContent().finish())
}

/// Digests are ordered by their primary key, with a bounded opaque-by-value cursor.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BreachPage {
    after: Option<String>,
    limit: Option<u16>,
}

/// Inspect only one page of digest metadata under current domain-admin authority.
async fn list_breaches(
    actor: Operator,
    state: web::Data<AppState>,
    query: web::Query<BreachPage>,
) -> Result<HttpResponse, ApiError> {
    if !actor.access(&state.db).await?.has("domain_admins") {
        return Err(ApiError::Forbidden);
    }
    let limit = query.limit.unwrap_or(100);
    if !(1..=256).contains(&limit)
        || query.after.as_ref().is_some_and(|value| {
            value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit())
        })
    {
        return Err(ApiError::Invalid(
            "limit must be 1..256 and after must be a SHA-256 hexadecimal digest",
        ));
    }
    let after = query.after.as_ref().map(|value| value.to_ascii_lowercase());
    let rows = sql::all(
        &state.db,
        "SELECT hash FROM breached_password WHERE ($1::text IS NULL OR hash>$1) ORDER BY hash LIMIT $2",
        vec![after.into(), (i64::from(limit) + 1).into()],
    ).await?;
    let mut items: Vec<String> = rows
        .iter()
        .map(|row| row.try_get("", "hash"))
        .collect::<Result<_, _>>()?;
    let more = items.len() > usize::from(limit);
    if more {
        items.pop();
    }
    let next_after = if more { items.last().cloned() } else { None };
    Ok(HttpResponse::Ok().json(json!({"items":items,"next_after":next_after})))
}

/// Apply explicit set deltas atomically so concurrent CLI edits cannot lose names.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NameDelta {
    #[serde(default)]
    append: Vec<String>,
    #[serde(default)]
    remove: Vec<String>,
}

/// One bounded identifier contract for replacements and atomic set changes.
fn validate_names(names: &[String]) -> Result<(), ApiError> {
    if names.len() > 4096
        || names.iter().any(|name| {
            name.is_empty()
                || name.len() > 64
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
        })
    {
        return Err(ApiError::Invalid(
            "denied names must be bounded ASCII identifiers",
        ));
    }
    Ok(())
}

/// Serialize only the requested additions/removals with all other directory writes.
async fn change_denied_names(
    actor: Operator,
    state: web::Data<AppState>,
    input: web::Json<NameDelta>,
) -> Result<HttpResponse, ApiError> {
    validate_names(&input.append)?;
    validate_names(&input.remove)?;
    let append: std::collections::BTreeSet<_> = input
        .append
        .iter()
        .map(|name| name.to_ascii_lowercase())
        .collect();
    let remove: std::collections::BTreeSet<_> = input
        .remove
        .iter()
        .map(|name| name.to_ascii_lowercase())
        .collect();
    if !append.is_disjoint(&remove) {
        return Err(ApiError::Invalid(
            "a name cannot be both appended and removed",
        ));
    }
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let access = actor.access(&tx).await?;
    access.write("domain_admins")?;
    for name in remove {
        sql::exec(
            &tx,
            "DELETE FROM denied_name WHERE name=$1",
            vec![name.into()],
        )
        .await?;
    }
    for name in append {
        sql::exec(
            &tx,
            "INSERT INTO denied_name(name) VALUES($1) ON CONFLICT DO NOTHING",
            vec![name.into()],
        )
        .await?;
    }
    let count: i64 = sql::one(&tx, "SELECT count(*) AS count FROM denied_name", vec![])
        .await?
        .ok_or(ApiError::Unavailable)?
        .try_get("", "count")?;
    if count > 4096 {
        return Err(ApiError::Invalid("at most 4096 names may be denied"));
    }
    audit(&tx, &access.actor(), "domain.denied_names").await?;
    tx.commit().await?;
    Ok(HttpResponse::NoContent().finish())
}
