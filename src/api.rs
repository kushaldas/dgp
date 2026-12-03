//! Version-one operator API; see `docs/api.md` for the HTTP contract.

use crate::{
    auth::{BootstrapToken, Operator},
    domain::{AccountStatus, PersonInput, account_status},
    entity::person,
    error::ApiError,
    service,
};
use chrono::{DateTime, Utc};
use sea_orm::{
    ColumnTrait, ConnectionTrait, DatabaseConnection, EntityTrait, QueryFilter, QueryOrder,
    QuerySelect,
};
use serde::{Deserialize, Serialize};
use tunnelbana_runtime::actix_web::{HttpResponse, http::header, middleware, web};
use uuid::Uuid;

/// Shared state injected once into Tunnelbana's Actix route configuration.
pub struct AppState {
    /// Connection pool shared across workers.
    pub db: DatabaseConnection,
    /// Temporary operator credential, never serialized or returned.
    pub token: BootstrapToken,
    /// Domain-separated keys for encrypted credentials and signed session tokens.
    pub secrets: crate::security::Secrets,
    /// Shared, TTL-bounded OAuth and federation replay markers.
    pub replay: std::sync::Arc<crate::replay::ReplayStore>,
    /// Exact HTTPS origin for WebAuthn and browser write requests.
    pub origin: String,
    /// Optional local stylesheet, read only from operator-controlled configuration.
    pub override_css: String,
    /// Trusted local entry assertions, read at startup and explicit reload.
    pub migration_path: std::path::PathBuf,
    /// Relying-party configuration shared by registration and authentication.
    pub webauthn: webauthn_rs::Webauthn,
}

/// Public representation; this API is operator-only, including all personal data.
#[derive(Serialize)]
struct Person {
    /// Stable external identity.
    uuid: Uuid,
    /// Protected emergency identity; this does not bypass authentication or policy.
    builtin: bool,
    /// Canonical login name.
    name: String,
    /// Human-readable name.
    display_name: String,
    /// Restricted personal name.
    legal_name: Option<String>,
    /// Ordered primary address and aliases.
    mail: serde_json::Value,
    /// Previous names, retained on rename.
    name_history: serde_json::Value,
    /// Inclusive validity start.
    valid_from: Option<DateTime<Utc>>,
    /// Exclusive validity end.
    expires_at: Option<DateTime<Utc>>,
    /// Recycle time, when deleted.
    deleted_at: Option<DateTime<Utc>>,
    /// Current lifecycle status, evaluated when read.
    status: AccountStatus,
    /// Required precondition for mutations.
    revision: i64,
    /// Creation time.
    created_at: DateTime<Utc>,
    /// Last mutation time.
    updated_at: DateTime<Utc>,
}

impl From<person::Model> for Person {
    fn from(model: person::Model) -> Self {
        Self {
            status: account_status(
                model.valid_from,
                model.expires_at,
                model.deleted_at,
                Utc::now(),
            ),
            uuid: model.id,
            builtin: crate::domain::builtin_person_name(model.id).is_some(),
            name: model.name,
            display_name: model.display_name,
            legal_name: model.legal_name,
            mail: model.mail,
            name_history: model.name_history,
            valid_from: model.valid_from,
            expires_at: model.expires_at,
            deleted_at: model.deleted_at,
            revision: model.revision,
            created_at: model.created_at,
            updated_at: model.updated_at,
        }
    }
}

/// Apply the same personal-data projection to detail, search and mutation responses.
fn visible(model: person::Model, access: &crate::auth::Access) -> serde_json::Value {
    let id = model.id;
    let mut value = serde_json::json!(Person::from(model));
    if let Some(fields) = value.as_object_mut() {
        if !access.pii(id) {
            fields.remove("legal_name");
            fields.remove("name_history");
        }
        if !access.mail(id) {
            fields.remove("mail");
        }
    }
    value
}

/// Configure protected directory routes and public database readiness.
pub fn configure(routes: &mut web::ServiceConfig) {
    routes.service(
        web::scope("")
            .wrap(crate::observability::HttpObservability)
            // Handlers that set their own values keep them; DefaultHeaders only fills gaps.
            .wrap(
                middleware::DefaultHeaders::new()
                    .add((header::STRICT_TRANSPORT_SECURITY, "max-age=31536000"))
                    .add((header::REFERRER_POLICY, "no-referrer")),
            )
            .configure(configure_routes),
    );
}
/// Keep protocol routes behind the same metadata-only tracing and audit wrapper.
fn configure_routes(routes: &mut web::ServiceConfig) {
    crate::sync::configure_scim(routes);
    routes
        .configure(crate::schema::configure)
        .configure(crate::oidc::protocol_routes)
        .configure(crate::federation::protocol_routes)
        .route("/status", web::get().to(status))
        .route("/branding", web::get().to(crate::system::branding))
        .route(
            "/branding/image",
            web::get().to(crate::branding::domain_image),
        )
        .route(
            "/ui/override.css",
            web::get().to(crate::branding::override_css),
        )
        .route("/ui", web::get().to(landing))
        .route("/ui/app.js", web::get().to(portal_script))
        .route("/ui/style.css", web::get().to(portal_style))
        .route("/ui/{tail:.*}", web::get().to(landing))
        .service(
            web::scope("/api/v1")
                .wrap(
                    middleware::DefaultHeaders::new()
                        .add((header::CACHE_CONTROL, "no-store"))
                        .add(("X-Content-Type-Options", "nosniff")),
                )
                .app_data(
                    web::JsonConfig::default()
                        .limit(16 * 1024)
                        .error_handler(|_, _| {
                            ApiError::Invalid("invalid JSON body (maximum 16384 bytes)").into()
                        }),
                )
                .app_data(
                    web::QueryConfig::default()
                        .error_handler(|_, _| ApiError::Invalid("invalid query parameters").into()),
                )
                .app_data(
                    web::PathConfig::default()
                        .error_handler(|_, _| ApiError::Invalid("invalid UUID").into()),
                )
                .configure(crate::groups::configure)
                .configure(crate::credentials::configure)
                .configure(crate::identify::configure)
                .configure(crate::attestation::configure)
                .configure(crate::login::configure)
                .configure(crate::federation::configure)
                .configure(crate::extensions::configure)
                .configure(crate::services::configure)
                .configure(crate::unix::configure)
                .configure(crate::applications::configure)
                .configure(crate::ldap::configure)
                .configure(crate::radius::configure)
                .configure(crate::certificates::configure)
                .configure(crate::sync::configure)
                .configure(crate::declarative::configure)
                .configure(crate::mail::configure)
                .configure(crate::oidc::configure)
                .configure(crate::system::configure)
                .configure(crate::branding::configure)
                .route("/schema", web::get().to(crate::schema::inspect))
                .route("/persons", web::get().to(list))
                .route("/persons", web::post().to(create))
                .route("/persons/{id}", web::get().to(get))
                .route("/persons/{id}", web::put().to(update))
                .route("/persons/{id}", web::patch().to(patch))
                .route("/persons/{id}", web::delete().to(delete))
                .route("/recycle-bin", web::get().to(list_recycled))
                .route("/recycle-bin/{id}", web::get().to(get_recycled))
                .route("/recycle-bin/{id}/revive", web::post().to(revive)),
        );
}

/// Public readiness checks both authoritative storage dependencies.
async fn status(state: web::Data<AppState>) -> HttpResponse {
    let (database, replay) = tokio::join!(
        state.db.execute_unprepared("SELECT 1"),
        state.replay.ready()
    );
    let ready = database.is_ok() && replay;
    let mut response = if ready {
        HttpResponse::Ok()
    } else {
        HttpResponse::ServiceUnavailable()
    };
    response
        .insert_header((header::CACHE_CONTROL, "no-store"))
        .json(ready)
}

/// A simple public entry page; it never includes directory data or credentials.
async fn landing() -> HttpResponse {
    HttpResponse::Ok().insert_header((header::CONTENT_TYPE, "text/html; charset=utf-8"))
        .insert_header(("Content-Security-Policy", "default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"))
        .body(include_str!("../web/index.html"))
}

/// Bounds and stable UUID cursor for live and recycled directory lists.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListQuery {
    /// At most 100 records; defaults to 50.
    limit: Option<u64>,
    /// Exclusive UUID cursor returned by the previous page.
    after: Option<Uuid>,
    /// Case-insensitive literal login-name prefix.
    q: Option<String>,
}

/// Query shared by both collections, with bounded output and escaped LIKE values.
async fn list_entries(
    state: &AppState,
    actor: &Operator,
    query: ListQuery,
    recycled: bool,
) -> Result<HttpResponse, ApiError> {
    let access = actor.access(&state.db).await?;
    if recycled && !access.has("idm_recycle_bin_admins") {
        return Err(ApiError::Forbidden);
    }
    let limit = query.limit.unwrap_or(50);
    if !(1..=100).contains(&limit) {
        return Err(ApiError::Invalid("limit must be between 1 and 100"));
    }
    let limit = limit
        .min(access.policy.limit_search_max_results.into())
        .min(access.policy.limit_search_max_filter_test.into());
    let mut select = person::Entity::find().filter(if recycled {
        person::Column::DeletedAt.is_not_null()
    } else {
        person::Column::DeletedAt.is_null()
    });
    if let Some(after) = query.after {
        select = select.filter(person::Column::Id.gt(after));
    }
    if let Some(q) = query.q {
        if q.len() > 64 || !q.is_ascii() {
            return Err(ApiError::Invalid(
                "q must contain at most 64 ASCII characters",
            ));
        }
        let escaped = q
            .to_ascii_lowercase()
            .replace('\\', "\\\\")
            .replace('%', "\\%")
            .replace('_', "\\_");
        select = select.filter(person::Column::Name.like(format!("{escaped}%")));
    }
    let mut entries = select
        .order_by_asc(person::Column::Id)
        .limit(limit + 1)
        .all(&state.db)
        .await?;
    let next = if entries.len() > limit as usize {
        entries.pop();
        entries.last().map(|person| person.id)
    } else {
        None
    };
    Ok(HttpResponse::Ok().json(serde_json::json!({"items": entries.into_iter().map(|person| visible(person, &access)).collect::<Vec<_>>(), "next": next})))
}

/// List active directory records after operator authentication.
async fn list(
    actor: Operator,
    state: web::Data<AppState>,
    query: web::Query<ListQuery>,
) -> Result<HttpResponse, ApiError> {
    list_entries(&state, &actor, query.into_inner(), false).await
}

/// List recycled records without mixing them into the live directory.
async fn list_recycled(
    actor: Operator,
    state: web::Data<AppState>,
    query: web::Query<ListQuery>,
) -> Result<HttpResponse, ApiError> {
    list_entries(&state, &actor, query.into_inner(), true).await
}

/// Insert a person and return its stable URL.
async fn create(
    actor: Operator,
    state: web::Data<AppState>,
    input: web::Json<PersonInput>,
) -> Result<HttpResponse, ApiError> {
    let person = service::create(&state.db, &actor, &state.secrets, input.into_inner()).await?;
    Ok(HttpResponse::Created()
        .insert_header((header::LOCATION, format!("/api/v1/persons/{}", person.id)))
        .json(visible(person, &actor.access(&state.db).await?)))
}

/// Read a live entry by immutable UUID.
async fn get(
    actor: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
) -> Result<web::Json<serde_json::Value>, ApiError> {
    Ok(web::Json(visible(
        service::get(&state.db, *id, false).await?,
        &actor.access(&state.db).await?,
    )))
}

/// Inspect a recycled entry before deciding whether to revive it.
async fn get_recycled(
    actor: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
) -> Result<web::Json<serde_json::Value>, ApiError> {
    let access = actor.access(&state.db).await?;
    if !access.has("idm_recycle_bin_admins") {
        return Err(ApiError::Forbidden);
    }
    Ok(web::Json(visible(
        service::get(&state.db, *id, true).await?,
        &access,
    )))
}

/// Revision precondition used for all mutations of existing entries.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Revision {
    /// Revision returned by the last GET; stale values cause HTTP 409.
    revision: i64,
}

/// Replace editable fields; require the previous revision in the query string.
async fn update(
    actor: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
    revision: web::Query<Revision>,
    input: web::Json<PersonInput>,
) -> Result<web::Json<serde_json::Value>, ApiError> {
    Ok(web::Json(visible(
        service::update(
            &state.db,
            &actor,
            &state.secrets,
            *id,
            revision.revision,
            input.into_inner(),
        )
        .await?,
        &actor.access(&state.db).await?,
    )))
}

/// Change supplied fields without making clients round-trip hidden personal data.
async fn patch(
    actor: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
    revision: web::Query<Revision>,
    input: web::Json<serde_json::Value>,
) -> Result<web::Json<serde_json::Value>, ApiError> {
    let current = service::get(&state.db, *id, false).await?;
    // Bind the read too: a caller's future revision must not match an intervening
    // write while we carry old, omitted attributes into the existing update path.
    if current.revision != revision.revision {
        return Err(ApiError::Conflict);
    }
    let merged = crate::domain::overlay_metadata(
        serde_json::json!({
            "name":current.name, "display_name":current.display_name,
            "legal_name":current.legal_name, "mail":current.mail,
            "valid_from":current.valid_from, "expires_at":current.expires_at,
        }),
        input.into_inner(),
    )?;
    let input =
        serde_json::from_value(merged).map_err(|_| ApiError::Invalid("invalid person metadata"))?;
    // The existing writer rechecks current authority, source ownership and this
    // exact revision in its transaction before applying any field or audit event.
    update(actor, state, id, revision, web::Json(input)).await
}

/// Recycle a live entry; the response carries the new revision.
async fn delete(
    actor: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
    revision: web::Query<Revision>,
) -> Result<web::Json<serde_json::Value>, ApiError> {
    Ok(web::Json(visible(
        service::recycle(&state.db, &actor, *id, revision.revision, false).await?,
        &actor.access(&state.db).await?,
    )))
}

/// Restore the same UUID and attributes from the recycle bin.
async fn revive(
    actor: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
    revision: web::Query<Revision>,
) -> Result<web::Json<serde_json::Value>, ApiError> {
    Ok(web::Json(visible(
        service::recycle(&state.db, &actor, *id, revision.revision, true).await?,
        &actor.access(&state.db).await?,
    )))
}

/// Serve the small portal client without external scripts or dependencies.
async fn portal_script() -> HttpResponse {
    HttpResponse::Ok()
        .insert_header((header::CONTENT_TYPE, "text/javascript; charset=utf-8"))
        .insert_header((header::CACHE_CONTROL, "no-cache"))
        .body(include_str!("../web/app.js"))
}
/// Keep the portal's white, responsive design in a same-origin stylesheet.
async fn portal_style() -> HttpResponse {
    HttpResponse::Ok()
        .insert_header((header::CONTENT_TYPE, "text/css; charset=utf-8"))
        .insert_header((header::CACHE_CONTROL, "no-cache"))
        .body(include_str!("../web/style.css"))
}
