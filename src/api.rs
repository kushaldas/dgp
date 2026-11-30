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
}

/// Public representation; this API is operator-only, including all personal data.
#[derive(Serialize)]
struct Person {
    /// Stable external identity.
    uuid: Uuid,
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

/// Configure protected directory routes and public database readiness.
pub fn configure(routes: &mut web::ServiceConfig) {
    routes
        .route("/status", web::get().to(status))
        .route("/ui", web::get().to(landing))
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
                .route("/persons", web::get().to(list))
                .route("/persons", web::post().to(create))
                .route("/persons/{id}", web::get().to(get))
                .route("/persons/{id}", web::put().to(update))
                .route("/persons/{id}", web::delete().to(delete))
                .route("/recycle-bin", web::get().to(list_recycled))
                .route("/recycle-bin/{id}", web::get().to(get_recycled))
                .route("/recycle-bin/{id}/revive", web::post().to(revive)),
        );
}

/// Public readiness checks the actual database path, unlike runtime `/health`.
async fn status(state: web::Data<AppState>) -> HttpResponse {
    let ready = state.db.execute_unprepared("SELECT 1").await.is_ok();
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
        .insert_header(("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'"))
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
    query: ListQuery,
    recycled: bool,
) -> Result<HttpResponse, ApiError> {
    let limit = query.limit.unwrap_or(50);
    if !(1..=100).contains(&limit) {
        return Err(ApiError::Invalid("limit must be between 1 and 100"));
    }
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
    Ok(HttpResponse::Ok().json(serde_json::json!({"items": entries.into_iter().map(Person::from).collect::<Vec<_>>(), "next": next})))
}

/// List active directory records after operator authentication.
async fn list(
    _: Operator,
    state: web::Data<AppState>,
    query: web::Query<ListQuery>,
) -> Result<HttpResponse, ApiError> {
    list_entries(&state, query.into_inner(), false).await
}

/// List recycled records without mixing them into the live directory.
async fn list_recycled(
    _: Operator,
    state: web::Data<AppState>,
    query: web::Query<ListQuery>,
) -> Result<HttpResponse, ApiError> {
    list_entries(&state, query.into_inner(), true).await
}

/// Insert a person and return its stable URL.
async fn create(
    _: Operator,
    state: web::Data<AppState>,
    input: web::Json<PersonInput>,
) -> Result<HttpResponse, ApiError> {
    let person = service::create(&state.db, input.into_inner()).await?;
    Ok(HttpResponse::Created()
        .insert_header((header::LOCATION, format!("/api/v1/persons/{}", person.id)))
        .json(Person::from(person)))
}

/// Read a live entry by immutable UUID.
async fn get(
    _: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
) -> Result<web::Json<Person>, ApiError> {
    Ok(web::Json(service::get(&state.db, *id, false).await?.into()))
}

/// Inspect a recycled entry before deciding whether to revive it.
async fn get_recycled(
    _: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
) -> Result<web::Json<Person>, ApiError> {
    Ok(web::Json(service::get(&state.db, *id, true).await?.into()))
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
    _: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
    revision: web::Query<Revision>,
    input: web::Json<PersonInput>,
) -> Result<web::Json<Person>, ApiError> {
    Ok(web::Json(
        service::update(&state.db, *id, revision.revision, input.into_inner())
            .await?
            .into(),
    ))
}

/// Recycle a live entry; the response carries the new revision.
async fn delete(
    _: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
    revision: web::Query<Revision>,
) -> Result<web::Json<Person>, ApiError> {
    Ok(web::Json(
        service::recycle(&state.db, *id, revision.revision, false)
            .await?
            .into(),
    ))
}

/// Restore the same UUID and attributes from the recycle bin.
async fn revive(
    _: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
    revision: web::Query<Revision>,
) -> Result<web::Json<Person>, ApiError> {
    Ok(web::Json(
        service::recycle(&state.db, *id, revision.revision, true)
            .await?
            .into(),
    ))
}
