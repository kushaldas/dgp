//! Versioned API discovery and self-hosted interactive documentation.

use crate::{auth::Operator, error::ApiError};
use tunnelbana_runtime::actix_web::{HttpResponse, web};

/// Bind public schema documentation independently of authenticated directory data.
pub fn configure(routes: &mut web::ServiceConfig) {
    routes
        .route("/openapi.json", web::get().to(openapi))
        .route("/docs", web::get().to(index))
        .route("/docs/", web::get().to(index))
        .route("/docs/swagger-ui-bundle.js", web::get().to(bundle))
        .route("/docs/swagger-ui.css", web::get().to(style))
        .route("/docs/init.js", web::get().to(init));
}
/// Return the checked-in specification used by the CLI and Swagger UI.
async fn openapi() -> HttpResponse {
    HttpResponse::Ok()
        .content_type("application/json")
        .body(include_str!("../docs/openapi.json"))
}
/// Keep the documentation UI entirely same-origin, including its schema validator.
async fn index() -> HttpResponse {
    HttpResponse::Ok().content_type("text/html; charset=utf-8")
        .insert_header(("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'"))
        .body(include_str!("../web/docs.html"))
}
/// Serve a pinned Swagger release rather than loading executable code from a CDN.
async fn bundle() -> HttpResponse {
    HttpResponse::Ok()
        .content_type("text/javascript")
        .body(include_str!("../web/vendor/swagger-ui-bundle.js"))
}
/// Swagger's accompanying styles retain a light documentation background.
async fn style() -> HttpResponse {
    HttpResponse::Ok()
        .content_type("text/css")
        .body(include_str!("../web/vendor/swagger-ui.css"))
}
/// Initialization explicitly disables remote validation and persistent authorization.
async fn init() -> HttpResponse {
    HttpResponse::Ok()
        .content_type("text/javascript")
        .body(include_str!("../web/docs-init.js"))
}
/// Authenticated schema inspection describes only the supported structured entries.
pub async fn inspect(
    actor: Operator,
    state: web::Data<crate::api::AppState>,
) -> Result<HttpResponse, ApiError> {
    let schema: serde_json::Value = serde_json::from_str(include_str!("../docs/openapi.json"))
        .map_err(|_| ApiError::Unavailable)?;
    actor.access(&state.db).await?;
    let mut definitions = schema["components"]["schemas"].clone();
    let fields = definitions.as_object_mut().ok_or(ApiError::Unavailable)?;
    fields.extend(crate::extensions::inspect(&state.db).await?);
    Ok(HttpResponse::Ok().json(definitions))
}
