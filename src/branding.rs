//! Validated, bounded branding images and an optional operator-supplied stylesheet.

use crate::{api::AppState, auth::Operator, error::ApiError, groups, security, sql};
use sea_orm::{ConnectionTrait, TransactionTrait};
use std::io::Cursor;
use tunnelbana_runtime::actix_web::{HttpResponse, web};

/// Bind image administration under the authenticated version-one scope.
pub fn configure(routes: &mut web::ServiceConfig) {
    routes.service(
        web::resource("/system/domain/image")
            .app_data(web::PayloadConfig::new(262144))
            .route(web::put().to(upload))
            .route(web::delete().to(remove)),
    );
}

/// Validate decoded dimensions and content instead of trusting an extension or MIME header.
pub fn validate(bytes: &[u8]) -> Result<&'static str, ApiError> {
    if bytes.is_empty() || bytes.len() >= 262144 {
        return Err(ApiError::Invalid("image must be smaller than 256 KiB"));
    }
    let mut reader = image::ImageReader::new(Cursor::new(bytes))
        .with_guessed_format()
        .map_err(|_| ApiError::Invalid("invalid image"))?;
    if let Some(format) = reader.format() {
        let mime = match format {
            image::ImageFormat::Png => "image/png",
            image::ImageFormat::Jpeg => "image/jpeg",
            image::ImageFormat::Gif => "image/gif",
            image::ImageFormat::WebP => "image/webp",
            _ => {
                return Err(ApiError::Invalid(
                    "supported images: PNG, JPEG, GIF, SVG and WebP",
                ));
            }
        };
        let mut limits = image::Limits::default();
        limits.max_image_width = Some(1024);
        limits.max_image_height = Some(1024);
        limits.max_alloc = Some(16 * 1024 * 1024);
        reader.limits(limits);
        reader.decode().map_err(|_| {
            ApiError::Invalid("image must decode successfully and be at most 1024 by 1024 pixels")
        })?;
        return Ok(mime);
    }
    validate_svg(bytes)?;
    Ok("image/svg+xml")
}

/// Permit static SVG artwork while rejecting scripts, external references and XML entities.
fn validate_svg(bytes: &[u8]) -> Result<(), ApiError> {
    let text =
        std::str::from_utf8(bytes).map_err(|_| ApiError::Invalid("invalid image encoding"))?;
    let document = roxmltree::Document::parse_with_options(
        text,
        roxmltree::ParsingOptions {
            allow_dtd: false,
            nodes_limit: 4096,
            ..Default::default()
        },
    )
    .map_err(|_| ApiError::Invalid("invalid static SVG"))?;
    let root = document.root_element();
    if root.tag_name().name() != "svg"
        || root.tag_name().namespace() != Some("http://www.w3.org/2000/svg")
    {
        return Err(ApiError::Invalid("SVG root and namespace required"));
    }
    let dimension = |name| {
        root.attribute(name)
            .and_then(|v| v.strip_suffix("px").unwrap_or(v).parse::<f64>().ok())
    };
    let viewbox = root
        .attribute("viewBox")
        .map(|v| {
            v.split(|c: char| c.is_whitespace() || c == ',')
                .filter(|v| !v.is_empty())
                .map(str::parse::<f64>)
                .collect::<Result<Vec<_>, _>>()
        })
        .transpose()
        .map_err(|_| ApiError::Invalid("invalid SVG viewBox"))?;
    let width = dimension("width")
        .or_else(|| viewbox.as_ref().and_then(|v| v.get(2).copied()))
        .ok_or(ApiError::Invalid("SVG width or viewBox required"))?;
    let height = dimension("height")
        .or_else(|| viewbox.as_ref().and_then(|v| v.get(3).copied()))
        .ok_or(ApiError::Invalid("SVG height or viewBox required"))?;
    if !width.is_finite()
        || !height.is_finite()
        || width <= 0.0
        || height <= 0.0
        || width > 1024.0
        || height > 1024.0
    {
        return Err(ApiError::Invalid("SVG must be at most 1024 by 1024 pixels"));
    }
    for node in document.descendants() {
        if node.is_pi() {
            return Err(ApiError::Invalid(
                "SVG processing instructions are not allowed",
            ));
        }
        if !node.is_element() {
            continue;
        }
        if node.tag_name().namespace() != Some("http://www.w3.org/2000/svg")
            || !matches!(
                node.tag_name().name(),
                "svg"
                    | "g"
                    | "path"
                    | "rect"
                    | "circle"
                    | "ellipse"
                    | "line"
                    | "polyline"
                    | "polygon"
                    | "defs"
                    | "linearGradient"
                    | "radialGradient"
                    | "stop"
                    | "clipPath"
                    | "mask"
                    | "title"
                    | "desc"
                    | "text"
                    | "tspan"
                    | "use"
            )
        {
            return Err(ApiError::Invalid(
                "SVG contains an unsupported active element",
            ));
        }
        for attribute in node.attributes() {
            if attribute.name().starts_with("on")
                || attribute.name() == "style"
                || attribute.name() == "base"
                || (attribute.name() == "href" && !attribute.value().starts_with('#'))
                || (attribute.value().contains("url(") && !attribute.value().starts_with("url(#"))
            {
                return Err(ApiError::Invalid("SVG contains active or external content"));
            }
        }
    }
    Ok(())
}

/// Store a validated image for a caller-authorized domain or application owner.
pub async fn store<C: ConnectionTrait>(
    db: &C,
    owner: &str,
    bytes: Vec<u8>,
) -> Result<(), ApiError> {
    let mime = validate(&bytes)?;
    let digest = security::token_hash(&base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        &bytes,
    ));
    sql::exec(db,"INSERT INTO branding_image(owner,mime,data,digest) VALUES($1,$2,$3,$4) ON CONFLICT(owner) DO UPDATE SET mime=excluded.mime,data=excluded.data,digest=excluded.digest",vec![owner.into(),mime.into(),bytes.into(),digest.into()]).await?;
    Ok(())
}

/// Replace the domain logo only after elevated platform authorization.
async fn upload(
    actor: Operator,
    state: web::Data<AppState>,
    bytes: web::Bytes,
) -> Result<HttpResponse, ApiError> {
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let access = actor.access(&tx).await?;
    access.write("domain_admins")?;
    store(&tx, "domain", bytes.to_vec()).await?;
    crate::system::audit(&tx, &access.actor(), "domain.image_upload").await?;
    tx.commit().await?;
    Ok(HttpResponse::NoContent().finish())
}

/// Remove only the domain image; application icons have their own authority boundary.
async fn remove(actor: Operator, state: web::Data<AppState>) -> Result<HttpResponse, ApiError> {
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let access = actor.access(&tx).await?;
    access.write("domain_admins")?;
    sql::exec(
        &tx,
        "DELETE FROM branding_image WHERE owner='domain'",
        vec![],
    )
    .await?;
    crate::system::audit(&tx, &access.actor(), "domain.image_remove").await?;
    tx.commit().await?;
    Ok(HttpResponse::NoContent().finish())
}

/// Serve a public image with MIME pinning and an inert document policy.
pub async fn serve<C: ConnectionTrait>(db: &C, owner: &str) -> Result<HttpResponse, ApiError> {
    let row = sql::one(
        db,
        "SELECT mime,data,digest FROM branding_image WHERE owner=$1",
        vec![owner.into()],
    )
    .await?
    .ok_or(ApiError::NotFound)?;
    let data: Vec<u8> = row.try_get("", "data")?;
    Ok(HttpResponse::Ok()
        .content_type(row.try_get::<String>("", "mime")?)
        .insert_header(("X-Content-Type-Options", "nosniff"))
        .insert_header(("Content-Security-Policy", "default-src 'none'; sandbox"))
        .insert_header(("Cache-Control", "no-cache"))
        .insert_header((
            "ETag",
            format!("\"{}\"", row.try_get::<String>("", "digest")?),
        ))
        .body(data))
}

/// Public domain artwork, separate from directory data.
pub async fn domain_image(state: web::Data<AppState>) -> Result<HttpResponse, ApiError> {
    serve(&state.db, "domain").await
}

/// Return the configured local CSS override, loaded once at startup.
pub async fn override_css(state: web::Data<AppState>) -> HttpResponse {
    HttpResponse::Ok()
        .content_type("text/css; charset=utf-8")
        .insert_header(("Cache-Control", "no-cache"))
        .body(state.override_css.clone())
}
