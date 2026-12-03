//! HTTP protocol boundaries and credential-bound, single-use OAuth artifacts.
//!
//! All issuance and grant inspection occurs under the directory graph lock.
//! Client authentication and other cheap request validation happen first, so an
//! unauthenticated caller cannot hold or queue on that lock.
//! Token claims are data, never a substitute for the original live credential.
pub(super) mod device;
mod service_grants;

use super::*;
use crate::auth::Access;
use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::Duration;
use grindvakt::{AuthorizationRequest, OAuthError, OAuthErrorCode, provider::AuthorizedClaims};
use sea_orm::{DatabaseTransaction, DbErr};
use std::{sync::LazyLock, time::Duration as StdDuration};
use tunnelbana_runtime::actix_web::{
    HttpRequest, ResponseError,
    cookie::{Cookie, SameSite},
    http::StatusCode,
};

/// Bind protocol endpoints outside the directory's Bearer-token extractor.
pub fn configure(routes: &mut web::ServiceConfig) {
    routes.service(
        web::scope("/oauth2")
            .app_data(web::PayloadConfig::new(16384))
            .app_data(web::JsonConfig::default().limit(16384))
            .wrap(
                tunnelbana_runtime::actix_web::middleware::DefaultHeaders::new()
                    .add(("Cache-Control", "no-store"))
                    .add(("X-Content-Type-Options", "nosniff")),
            )
            .route("/authorise", web::get().to(authorize))
            .route("/resume", web::post().to(resume))
            .route("/consent", web::post().to(consent))
            .route("/device_authorization", web::post().to(device::authorize))
            .route("/device/preview", web::post().to(device::preview))
            .route("/device/decision", web::post().to(device::decide))
            .route("/token", web::post().to(token))
            .route(
                "/token",
                web::method(tunnelbana_runtime::actix_web::http::Method::OPTIONS).to(preflight),
            )
            .route("/token/introspect", web::post().to(introspect))
            .route("/token/revoke", web::post().to(revoke))
            .route("/openid/{name}/token", web::post().to(federation_token))
            .route(
                "/openid/{name}/.well-known/openid-federation",
                web::get().to(federation_entity_configuration),
            )
            .route(
                "/openid/{name}/.well-known/openid-configuration",
                web::get().to(discovery),
            )
            .route(
                "/openid/{name}/.well-known/oauth-authorization-server",
                web::get().to(discovery),
            )
            .route(
                "/openid/{name}/.well-known/webfinger",
                web::get().to(webfinger),
            )
            .route("/openid/{name}/public_key.jwk", web::get().to(jwks))
            .route("/openid/{name}/image", web::get().to(image))
            .route("/openid/{name}/userinfo", web::get().to(userinfo))
            .route("/openid/{name}/userinfo", web::post().to(userinfo))
            .route(
                "/openid/{name}/userinfo",
                web::method(tunnelbana_runtime::actix_web::http::Method::OPTIONS)
                    .to(userinfo_preflight),
            ),
    );
}

/// Client deletion also removes the public image route immediately.
async fn image(
    state: web::Data<AppState>,
    name: web::Path<String>,
) -> Result<HttpResponse, ApiError> {
    let app = application(&state.db, &state, &name).await?;
    crate::branding::serve(&state.db, &format!("oauth:{}", app.id)).await
}
/// OAuth errors retain protocol codes; internal errors never disclose database data.
#[derive(Debug, thiserror::Error)]
enum Error {
    #[error("invalid target resource")]
    Target,
    #[error("invalid access token")]
    Bearer,
    #[error("{0}")]
    Protocol(#[from] OAuthError),
    #[error("{0}")]
    Directory(#[from] ApiError),
}
impl From<DbErr> for Error {
    fn from(e: DbErr) -> Self {
        Self::Directory(e.into())
    }
}
impl ResponseError for Error {
    fn status_code(&self) -> StatusCode {
        match self {
            Self::Target => StatusCode::BAD_REQUEST,
            Self::Bearer => StatusCode::UNAUTHORIZED,
            Self::Protocol(e) => {
                StatusCode::from_u16(e.code.http_status()).unwrap_or(StatusCode::BAD_REQUEST)
            }
            Self::Directory(ApiError::Unavailable) => StatusCode::SERVICE_UNAVAILABLE,
            Self::Directory(ApiError::RateLimited) => StatusCode::TOO_MANY_REQUESTS,
            Self::Directory(_) => StatusCode::BAD_REQUEST,
        }
    }
    fn error_response(&self) -> HttpResponse {
        match self {
            Self::Bearer => HttpResponse::Unauthorized()
                .insert_header(("Cache-Control", "no-store"))
                .insert_header(("WWW-Authenticate", "Bearer error=\"invalid_token\""))
                .json(json!({"error":"invalid_token"})),
            Self::Target => HttpResponse::BadRequest()
                .insert_header(("Cache-Control", "no-store"))
                .json(json!({"error":"invalid_target"})),
            Self::Protocol(e) => response(e.to_response()),
            Self::Directory(ApiError::Unavailable) => HttpResponse::ServiceUnavailable()
                .insert_header(("Cache-Control", "no-store"))
                .json(json!({"error":"temporarily_unavailable"})),
            Self::Directory(ApiError::RateLimited) => HttpResponse::TooManyRequests()
                .insert_header(("Cache-Control", "no-store"))
                .insert_header(("Retry-After", "60"))
                .json(json!({"error":"temporarily_unavailable"})),
            Self::Directory(_) => HttpResponse::BadRequest()
                .insert_header(("Cache-Control", "no-store"))
                .json(json!({"error":"invalid_grant"})),
        }
    }
}
/// Browser authorization starts are unauthenticated and may create pending rows.
/// Bound each peer (IPv6 by /64). No global bucket: one client must not be able
/// to refuse every other user's sign-in.
static AUTHORIZE_PEERS: LazyLock<admission::Window> =
    LazyLock::new(|| admission::Window::new(600, StdDuration::from_secs(60), 65536));

fn peer(http: &HttpRequest) -> Option<std::net::IpAddr> {
    http.peer_addr().map(|address| address.ip())
}
fn response(value: grindvakt::Response) -> HttpResponse {
    let mut r =
        HttpResponse::build(StatusCode::from_u16(value.status).unwrap_or(StatusCode::BAD_REQUEST));
    for (k, v) in value.headers {
        r.insert_header((k, v));
    }
    r.insert_header(("Cache-Control", "no-store"))
        .body(value.body)
}
fn invalid() -> Error {
    OAuthError::invalid_grant("grant is no longer valid").into()
}
fn pairs(body: &str) -> Result<Vec<(String, String)>, Error> {
    if body.len() > 16384 {
        return Err(OAuthError::invalid_request("request too large").into());
    }
    let pairs: Vec<_> = url::form_urlencoded::parse(body.as_bytes())
        .into_owned()
        .collect();
    let mut seen = BTreeSet::new();
    for (k, _) in &pairs {
        if !seen.insert(k) {
            return Err(OAuthError::invalid_request("duplicate parameter").into());
        }
    }
    Ok(pairs)
}
fn param<'a>(form: &'a [(String, String)], name: &str) -> Option<&'a str> {
    form.iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}
fn auth_header(req: &HttpRequest) -> Result<Option<&str>, Error> {
    let mut values = req.headers().get_all("authorization");
    let first = values.next();
    if values.next().is_some() {
        return Err(OAuthError::invalid_client("ambiguous authorization").into());
    }
    first
        .map(|v| {
            v.to_str()
                .map_err(|_| OAuthError::invalid_client("invalid authorization").into())
        })
        .transpose()
}
/// Extract only a routing hint. The protocol engine subsequently authenticates it.
fn client_hint(req: &HttpRequest, form: &[(String, String)]) -> Result<String, Error> {
    if let Some(header) = auth_header(req)? {
        let encoded = header
            .split_once(' ')
            .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("Basic"))
            .map(|(_, value)| value)
            .ok_or_else(|| OAuthError::invalid_client("Basic authentication required"))?;
        let decoded = String::from_utf8(
            STANDARD
                .decode(encoded)
                .map_err(|_| OAuthError::invalid_client("invalid Basic credentials"))?,
        )
        .map_err(|_| OAuthError::invalid_client("invalid Basic credentials"))?;
        let (id, _) = decoded
            .split_once(':')
            .ok_or_else(|| OAuthError::invalid_client("invalid Basic credentials"))?;
        let id = url::form_urlencoded::parse(format!("id={id}").as_bytes())
            .next()
            .map(|(_, v)| v.into_owned())
            .ok_or_else(|| OAuthError::invalid_client("missing client"))?;
        if param(form, "client_id").is_some_and(|v| v != id) {
            return Err(OAuthError::invalid_client("conflicting client identity").into());
        }
        Ok(id)
    } else {
        param(form, "client_id")
            .map(str::to_owned)
            .ok_or_else(|| OAuthError::invalid_client("missing client").into())
    }
}
/// Pin a `private_key_jwt` assertion to the exact token endpoint before Grindvakt sees it.
///
/// Grindvakt also accepts the issuer as audience. A signed request object has the
/// issuer as its audience, so accepting it here would let an RP's request object
/// double as a client assertion. Explicitly typed JWTs for other purposes are refused.
fn check_client_assertion(form: &[(String, String)], token_endpoint: &str) -> Result<(), Error> {
    let Some(assertion) = param(form, "client_assertion") else {
        return Ok(());
    };
    let rejected = || Error::from(OAuthError::invalid_client("invalid client assertion"));
    let decode = |part: Option<&str>| -> Result<Value, Error> {
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(part.ok_or_else(rejected)?)
            .map_err(|_| rejected())?;
        serde_json::from_slice(&bytes).map_err(|_| rejected())
    };
    let mut parts = assertion.split('.');
    let header = decode(parts.next())?;
    let claims = decode(parts.next())?;
    if let Some(typ) = header.get("typ") {
        let typ = typ.as_str().ok_or_else(rejected)?.to_ascii_lowercase();
        let typ = typ.strip_prefix("application/").unwrap_or(&typ);
        if !matches!(typ, "jwt" | "client-authentication+jwt") {
            return Err(rejected());
        }
    }
    let audience_ok = match claims.get("aud") {
        Some(Value::String(value)) => value == token_endpoint,
        Some(Value::Array(values)) => {
            !values.is_empty()
                && values
                    .iter()
                    .all(|value| value.as_str() == Some(token_endpoint))
        }
        _ => false,
    };
    if !audience_ok {
        return Err(rejected());
    }
    Ok(())
}
async fn discovery(
    state: web::Data<AppState>,
    name: web::Path<String>,
) -> Result<HttpResponse, Error> {
    let app = application(&state.db, &state, &name).await?;
    let (mut provider, _) = provider(&state.db, &state, &app).await?;
    if let Some(federation) = &app.config.federation {
        provider.metadata.authorization_endpoint =
            format!("{}/ui/oauth2?op={}", state.origin, app.name);
        provider.metadata.token_endpoint = format!("{}/token", app.issuer(&state));
        // Retain the explicit registration's actual authentication method.
        if federation.automatic_registration {
            provider.metadata.subject_types_supported = vec!["public".into(), "pairwise".into()];
            provider
                .metadata
                .token_endpoint_auth_methods_supported
                .push(grindvakt::client::AUTH_PRIVATE_KEY_JWT.into());
            provider.metadata.extra.remove("introspection_endpoint");
            provider.metadata.extra.remove("revocation_endpoint");
        }
        provider.metadata.extra.insert(
            "client_registration_types_supported".into(),
            if federation.automatic_registration {
                json!(["explicit", "automatic"])
            } else {
                json!(["explicit"])
            },
        );
        provider.metadata.request_parameter_supported = federation.automatic_registration;
    }
    Ok(HttpResponse::Ok()
        .insert_header(("Access-Control-Allow-Origin", "*"))
        .json(provider.discovery_document()))
}

/// Serve the signed self-issued OP entity configuration for an enabled federation issuer.
async fn federation_entity_configuration(
    state: web::Data<AppState>,
    name: web::Path<String>,
) -> Result<HttpResponse, Error> {
    let app = application(&state.db, &state, &name).await?;
    let statement = entity_configuration(&state.db, &state, &app).await?;
    Ok(HttpResponse::Ok()
        .insert_header(("Content-Type", "application/entity-statement+jwt"))
        .body(statement))
}
async fn webfinger(
    state: web::Data<AppState>,
    name: web::Path<String>,
) -> Result<HttpResponse, Error> {
    let app = application(&state.db, &state, &name).await?;
    let issuer = format!("{}/oauth2/openid/{}", state.origin, app.name);
    Ok(HttpResponse::Ok().json(json!({"subject":issuer,"links":[{"rel":"http://openid.net/specs/connect/1.0/issuer","href":issuer}]})))
}
async fn jwks(state: web::Data<AppState>, name: web::Path<String>) -> Result<HttpResponse, Error> {
    let app = application(&state.db, &state, &name).await?;
    let rows=sql::all(&state.db,"SELECT public_jwk FROM oauth_key WHERE client_id=$1 AND NOT signing_revoked AND activate_at<=now() ORDER BY activate_at DESC LIMIT 128",vec![app.id.into()]).await?;
    let mut keys = Vec::new();
    for row in rows {
        keys.push(row.try_get::<Value>("", "public_jwk")?);
    }
    Ok(HttpResponse::Ok()
        .insert_header(("Access-Control-Allow-Origin", "*"))
        .json(json!({"keys":keys})))
}

/// Released claims are rebuilt from current directory state on every refresh/read.
async fn claims<C: ConnectionTrait>(
    db: &C,
    state: &AppState,
    app: &Application,
    access: &Access,
    memberships: &BTreeSet<Uuid>,
    scopes: &BTreeSet<String>,
) -> Result<BTreeMap<String, Value>, ApiError> {
    let id = access.person.ok_or(ApiError::Forbidden)?;
    let row = sql::one(
        db,
        "SELECT name,display_name,mail FROM dgp_live_account WHERE id=$1",
        vec![id.into()],
    )
    .await?
    .ok_or(ApiError::Unauthorized)?;
    let host = url::Url::parse(&state.origin)
        .map_err(|_| ApiError::Unavailable)?
        .host_str()
        .ok_or(ApiError::Unavailable)?
        .to_string();
    let mut result = BTreeMap::new();
    if scopes.contains("profile") {
        let name: String = row.try_get("", "name")?;
        result.insert(
            "name".into(),
            json!(row.try_get::<String>("", "display_name")?),
        );
        result.insert(
            "preferred_username".into(),
            json!(if app.config.short_username {
                name
            } else {
                format!("{name}@{host}")
            }),
        );
    }
    if scopes.contains("email") {
        let mail: Value = row.try_get("", "mail")?;
        if let Some(value) = mail.get(0) {
            result.insert("email".into(), value.clone());
            result.insert("email_verified".into(), json!(false));
        }
    }
    if scopes.contains("groups") || scopes.contains("groups_name") || scopes.contains("groups_spn")
    {
        let groups = groups::memberships(db, id).await?;
        let values: Vec<_> = groups
            .into_iter()
            .filter(|g| memberships.contains(&g.uuid))
            .map(|g| {
                if scopes.contains("groups") {
                    json!({"uuid":g.uuid,"spn":format!("{}@{host}",g.name)})
                } else if scopes.contains("groups_spn") {
                    json!(format!("{}@{host}", g.name))
                } else {
                    json!(g.name)
                }
            })
            .collect();
        result.insert("groups".into(), json!(values));
    }
    if scopes.contains("ssh_publickeys") {
        let rows = sql::all(
            db,
            "SELECT public_key FROM ssh_public_key WHERE entry_id=$1 ORDER BY label LIMIT 64",
            vec![id.into()],
        )
        .await?;
        let mut keys = Vec::new();
        for row in rows {
            keys.push(row.try_get::<String>("", "public_key")?);
        }
        result.insert("ssh_publickeys".into(), json!(keys));
    }
    for (name, claim) in &app.config.claim_map {
        let values: BTreeSet<_> = claim
            .groups
            .iter()
            .filter(|(g, _)| memberships.contains(g))
            .flat_map(|(_, v)| v.iter().cloned())
            .collect();
        if !values.is_empty() {
            let values: Vec<_> = values.into_iter().collect();
            result.insert(
                name.clone(),
                match claim.join.as_str() {
                    "csv" => json!(values.join(",")),
                    "ssv" => json!(values.join(" ")),
                    _ => json!(values),
                },
            );
        }
    }
    Ok(result)
}
fn requested(req: &AuthorizationRequest) -> BTreeSet<String> {
    req.scope.split_whitespace().map(str::to_owned).collect()
}
async fn check_request(
    provider: &Provider,
    app: &Application,
    req: &AuthorizationRequest,
) -> Result<(), Error> {
    provider.validate_authorization_request(req).await?;
    if req.response_type != "code"
        || req.response_mode.as_deref().is_some_and(|m| m != "query")
        || !req.resources.is_empty()
    {
        return Err(
            OAuthError::invalid_request("only code/query authorization is supported").into(),
        );
    }
    // A federated RP is not an administrator-reviewed client; its codes are
    // always bound to S256 PKCE regardless of the template's setting.
    if (app.config.pkce_required || req.client_id != app.name)
        && (req.code_challenge.is_none() || req.code_challenge_method.as_deref() != Some("S256"))
    {
        return Err(OAuthError::invalid_request("S256 PKCE required").into());
    }
    if let Some(value) = req.extra.get("max_age") {
        let age = value
            .parse::<u64>()
            .map_err(|_| OAuthError::invalid_request("invalid max_age"))?;
        if age > 31536000 {
            return Err(OAuthError::invalid_request("max_age exceeds one year").into());
        }
    }
    if req.has_prompt("none") && req.prompt.as_deref() != Some("none") {
        return Err(OAuthError::invalid_request("prompt none must be used alone").into());
    }
    Ok(())
}

/// Reconstruct the client snapshot selected by the protected authorization flow.
async fn flow_provider<C: ConnectionTrait>(
    db: &C,
    state: &AppState,
    app: &Application,
    request: &AuthorizationRequest,
) -> Result<(Provider, Uuid), ApiError> {
    if request.client_id == app.name {
        provider(db, state, app).await
    } else if app.is_federation_op() {
        let client = cached_federation_client(db, app, &request.client_id).await?;
        federation_provider(db, state, app, client).await
    } else {
        Err(ApiError::Unauthorized)
    }
}
async fn auth_time<C: ConnectionTrait>(db: &C, access: &Access) -> Result<DateTime<Utc>, ApiError> {
    let row = sql::one(
        db,
        "SELECT created_at FROM user_session WHERE id=$1",
        vec![access.session.ok_or(ApiError::Unauthorized)?.into()],
    )
    .await?
    .ok_or(ApiError::Unauthorized)?;
    Ok(row.try_get("", "created_at")?)
}
/// Issued JWTs must stop at the current persisted session and account deadline.
async fn session_deadline<C: ConnectionTrait>(
    db: &C,
    access: &Access,
) -> Result<DateTime<Utc>, ApiError> {
    let row=sql::one(db,"SELECT s.created_at,s.expires_at,p.expires_at AS account_expiry FROM user_session s JOIN person p ON p.id=s.person_id WHERE s.id=$1",vec![access.session.ok_or(ApiError::Unauthorized)?.into()]).await?.ok_or(ApiError::Unauthorized)?;
    let created: DateTime<Utc> = row.try_get("", "created_at")?;
    let mut end: DateTime<Utc> = row.try_get("", "expires_at")?;
    end = end.min(created + Duration::seconds(access.policy.auth_expiry.into()));
    if let Some(account_end) = row.try_get::<Option<DateTime<Utc>>>("", "account_expiry")? {
        end = end.min(account_end);
    }
    Ok(end)
}

/// Verify an RFC 9101 request object against the resolved RP registration.
///
/// Signed values may repeat agreeing outer values, but can never overwrite a
/// conflicting routing or redirect value. The signed identifier is consumed in
/// Valkey so replay protection is shared by every application container.
async fn unpack_request_object(
    replay: &dyn TokenUseStore,
    parameters: &mut Vec<(String, String)>,
    client: &Client,
    issuer: &str,
    max_age: u64,
) -> Result<(), Error> {
    let Some(index) = parameters.iter().position(|(name, _)| name == "request") else {
        return Err(OAuthError::invalid_request("signed request object required").into());
    };
    let (_, request) = parameters.remove(index);
    let keys = client
        .jwks
        .as_ref()
        .ok_or_else(|| OAuthError::invalid_request("registered client has no request keys"))?;
    let validation = grindvakt::jose_rs::jwt::Validation::new()
        .with_issuer(&client.client_id)
        .with_audience(issuer)
        .with_max_age(max_age)
        .require_exp();
    let validation = match client.response_policy.request_object_signing_alg.as_deref() {
        Some(algorithm) => {
            validation.with_allowed_algorithms(vec![algorithm.parse().map_err(|_| {
                OAuthError::invalid_request("unsupported request object signing algorithm")
            })?])
        }
        None => validation,
    };
    let claims = grindvakt::jwt::verify_with_jwks(keys, &request, &validation)
        .map_err(|_| OAuthError::invalid_request("invalid request object"))?;
    if claims.extra.get("client_id").and_then(Value::as_str) != Some(client.client_id.as_str()) {
        return Err(OAuthError::invalid_request("request object client mismatch").into());
    }
    for (name, outer) in parameters.iter() {
        let Some(signed) = claims.extra.get(name) else {
            return Err(OAuthError::invalid_request("unsigned authorization parameter").into());
        };
        if signed.as_str() != Some(outer)
            && serde_json::from_str::<Value>(outer).ok().as_ref() != Some(signed)
        {
            return Err(OAuthError::invalid_request("conflicting request object value").into());
        }
    }
    for (name, value) in &claims.extra {
        if name == "request" || parameters.iter().any(|(outer, _)| outer == name) {
            continue;
        }
        let value = match value {
            Value::String(value) => value.clone(),
            Value::Number(_) if name == "max_age" => value.to_string(),
            _ => continue,
        };
        parameters.push((name.clone(), value));
    }
    let request_id = claims
        .jti
        .as_deref()
        .filter(|value| !value.is_empty())
        .map(|value| format!("jti:{value}"))
        .or_else(|| {
            claims
                .extra
                .get("nonce")
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty())
                .map(|value| format!("nonce:{value}"))
        })
        .ok_or_else(|| OAuthError::invalid_request("request object has no replay identifier"))?;
    let expiry = claims
        .exp
        .map(|value| value.as_secs())
        .ok_or_else(|| OAuthError::invalid_request("request object has no expiry"))?;
    let replay_age_deadline = claims
        .iat
        .map(|value| value.as_secs().saturating_add(REQUEST_OBJECT_MAX_AGE_LIMIT))
        .ok_or_else(|| OAuthError::invalid_request("request object has no issued-at time"))?;
    // Retain the marker through every accepted configuration so increasing
    // max_age cannot reopen a consumed request. exp still bounds retained state.
    let expiry = expiry
        .min(replay_age_deadline)
        .saturating_add(validation.leeway)
        .saturating_add(1);
    let hash = security::token_hash(&format!("{}:{request_id}", client.client_id));
    let now = Utc::now().timestamp().max(0) as u64;
    let consumed = replay
        .consume(
            &format!("request:{hash}"),
            expiry.saturating_sub(now).max(1),
        )
        .await
        .map_err(|_| ApiError::Unavailable)?;
    if !consumed {
        return Err(OAuthError::invalid_request("request object was already used").into());
    }
    Ok(())
}

/// Initial protocol validation happens before requesting login or user consent.
async fn authorize(
    actor: Option<Operator>,
    state: web::Data<AppState>,
    http: HttpRequest,
) -> Result<HttpResponse, Error> {
    if !AUTHORIZE_PEERS.admit(&admission::peer_key(peer(&http))) {
        return Err(ApiError::RateLimited.into());
    }
    prune_expired(&state.db).await;
    let mut parameters = pairs(http.query_string())?;
    let op = parameters
        .iter()
        .position(|(name, _)| name == "op")
        .map(|index| parameters.remove(index).1);
    let client_id = param(&parameters, "client_id")
        .ok_or_else(|| OAuthError::invalid_request("missing client_id"))?
        .to_owned();
    // Federation resolution may perform HTTPS requests. Complete it before the
    // directory graph lock, then re-read the exact cached result under the lock.
    let staged = if let Some(name) = &op {
        let app = application(&state.db, &state, name).await?;
        if !app.is_federation_op() {
            return Err(OAuthError::invalid_request("unknown federation OP").into());
        }
        if client_id == app.name {
            None
        } else {
            Some(resolve_federation_client(&state, &app, &client_id, peer(&http)).await?)
        }
    } else {
        None
    };
    // Reject unknown clients, unregistered redirects and malformed requests
    // before taking the lock. Signed federated requests are verified under the
    // lock because verification consumes their one-time identifier.
    if staged.is_none() {
        let app = application(&state.db, &state, op.as_deref().unwrap_or(&client_id)).await?;
        let (provider, _) = if op.is_some() {
            federation_provider(&state.db, &state, &app, registered_client(&app)).await?
        } else {
            provider(&state.db, &state, &app).await?
        };
        check_request(
            &provider,
            &app,
            &AuthorizationRequest::from_pairs(&parameters)?,
        )
        .await?;
    }
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let app = application(&tx, &state, op.as_deref().unwrap_or(&client_id)).await?;
    let (provider, key) = if staged.is_some() {
        let client = cached_federation_client(&tx, &app, &client_id).await?;
        federation_provider(&tx, &state, &app, client).await?
    } else if op.is_some() {
        federation_provider(&tx, &state, &app, registered_client(&app)).await?
    } else {
        provider(&tx, &state, &app).await?
    };
    if staged.is_some() {
        let client = provider
            .clients
            .get(&client_id)
            .await
            .ok_or(ApiError::Unavailable)?;
        unpack_request_object(
            state.replay.as_ref(),
            &mut parameters,
            &client,
            &provider.metadata.issuer,
            app.config
                .federation
                .as_ref()
                .ok_or(ApiError::Unavailable)?
                .request_object_max_age,
        )
        .await?;
    }
    let req = AuthorizationRequest::from_pairs(&parameters)?;
    check_request(&provider, &app, &req).await?;
    let mut needs_login = true;
    if let Some(actor @ Operator::Session(_)) = &actor {
        let access = actor.access(&tx).await?;
        let time = auth_time(&tx, &access).await?;
        needs_login = req.has_prompt("login")
            || req.extra.get("max_age").is_some_and(|age| {
                age.parse::<i64>()
                    .map_or(true, |age| time + Duration::seconds(age) <= Utc::now())
            });
    }
    let result = if needs_login {
        if req.has_prompt("none") {
            error_redirect(&req, &provider, "login_required")?
        } else {
            let flow = security::token()?;
            let hash = security::token_hash(&flow);
            sql::exec(&tx,"INSERT INTO oauth_pending(token_hash,client_id,session_hash,request,expires_at,login) VALUES($1,$2,'',$3,now()+interval '5 minutes',true)",vec![hash.clone().into(),app.id.into(),state.secrets.seal(&format!("oauth-pending:{hash}"),&req)?.into()]).await?;
            HttpResponse::Ok()
                .cookie(
                    Cookie::build("__Host-dgp-oauth", flow.clone())
                        .path("/")
                        .secure(true)
                        .http_only(true)
                        .same_site(SameSite::Strict)
                        .max_age(tunnelbana_runtime::actix_web::cookie::time::Duration::minutes(5))
                        .finish(),
                )
                .json(json!({"login_required":true,"flow":flow}))
        }
    } else {
        continue_authorization(
            &tx,
            &state,
            &actor.ok_or(ApiError::Unauthorized)?,
            &app,
            &provider,
            key,
            req,
        )
        .await?
    };
    tx.commit().await?;
    Ok(result)
}
/// Redirect errors only after the engine validated this exact registered redirect.
fn error_redirect(
    req: &AuthorizationRequest,
    provider: &Provider,
    code: &str,
) -> Result<HttpResponse, Error> {
    let mut url = url::Url::parse(&req.redirect_uri)
        .map_err(|_| OAuthError::invalid_request("invalid redirect"))?;
    {
        let mut query = url.query_pairs_mut();
        query.append_pair("error", code);
        if let Some(state) = &req.state {
            query.append_pair("state", state);
        }
        query.append_pair("iss", &provider.metadata.issuer);
    }
    Ok(HttpResponse::Ok().json(json!({"redirect_uri":url.as_str()})))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Flow {
    flow: String,
    #[serde(default)]
    approve: bool,
}
async fn resume(
    actor: Operator,
    state: web::Data<AppState>,
    http: HttpRequest,
    input: web::Json<Flow>,
) -> Result<HttpResponse, Error> {
    if input.flow.len() > 128
        || http
            .cookie("__Host-dgp-oauth")
            .is_none_or(|c| c.value() != input.flow)
    {
        return Err(invalid());
    }
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let hash = security::token_hash(&input.flow);
    let row=sql::one(&tx,"SELECT * FROM oauth_pending WHERE token_hash=$1 AND login AND NOT consumed AND expires_at>now()",vec![hash.clone().into()]).await?.ok_or_else(invalid)?;
    if !matches!(actor, Operator::Session(_)) {
        return Err(invalid());
    }
    let access = actor.access(&tx).await?;
    if auth_time(&tx, &access).await? < row.try_get::<DateTime<Utc>>("", "not_before")? {
        return Err(invalid());
    }
    let mut req: AuthorizationRequest = state.secrets.open(
        &format!("oauth-pending:{hash}"),
        &row.try_get::<String>("", "request")?,
    )?;
    // Freshness was established against the server's pending timestamp, not a browser assertion.
    req.prompt = req.prompt.map(|p| {
        p.split_whitespace()
            .filter(|p| *p != "login")
            .collect::<Vec<_>>()
            .join(" ")
    });
    let app = application_id(&tx, &state, row.try_get("", "client_id")?).await?;
    let (provider, key) = flow_provider(&tx, &state, &app, &req).await?;
    check_request(&provider, &app, &req).await?;
    sql::exec(
        &tx,
        "UPDATE oauth_pending SET consumed=true WHERE token_hash=$1",
        vec![hash.into()],
    )
    .await?;
    let result = continue_authorization(&tx, &state, &actor, &app, &provider, key, req).await?;
    tx.commit().await?;
    Ok(result)
}
async fn continue_authorization(
    tx: &DatabaseTransaction,
    state: &AppState,
    actor: &Operator,
    app: &Application,
    provider: &Provider,
    key: Uuid,
    req: AuthorizationRequest,
) -> Result<HttpResponse, Error> {
    let (access, _, granted, supplemental) = allowed(tx, actor, app).await?;
    let scopes = requested(&req);
    if scopes.is_empty() || !scopes.is_subset(&granted) {
        return Err(OAuthError::new(
            OAuthErrorCode::InvalidScope,
            "requested scopes are not granted",
        )
        .into());
    }
    // Consent covers every scope actually issued, including supplemental ones.
    let issued: BTreeSet<String> = scopes.union(&supplemental).cloned().collect();
    let previous = sql::one(
        tx,
        "SELECT scopes FROM oauth_consent WHERE person_id=$1 AND client_id=$2 AND protocol_client_id=$3",
        vec![
            access.person.ok_or(ApiError::Forbidden)?.into(),
            app.id.into(),
            req.client_id.clone().into(),
        ],
    )
    .await?;
    let consented = previous
        .map(|r| r.try_get::<Value>("", "scopes"))
        .transpose()?
        .is_some_and(|s| s == json!(issued));
    let federated = req.client_id != app.name;
    if consent_needed(
        app.config.consent_required,
        federated,
        consented,
        req.has_prompt("consent"),
    ) {
        if req.has_prompt("none") {
            return error_redirect(&req, provider, "consent_required");
        }
        let Operator::Session(session) = actor else {
            return Err(ApiError::Forbidden.into());
        };
        let flow = security::token()?;
        let hash = security::token_hash(&flow);
        sql::exec(tx,"INSERT INTO oauth_pending(token_hash,client_id,session_hash,request,expires_at,consent_scopes) VALUES($1,$2,$3,$4,now()+interval '5 minutes',$5)",vec![hash.clone().into(),app.id.into(),session.clone().into(),state.secrets.seal(&format!("oauth-pending:{hash}"),&req)?.into(),json!(issued).into()]).await?;
        // A federated RP must never be presented under the local template's name.
        let client_name = if federated {
            provider
                .clients
                .get(&req.client_id)
                .await
                .and_then(|client| client.client_name)
        } else {
            None
        };
        return Ok(HttpResponse::Ok().json(json!({"consent_required":true,"flow":flow,"application":app.config.display_name,"client_id":req.client_id,"federated":federated,"client_name":client_name,"scopes":issued})));
    }
    issue_code(tx, state, actor, app, provider, key, req).await
}
/// Decide whether a person must approve this release of claims.
///
/// Federated RPs are admitted by a trust anchor, not by an administrator who
/// reviewed this template, so the template's `consent_required=false` never
/// applies to them. An explicit `prompt=consent` always asks again.
fn consent_needed(
    consent_required: bool,
    federated: bool,
    consented: bool,
    prompt_consent: bool,
) -> bool {
    ((consent_required || federated) && !consented) || prompt_consent
}
async fn consent(
    actor: Operator,
    state: web::Data<AppState>,
    input: web::Json<Flow>,
) -> Result<HttpResponse, Error> {
    let Operator::Session(session) = &actor else {
        return Err(ApiError::Forbidden.into());
    };
    if input.flow.len() > 128 {
        return Err(invalid());
    }
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let access = actor.access(&tx).await?;
    let hash = security::token_hash(&input.flow);
    let row=sql::one(&tx,"SELECT request,client_id,consent_scopes FROM oauth_pending WHERE token_hash=$1 AND session_hash=$2 AND NOT login AND NOT consumed AND expires_at>now()",vec![hash.clone().into(),session.clone().into()]).await?.ok_or_else(invalid)?;
    let shown: Value = row
        .try_get::<Option<Value>>("", "consent_scopes")?
        .ok_or_else(invalid)?;
    let req: AuthorizationRequest = state.secrets.open(
        &format!("oauth-pending:{hash}"),
        &row.try_get::<String>("", "request")?,
    )?;
    let app = application_id(&tx, &state, row.try_get("", "client_id")?).await?;
    let (provider, key) = flow_provider(&tx, &state, &app, &req).await?;
    check_request(&provider, &app, &req).await?;
    sql::exec(
        &tx,
        "UPDATE oauth_pending SET consumed=true WHERE token_hash=$1",
        vec![hash.into()],
    )
    .await?;
    let result = if input.approve {
        // Approval covers exactly the scope set the person was shown. If the
        // supplemental ceiling changed meanwhile, a fresh prompt is required.
        let (_, _, _, supplemental) = allowed(&tx, &actor, &app).await?;
        let issued: BTreeSet<String> = requested(&req).union(&supplemental).cloned().collect();
        if json!(issued) != shown {
            return Err(invalid());
        }
        sql::exec(&tx,"INSERT INTO oauth_consent(person_id,client_id,protocol_client_id,scopes) VALUES($1,$2,$3,$4) ON CONFLICT(person_id,client_id,protocol_client_id) DO UPDATE SET scopes=EXCLUDED.scopes",vec![access.person.ok_or(ApiError::Forbidden)?.into(),app.id.into(),req.client_id.clone().into(),json!(issued).into()]).await?;
        issue_code(&tx, &state, &actor, &app, &provider, key, req).await?
    } else {
        error_redirect(&req, &provider, "access_denied")?
    };
    tx.commit().await?;
    Ok(result)
}
/// Persist a grant and its code atomically with the consent decision.
async fn issue_code(
    tx: &DatabaseTransaction,
    state: &AppState,
    actor: &Operator,
    app: &Application,
    provider: &Provider,
    key: Uuid,
    mut req: AuthorizationRequest,
) -> Result<HttpResponse, Error> {
    let (access, memberships, granted, supplemental) = allowed(tx, actor, app).await?;
    let original = requested(&req);
    if original.is_empty() || !original.is_subset(&granted) {
        return Err(OAuthError::new(
            OAuthErrorCode::InvalidScope,
            "requested scopes are not granted",
        )
        .into());
    }
    let issued: BTreeSet<_> = original.union(&supplemental).cloned().collect();
    req.scope = issued.iter().cloned().collect::<Vec<_>>().join(" ");
    let claims = claims(tx, state, app, &access, &memberships, &issued).await?;
    let time = auth_time(tx, &access).await?;
    let person = access.person.ok_or(ApiError::Forbidden)?.to_string();
    let client = provider
        .clients
        .get(&req.client_id)
        .await
        .ok_or(ApiError::Unavailable)?;
    let subject = if client.subject_type == "pairwise" {
        // A validated sector_identifier_uri is preferred. Otherwise the RP's
        // first registered redirect host is the sector for this registration.
        let sector = client
            .response_policy
            .sector_identifier_uri
            .as_deref()
            .and_then(|value| url::Url::parse(value).ok())
            .and_then(|value| value.host_str().map(str::to_owned))
            .or_else(|| {
                client
                    .redirect_uris
                    .first()
                    .and_then(|value| url::Url::parse(value).ok())
                    .and_then(|value| value.host_str().map(str::to_owned))
            })
            .ok_or(ApiError::Unavailable)?;
        state
            .secrets
            .pairwise_subject(&provider.metadata.issuer, &sector, &person)
    } else {
        person
    };
    let result = provider
        .authorization_redirect_with_authorized_claims(
            &req,
            |_| Ok(subject.clone()),
            AuthorizedClaims {
                id_token: claims.clone(),
                userinfo: claims,
            },
            None,
            Some(time.timestamp() as u64),
        )
        .await?;
    let location = result
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("location"))
        .map(|(_, v)| v)
        .ok_or(ApiError::Unavailable)?;
    let code = url::Url::parse(location)
        .map_err(|_| ApiError::Unavailable)?
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned())
        .ok_or(ApiError::Unavailable)?;
    let Operator::Session(hash) = actor else {
        return Err(ApiError::Forbidden.into());
    };
    let grant = Uuid::new_v4();
    let expiry = (Utc::now() + Duration::seconds(app.config.refresh_expiry as i64))
        .min(session_deadline(tx, &access).await?);
    sql::exec(tx,"INSERT INTO oauth_grant(id,client_id,rp_client_id,subject,principal_kind,principal_hash,requested_scopes,issued_scopes,expires_at) VALUES($1,$2,$3,$4,'session',$5,$6,$7,$8)",vec![grant.into(),app.id.into(),req.client_id.clone().into(),subject.into(),hash.clone().into(),json!(original).into(),json!(issued).into(),expiry.into()]).await?;
    artifact(
        tx,
        &code,
        grant,
        key,
        "code",
        Utc::now() + Duration::minutes(5),
        &issued,
    )
    .await?;
    Ok(HttpResponse::Ok().json(json!({"redirect_uri":location})))
}
async fn artifact<C: ConnectionTrait>(
    db: &C,
    value: &str,
    grant: Uuid,
    key: Uuid,
    kind: &str,
    expiry: DateTime<Utc>,
    scopes: &BTreeSet<String>,
) -> Result<(), ApiError> {
    sql::exec(db,"INSERT INTO oauth_artifact(token_hash,grant_id,key_id,kind,expires_at,scopes) VALUES($1,$2,$3,$4,$5,$6)",vec![security::token_hash(value).into(),grant.into(),key.into(),kind.into(),expiry.into(),json!(scopes).into()]).await?;
    Ok(())
}

/// Current scope authorization and the issuance ceiling apply to every artifact.
struct Grant {
    id: Uuid,
    access: Access,
    memberships: BTreeSet<Uuid>,
    scopes: BTreeSet<String>,
    expiry: DateTime<Utc>,
    client_id: String,
    subject: String,
}
async fn grant<C: ConnectionTrait>(
    db: &C,
    app: &Application,
    value: &str,
    kind: &str,
    expected_client: Option<&str>,
) -> Result<Grant, Error> {
    if value.len() > 16384 {
        return Err(invalid());
    }
    let row=sql::one(db,"SELECT g.*,a.scopes AS artifact_scopes FROM oauth_artifact a JOIN oauth_grant g ON g.id=a.grant_id JOIN oauth_key k ON k.id=a.key_id WHERE a.token_hash=$1 AND a.kind=$2 AND NOT a.consumed AND a.expires_at>now() AND g.client_id=$3 AND NOT g.revoked AND g.expires_at>now() AND NOT k.signing_revoked AND NOT k.encryption_revoked",vec![security::token_hash(value).into(),kind.into(),app.id.into()]).await?.ok_or_else(invalid)?;
    let client_id: String = row.try_get("", "rp_client_id")?;
    if expected_client.is_some_and(|expected| expected != client_id) {
        return Err(invalid());
    }
    let hash: String = row.try_get("", "principal_hash")?;
    if row.try_get::<bool>("", "client_credentials")?
        && app.service_hash.as_deref() != Some(hash.as_str())
    {
        return Err(invalid());
    }
    let actor = match row.try_get::<String>("", "principal_kind")?.as_str() {
        "session" => Operator::Session(hash),
        "service" => Operator::Service(hash),
        _ => return Err(invalid()),
    };
    let (access, memberships, allowed, supplemental) = allowed(db, &actor, app).await?;
    let requested: BTreeSet<String> = serde_json::from_value(row.try_get("", "requested_scopes")?)
        .map_err(|_| ApiError::Unavailable)?;
    if !requested.is_subset(&allowed) {
        return Err(invalid());
    }
    let ceiling: BTreeSet<String> = serde_json::from_value(row.try_get("", "issued_scopes")?)
        .map_err(|_| ApiError::Unavailable)?;
    let current: BTreeSet<_> = requested.union(&supplemental).cloned().collect();
    let artifact_scopes: BTreeSet<String> =
        serde_json::from_value(row.try_get("", "artifact_scopes")?)
            .map_err(|_| ApiError::Unavailable)?;
    let scopes = current
        .intersection(&ceiling)
        .filter(|s| artifact_scopes.contains(*s))
        .cloned()
        .collect();
    let expiry: DateTime<Utc> = row.try_get("", "expires_at")?;
    let expiry = if matches!(actor, Operator::Session(_)) {
        expiry.min(session_deadline(db, &access).await?)
    } else {
        service_grants::deadline(db, &access, expiry).await?.1
    };
    Ok(Grant {
        id: row.try_get("", "id")?,
        access,
        memberships,
        scopes,
        expiry,
        client_id,
        subject: row.try_get("", "subject")?,
    })
}
/// CORS is scoped to the registered public application's redirect origins.
fn cors_origin(http: &HttpRequest, app: &Application) -> Result<Option<String>, Error> {
    let Some(origin) = request_origin(http)? else {
        return Ok(None);
    };
    if !app.config.public || !origin_registered(&app.config.redirect_uris, origin) {
        return Err(OAuthError::invalid_request("unregistered browser origin").into());
    }
    Ok(Some(origin.to_string()))
}
fn request_origin(http: &HttpRequest) -> Result<Option<&str>, Error> {
    http.headers()
        .get("origin")
        .map(|origin| {
            origin
                .to_str()
                .map_err(|_| OAuthError::invalid_request("invalid Origin").into())
        })
        .transpose()
}
fn origin_registered(redirects: &[String], origin: &str) -> bool {
    origin != "null"
        && redirects
            .iter()
            .any(|u| url::Url::parse(u).is_ok_and(|u| u.origin().ascii_serialization() == origin))
}
/// A preflight carries no client identifier; it only permits known public origins.
///
/// One query reads only the public redirect lists: no per-client lookups and no
/// secret decryption happen for this unauthenticated request.
async fn preflight(state: web::Data<AppState>, http: HttpRequest) -> Result<HttpResponse, Error> {
    let rejected = || OAuthError::invalid_request("unregistered browser origin").into();
    let origin = request_origin(&http)?.ok_or_else(rejected)?;
    let rows = sql::all(&state.db, "SELECT config->'redirect_uris' AS redirect_uris FROM oauth_client WHERE deleted_at IS NULL AND config->>'public'='true' LIMIT 1024", vec![]).await?;
    for row in rows {
        let redirects: Vec<String> = row
            .try_get::<Option<Value>>("", "redirect_uris")?
            .and_then(|value| serde_json::from_value(value).ok())
            .unwrap_or_default();
        if origin_registered(&redirects, origin) {
            return Ok(HttpResponse::NoContent()
                .insert_header(("Access-Control-Allow-Origin", origin))
                .insert_header(("Vary", "Origin"))
                .insert_header(("Access-Control-Allow-Methods", "POST"))
                .insert_header(("Access-Control-Allow-Headers", "Content-Type"))
                .finish());
        }
    }
    Err(rejected())
}

/// Permit a preliminary client-identity check without consuming replay state.
///
/// The normal token handler needs the authenticated client ID before it can
/// bind a directory grant to that client. Grindvakt authenticates once more as
/// part of the actual exchange; that second pass uses the application's shared
/// Valkey store and is therefore the only cross-replica consumption point.
struct PreliminaryReplay;
#[async_trait::async_trait]
impl TokenUseStore for PreliminaryReplay {
    async fn consume(&self, _: &str, _: u64) -> Result<bool, String> {
        Ok(true)
    }
}

async fn token(
    state: web::Data<AppState>,
    http: HttpRequest,
    body: String,
) -> Result<HttpResponse, Error> {
    token_for(state, http, body, None).await
}

/// Redeem a token at one federation OP's endpoint, preserving its exact audience.
async fn federation_token(
    state: web::Data<AppState>,
    http: HttpRequest,
    body: String,
    name: web::Path<String>,
) -> Result<HttpResponse, Error> {
    token_for(state, http, body, Some(name.into_inner())).await
}

async fn token_for(
    state: web::Data<AppState>,
    http: HttpRequest,
    body: String,
    template: Option<String>,
) -> Result<HttpResponse, Error> {
    let form = pairs(&body)?;
    let name = client_hint(&http, &form)?;
    prune_expired(&state.db).await;
    let grant_type = param(&form, "grant_type");
    let machine = matches!(
        grant_type,
        Some("client_credentials" | service_grants::EXCHANGE | device::GRANT)
    );
    let staged = if let Some(template) = &template {
        let app = application(&state.db, &state, template).await?;
        if !app.is_federation_op() {
            return Err(OAuthError::invalid_client("unknown federation OP").into());
        }
        // A trust-chain registration only redeems person authorizations. It must
        // never act as the template's bound service or device client.
        if machine && name != app.name {
            return Err(OAuthError::new(
                OAuthErrorCode::UnauthorizedClient,
                "grant type is not available to federated clients",
            )
            .into());
        }
        Some(if name == app.name {
            registered_client(&app)
        } else {
            resolve_federation_client(&state, &app, &name, peer(&http)).await?
        })
    } else {
        None
    };
    // Authenticate before the graph lock. This pass is only a gate: it uses a
    // request-local replay store, and the registration is re-read and the
    // client authenticated again under the lock before anything is issued.
    {
        let app = application(&state.db, &state, template.as_deref().unwrap_or(&name))
            .await
            .map_err(|_| OAuthError::invalid_client("unknown client"))?;
        let (provider, _) = match &staged {
            Some(client) => federation_provider(&state.db, &state, &app, client.clone()).await?,
            None => provider(&state.db, &state, &app).await?,
        };
        let endpoint = provider.metadata.token_endpoint.clone();
        check_client_assertion(&form, &endpoint)?;
        if grant_type == Some(service_grants::EXCHANGE) {
            // Token exchange has no client credential; its subject is a signed service token.
            service_grants::subject(&state, param(&form, "subject_token").ok_or_else(invalid)?)?;
        } else {
            provider
                .with_token_use_store(Arc::new(PreliminaryReplay))
                .authenticate_client(&form, auth_header(&http)?, &endpoint)
                .await?;
        }
    }
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let app = application(&tx, &state, template.as_deref().unwrap_or(&name))
        .await
        .map_err(|_| OAuthError::invalid_client("unknown client"))?;
    let cors = cors_origin(&http, &app)?;
    let (provider, key) = if let Some(client) = staged {
        let client = if client.client_id == app.name {
            registered_client(&app)
        } else {
            cached_federation_client(&tx, &app, &client.client_id).await?
        };
        federation_provider(&tx, &state, &app, client).await?
    } else {
        provider(&tx, &state, &app).await?
    };
    if matches!(
        param(&form, "grant_type"),
        Some(
            "client_credentials"
                | "urn:ietf:params:oauth:grant-type:token-exchange"
                | device::GRANT
        )
    ) {
        let provider = provider.with_token_use_store(state.replay.clone());
        let mut result = if param(&form, "grant_type") == Some(device::GRANT) {
            device::poll(&tx, &state, &http, &app, provider, key, &form).await?
        } else {
            service_grants::issue(&tx, &state, &http, &app, provider, key, &form).await?
        };
        tx.commit().await?;
        if cors.is_some() {
            use tunnelbana_runtime::actix_web::http::header;
            if let Some(origin) = http.headers().get(header::ORIGIN) {
                result
                    .headers_mut()
                    .insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin.clone());
            }
            result
                .headers_mut()
                .insert(header::VARY, header::HeaderValue::from_static("Origin"));
        }
        return Ok(result);
    }
    let provider = provider.with_token_use_store(Arc::new(PreliminaryReplay));
    let authenticated = provider
        .authenticate_client(
            &form,
            auth_header(&http)?,
            &provider.metadata.token_endpoint,
        )
        .await?;
    // Grindvakt authenticates again while performing the exchange. Do this
    // preliminary identity check with its request-local store, then install the
    // Valkey-backed store so the minting pass is the sole shared consumption
    // of a private_key_jwt assertion across workers and application instances.
    let mut provider = provider.with_token_use_store(state.replay.clone());
    let (kind, field) = match param(&form, "grant_type") {
        Some("authorization_code") => ("code", "code"),
        Some("refresh_token") => ("refresh", "refresh_token"),
        _ => {
            return Err(OAuthError::new(
                OAuthErrorCode::UnsupportedGrantType,
                "unsupported grant type",
            )
            .into());
        }
    };
    let value = param(&form, field).ok_or_else(invalid)?;
    let grant = match grant(&tx, &app, value, kind, Some(&authenticated.client_id)).await {
        Ok(grant) => grant,
        Err(Error::Directory(ApiError::Unavailable)) => return Err(ApiError::Unavailable.into()),
        Err(error) => {
            if kind == "refresh"
                && retire_replayed_refresh(&tx, &app, value, &authenticated.client_id).await?
            {
                tx.commit().await?;
            }
            return Err(error);
        }
    };
    let current_claims = claims(
        &tx,
        &state,
        &app,
        &grant.access,
        &grant.memberships,
        &grant.scopes,
    )
    .await?;
    let mut exchange = form.clone();
    if kind == "refresh" {
        // The original artifact is checked/consumed in this transaction. Resealing
        // only replaces stale claims; it does not bypass the client or scope checks.
        let mut payload = provider
            .codec
            .open_refresh_token(value)
            .map_err(|_| invalid())?;
        payload.claims = current_claims.clone();
        payload.userinfo_claims = Some(current_claims);
        payload.scope = grant.scopes.iter().cloned().collect::<Vec<_>>().join(" ");
        let fresh = provider
            .codec
            .seal_refresh_token(&payload)
            .map_err(|_| ApiError::Unavailable)?;
        for (k, v) in &mut exchange {
            if k == field {
                *v = fresh.clone();
            }
        }
    } else {
        // Codes bind exact consent-time claims. A policy/profile change before
        // redemption requires a fresh authorization, rather than releasing stale data.
        let payload = provider.codec.open_code(value).map_err(|_| invalid())?;
        if payload.claims != current_claims
            || payload
                .scope
                .split_whitespace()
                .map(str::to_owned)
                .collect::<BTreeSet<_>>()
                != grant.scopes
        {
            return Err(invalid());
        }
    }
    let remaining = (grant.expiry - Utc::now()).num_seconds().max(0) as u64;
    if remaining == 0 {
        return Err(invalid());
    }
    provider.lifetimes.access_token_ttl = remaining.min(300);
    provider.lifetimes.id_token_ttl = remaining.min(300);
    provider.lifetimes.refresh_token_ttl = remaining.min(app.config.refresh_expiry);
    let mut result = provider
        .handle_token_request(
            &exchange,
            auth_header(&http)?,
            &provider.metadata.token_endpoint,
            None,
        )
        .await?;
    if kind == "refresh" {
        // Grindvakt consumed the re-sealed copy above, never the presented
        // token. Mark the presented token in the shared replay store as well,
        // as ADR 0043 requires, before the durable consumption commits.
        let payload = provider
            .codec
            .open_refresh_token(value)
            .map_err(|_| invalid())?;
        let now = Utc::now().timestamp().max(0) as u64;
        let ttl = payload.exp.saturating_sub(now).saturating_add(61);
        let first = state
            .replay
            .consume(&format!("refresh:{}", security::token_hash(value)), ttl)
            .await
            .map_err(|_| ApiError::Unavailable)?;
        if !first {
            return Err(invalid());
        }
    }
    sql::exec(
        &tx,
        "UPDATE oauth_artifact SET consumed=true WHERE token_hash=$1",
        vec![security::token_hash(value).into()],
    )
    .await?;
    let access_payload = provider
        .codec
        .open_access_token(&result.access_token)
        .map_err(|_| ApiError::Unavailable)?;
    artifact(
        &tx,
        &result.access_token,
        grant.id,
        key,
        "access",
        DateTime::from_timestamp(access_payload.exp as i64, 0)
            .ok_or(ApiError::Unavailable)?
            .min(grant.expiry),
        &access_payload
            .scope
            .split_whitespace()
            .map(str::to_owned)
            .collect(),
    )
    .await?;
    if let Some(refresh) = &result.refresh_token {
        let mut payload = provider
            .codec
            .open_refresh_token(refresh)
            .map_err(|_| ApiError::Unavailable)?;
        payload.exp = payload.exp.min(grant.expiry.timestamp() as u64);
        let refresh = provider
            .codec
            .seal_refresh_token(&payload)
            .map_err(|_| ApiError::Unavailable)?;
        artifact(
            &tx,
            &refresh,
            grant.id,
            key,
            "refresh",
            grant.expiry,
            &payload
                .scope
                .split_whitespace()
                .map(str::to_owned)
                .collect(),
        )
        .await?;
        result.refresh_token = Some(refresh);
    }
    drop(provider);
    tx.commit().await?;
    let mut response = HttpResponse::Ok();
    if let Some(origin) = cors {
        response
            .insert_header(("Access-Control-Allow-Origin", origin))
            .insert_header(("Vary", "Origin"));
    }
    Ok(response.json(result))
}
/// Retire a grant whose already-rotated refresh token was presented again.
///
/// Rotation leaves exactly one live refresh token per grant. A second use of a
/// consumed one means a copy leaked, and the server cannot tell which holder is
/// legitimate, so the whole family is revoked (OAuth 2.0 Security BCP 4.14.2).
/// Only the RP that the grant was issued to can trigger this.
async fn retire_replayed_refresh(
    tx: &DatabaseTransaction,
    app: &Application,
    value: &str,
    client_id: &str,
) -> Result<bool, ApiError> {
    if value.len() > 16384 {
        return Ok(false);
    }
    let retired = sql::exec(tx,"UPDATE oauth_grant SET revoked=true WHERE client_id=$1 AND rp_client_id=$2 AND NOT revoked AND id=(SELECT grant_id FROM oauth_artifact WHERE token_hash=$3 AND kind='refresh' AND consumed)",vec![app.id.into(),client_id.to_owned().into(),security::token_hash(value).into()]).await?.rows_affected()
        > 0;
    if retired {
        tracing::warn!(event = "oauth_refresh_replay", client = %app.name);
    }
    Ok(retired)
}
fn bearer(req: &HttpRequest) -> Result<&str, Error> {
    auth_header(req)?
        .and_then(|h| {
            h.split_once(' ')
                .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("Bearer"))
                .map(|(_, value)| value)
        })
        .ok_or(Error::Bearer)
}
/// UserInfo preflight is limited to this public application's browser origins.
async fn userinfo_preflight(
    state: web::Data<AppState>,
    http: HttpRequest,
    name: web::Path<String>,
) -> Result<HttpResponse, Error> {
    let app = application(&state.db, &state, &name).await?;
    let origin =
        cors_origin(&http, &app)?.ok_or_else(|| OAuthError::invalid_request("Origin required"))?;
    Ok(HttpResponse::NoContent()
        .insert_header(("Access-Control-Allow-Origin", origin))
        .insert_header(("Vary", "Origin"))
        .insert_header(("Access-Control-Allow-Methods", "GET, POST"))
        .insert_header((
            "Access-Control-Allow-Headers",
            "Authorization, Content-Type",
        ))
        .finish())
}
async fn userinfo(
    state: web::Data<AppState>,
    http: HttpRequest,
    name: web::Path<String>,
) -> Result<HttpResponse, Error> {
    // Reject absent, expired and already-retired bearers with one indexed read
    // before waiting on the graph lock.
    let token = bearer(&http)?;
    if token.len() > 16384
        || sql::one(
            &state.db,
            "SELECT 1 AS live FROM oauth_artifact WHERE token_hash=$1 AND kind='access' AND NOT consumed AND expires_at>now()",
            vec![security::token_hash(token).into()],
        )
        .await?
        .is_none()
    {
        return Err(Error::Bearer);
    }
    // UserInfo only reads; a shared lock still waits for graph mutations.
    let tx = state.db.begin().await?;
    groups::lock_graph_shared(&tx).await?;
    let app = application(&tx, &state, &name).await?;
    let cors = cors_origin(&http, &app)?;
    let grant = grant(&tx, &app, token, "access", None)
        .await
        .map_err(|e| match e {
            Error::Directory(ApiError::Unavailable) => e,
            _ => Error::Bearer,
        })?;
    if !grant.scopes.contains("openid") {
        return Err(Error::Bearer);
    }
    // Existing bearer tokens must not bypass a newly rejected RP policy.
    if grant.client_id != app.name {
        cached_federation_client(&tx, &app, &grant.client_id).await?;
    }
    let mut value = claims(
        &tx,
        &state,
        &app,
        &grant.access,
        &grant.memberships,
        &grant.scopes,
    )
    .await?;
    value.insert("sub".into(), json!(grant.subject));
    tx.commit().await?;
    let mut response = HttpResponse::Ok();
    if let Some(origin) = cors {
        response
            .insert_header(("Access-Control-Allow-Origin", origin))
            .insert_header(("Vary", "Origin"));
    }
    Ok(response.json(value))
}
async fn introspect(
    state: web::Data<AppState>,
    http: HttpRequest,
    body: String,
) -> Result<HttpResponse, Error> {
    let form = pairs(&body)?;
    let name = client_hint(&http, &form)?;
    // Authenticate first; client registrations change only under the graph lock,
    // and the grant itself is re-validated under the lock below.
    let app = application(&state.db, &state, &name).await?;
    if app.config.public {
        return Err(OAuthError::invalid_client("confidential client required").into());
    }
    let (provider, _) = provider(&state.db, &state, &app).await?;
    provider
        .authenticate_client(
            &form,
            auth_header(&http)?,
            &provider.metadata.token_endpoint,
        )
        .await?;
    let value =
        param(&form, "token").ok_or_else(|| OAuthError::invalid_request("missing token"))?;
    // Introspection only reads; a shared lock still waits for graph mutations.
    let tx = state.db.begin().await?;
    groups::lock_graph_shared(&tx).await?;
    let app = application(&tx, &state, &name).await?;
    if app.config.public {
        return Err(OAuthError::invalid_client("confidential client required").into());
    }
    let response = match grant(&tx, &app, value, "access", Some(&app.name)).await {
        Ok(grant) => {
            let payload = provider
                .codec
                .open_access_token(value)
                .map_err(|_| invalid())?;
            json!({"active":true,"sub":grant.subject,"client_id":grant.client_id,"scope":grant.scopes.iter().cloned().collect::<Vec<_>>().join(" "),"exp":payload.exp,"iss":provider.metadata.issuer,"token_type":"Bearer"})
        }
        Err(Error::Directory(ApiError::Unavailable)) => return Err(ApiError::Unavailable.into()),
        Err(_) => json!({"active":false}),
    };
    tx.commit().await?;
    Ok(HttpResponse::Ok().json(response))
}
async fn revoke(
    state: web::Data<AppState>,
    http: HttpRequest,
    body: String,
) -> Result<HttpResponse, Error> {
    let form = pairs(&body)?;
    let name = client_hint(&http, &form)?;
    // Authenticate before the graph lock; the revocation itself runs under it.
    let app = application(&state.db, &state, &name).await?;
    let (provider, _) = provider(&state.db, &state, &app).await?;
    provider
        .authenticate_client(
            &form,
            auth_header(&http)?,
            &provider.metadata.token_endpoint,
        )
        .await?;
    let value =
        param(&form, "token").ok_or_else(|| OAuthError::invalid_request("missing token"))?;
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let app = application(&tx, &state, &name).await?;
    // Retire the entire token family, including a refresh token already replaced.
    // Only tokens issued to the authenticated client are affected (RFC 7009 2.1).
    sql::exec(&tx,"UPDATE oauth_grant SET revoked=true WHERE client_id=$1 AND rp_client_id=$3 AND id IN (SELECT grant_id FROM oauth_artifact WHERE token_hash=$2 AND kind IN ('access','refresh'))",vec![app.id.into(),security::token_hash(value).into(),app.name.clone().into()]).await?;
    tx.commit().await?;
    Ok(HttpResponse::Ok().finish())
}

/// Mint only after a caller establishes authority; no internal code leaves the server.
async fn mint(
    provider: &Provider,
    app: &Application,
    access: &Access,
    issued: &BTreeSet<String>,
    claims: BTreeMap<String, Value>,
    created: DateTime<Utc>,
) -> Result<grindvakt::provider::TokenResponse, Error> {
    use grindvakt::tokens::AuthCodePayload;
    // The caller already checked the live principal and scope ceiling. Reuse the
    // provider's token minting without exposing an internal code to any client.
    let client = provider
        .clients
        .get(&app.name)
        .await
        .ok_or(ApiError::Unavailable)?;
    let verifier = security::token()?;
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(ring::digest::digest(&ring::digest::SHA256, verifier.as_bytes()).as_ref());
    let code = provider
        .codec
        .seal_code(&AuthCodePayload {
            registration_digest: Some(
                client
                    .registration_fingerprint()
                    .map_err(|_| ApiError::Unavailable)?,
            ),
            client_id: app.name.clone(),
            redirect_uri: String::new(),
            scope: issued.iter().cloned().collect::<Vec<_>>().join(" "),
            sub: access.person.ok_or(ApiError::Forbidden)?.to_string(),
            nonce: None,
            code_challenge: Some(challenge),
            code_challenge_method: Some("S256".into()),
            claims: claims.clone(),
            userinfo_claims: Some(claims),
            auth_time: created.timestamp() as u64,
            exp: (Utc::now() + Duration::minutes(1)).timestamp() as u64,
            acr: None,
        })
        .map_err(|_| ApiError::Unavailable)?;
    let internal_form = vec![
        ("grant_type".into(), "authorization_code".into()),
        ("client_id".into(), app.name.clone()),
        ("code".into(), code),
        ("code_verifier".into(), verifier),
    ];
    let internal_auth = app.secret.as_ref().map(|secret| {
        format!(
            "Basic {}",
            STANDARD.encode(format!("{}:{secret}", app.name))
        )
    });
    Ok(provider
        .handle_token_request(
            &internal_form,
            internal_auth.as_deref(),
            &provider.metadata.token_endpoint,
            None,
        )
        .await?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use grindvakt::jose_rs::jwt::{Claims, Validation};
    use std::sync::Mutex;

    #[derive(Default)]
    struct RecordingReplay(Mutex<Vec<u64>>);

    #[async_trait::async_trait]
    impl TokenUseStore for RecordingReplay {
        async fn consume(&self, _: &str, ttl: u64) -> Result<bool, String> {
            self.0.lock().unwrap().push(ttl);
            Ok(true)
        }
    }

    #[derive(Default)]
    struct SimulatedReplay(Mutex<(u64, Option<u64>)>);

    impl SimulatedReplay {
        fn advance(&self, seconds: u64) {
            self.0.lock().unwrap().0 += seconds;
        }
    }

    #[async_trait::async_trait]
    impl TokenUseStore for SimulatedReplay {
        async fn consume(&self, _: &str, ttl: u64) -> Result<bool, String> {
            let mut state = self.0.lock().unwrap();
            if state.1.is_some_and(|expiry| expiry > state.0) {
                return Ok(false);
            }
            state.1 = Some(state.0.saturating_add(ttl));
            Ok(true)
        }
    }

    fn request_client(key: &grindvakt::SigningKey) -> Client {
        let mut jwk = key.public_jwk();
        // The optional JWK alg must not substitute for the registration policy.
        jwk.alg = None;
        serde_json::from_value(json!({
            "client_id": "https://rp.example", "redirect_uris": ["https://rp.example/cb"],
            "jwks": {"keys": [jwk]}
        }))
        .unwrap()
    }

    fn signed_request(
        key: &grindvakt::SigningKey,
        iat: Value,
        exp: Value,
    ) -> Vec<(String, String)> {
        let claims: Claims = serde_json::from_value(json!({
            "iss": "https://rp.example", "aud": "https://op.example",
            "iat": iat, "exp": exp, "jti": "request-id",
            "client_id": "https://rp.example", "response_type": "code",
            "redirect_uri": "https://rp.example/cb", "scope": "openid"
        }))
        .unwrap();
        vec![
            ("client_id".into(), "https://rp.example".into()),
            (
                "request".into(),
                grindvakt::jwt::sign(key, &claims, Some("oauth-authz-req+jwt")).unwrap(),
            ),
        ]
    }

    #[test]
    fn federated_clients_always_need_consent() {
        // A template's consent_required=false only covers its own registration.
        assert!(!consent_needed(false, false, false, false));
        assert!(consent_needed(false, true, false, false));
        assert!(consent_needed(true, false, false, false));
        assert!(consent_needed(true, true, false, false));
        // A recorded approval for the exact scope set is reused...
        assert!(!consent_needed(true, true, true, false));
        assert!(!consent_needed(false, true, true, false));
        // ...unless the RP explicitly asks for a fresh prompt.
        assert!(consent_needed(false, false, true, true));
        assert!(consent_needed(false, true, true, true));
    }

    fn assertion(header: Value, claims: Value) -> Vec<(String, String)> {
        let encode = |value: &Value| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(value.to_string())
        };
        vec![(
            "client_assertion".into(),
            format!("{}.{}.signature", encode(&header), encode(&claims)),
        )]
    }

    #[test]
    fn client_assertion_audience_is_pinned_to_the_token_endpoint() {
        let endpoint = "https://op.example/oauth2/openid/app/token";
        let issuer = "https://op.example/oauth2/openid/app";
        assert!(check_client_assertion(&[], endpoint).is_ok());
        for (header, aud, accepted) in [
            (json!({"alg":"ES256"}), json!(endpoint), true),
            (json!({"alg":"ES256","typ":"JWT"}), json!([endpoint]), true),
            (
                json!({"alg":"ES256","typ":"client-authentication+jwt"}),
                json!(endpoint),
                true,
            ),
            // A request object is addressed to the issuer and must not authenticate.
            (json!({"alg":"ES256"}), json!(issuer), false),
            (json!({"alg":"ES256"}), json!([endpoint, issuer]), false),
            (json!({"alg":"ES256"}), json!([]), false),
            (
                json!({"alg":"ES256","typ":"oauth-authz-req+jwt"}),
                json!(endpoint),
                false,
            ),
            (
                json!({"alg":"ES256","typ":"entity-statement+jwt"}),
                json!(endpoint),
                false,
            ),
        ] {
            let form = assertion(header.clone(), json!({"iss":"rp","aud":aud}));
            assert_eq!(
                check_client_assertion(&form, endpoint).is_ok(),
                accepted,
                "{header} {aud}"
            );
        }
        let malformed = vec![("client_assertion".into(), "not-a-jwt".into())];
        assert!(check_client_assertion(&malformed, endpoint).is_err());
    }

    #[test]
    fn preflight_origins_match_registered_redirect_origins() {
        let redirects = vec![
            "https://app.example:8443/callback".to_owned(),
            "com.example.app://cb".to_owned(),
        ];
        assert!(origin_registered(&redirects, "https://app.example:8443"));
        assert!(!origin_registered(&redirects, "https://app.example"));
        assert!(!origin_registered(&redirects, "https://evil.example"));
        assert!(!origin_registered(&redirects, "null"));
    }

    #[tokio::test]
    async fn request_object_enforces_registered_algorithm_without_jwk_alg() {
        let jwk = grindvakt::jose_rs::jwk::generate_rsa(2048).unwrap();
        let now = Utc::now().timestamp();
        for algorithm in ["PS256", "RS256"] {
            let key = grindvakt::signing_key_from_jwk_json(
                &json!(jwk).to_string(),
                Some(algorithm),
                Some("rp-key"),
            )
            .unwrap();
            let mut client = request_client(&key);
            for registered in [
                None,
                Some("PS256"),
                Some("RS256"),
                Some("none"),
                Some("unknown"),
            ] {
                client.response_policy.request_object_signing_alg = registered.map(str::to_owned);
                let replay = RecordingReplay::default();
                let result = unpack_request_object(
                    &replay,
                    &mut signed_request(&key, json!(now), json!(now + 120)),
                    &client,
                    "https://op.example",
                    300,
                )
                .await;
                let allowed = registered.is_none_or(|value| value == algorithm);
                assert_eq!(
                    result.is_ok(),
                    allowed,
                    "signed {algorithm}, registered {registered:?}"
                );
                assert_eq!(replay.0.lock().unwrap().len(), usize::from(allowed));
            }
        }
    }

    #[tokio::test]
    async fn request_object_replay_ttl_survives_max_age_increase() {
        let jwk = grindvakt::jose_rs::jwk::generate_ec("P-256").unwrap();
        let key = grindvakt::signing_key_from_jwk_json(
            &json!(jwk).to_string(),
            Some("ES256"),
            Some("rp-key"),
        )
        .unwrap();
        let client = request_client(&key);
        let now = Utc::now().timestamp().max(0) as u64;
        let leeway = Validation::new().leeway;
        // A request first consumed under a short policy must remain marked if
        // an administrator later raises the policy to the configured maximum.
        // Include fractional and future iat values, and ensure exp still caps
        // otherwise very long retention.
        for max_age in [300, REQUEST_OBJECT_MAX_AGE_LIMIT] {
            for (iat, exp) in [
                (json!(now - 20), json!(now + 10)),
                (json!(now - 20), json!(now as f64 - 10.5)),
                (json!(now - 20), json!(now + 31_536_000)),
                (json!(now as f64 - 20.25), json!(now + 31_536_000)),
                (json!(now as f64 + 30.75), json!(now + 31_536_000)),
            ] {
                let deadline = (exp.as_f64().unwrap() as u64)
                    .min(iat.as_f64().unwrap() as u64 + REQUEST_OBJECT_MAX_AGE_LIMIT)
                    + leeway
                    + 1;
                let replay = RecordingReplay::default();
                let before = Utc::now().timestamp() as u64;
                unpack_request_object(
                    &replay,
                    &mut signed_request(&key, iat, exp),
                    &client,
                    "https://op.example",
                    max_age,
                )
                .await
                .unwrap();
                let after = Utc::now().timestamp() as u64;
                let ttl = replay.0.lock().unwrap()[0];
                assert!(
                    (deadline - after..=deadline - before).contains(&ttl),
                    "TTL {ttl}, deadline {deadline}, max_age {max_age}"
                );
            }
        }
    }

    #[tokio::test]
    async fn consumed_request_stays_rejected_after_max_age_increase() {
        let jwk = grindvakt::jose_rs::jwk::generate_ec("P-256").unwrap();
        let key = grindvakt::signing_key_from_jwk_json(
            &json!(jwk).to_string(),
            Some("ES256"),
            Some("rp-key"),
        )
        .unwrap();
        let client = request_client(&key);
        let now = Utc::now().timestamp();
        let replay = SimulatedReplay::default();
        let mut request = signed_request(&key, json!(now - 20), json!(now + 3600));
        unpack_request_object(&replay, &mut request, &client, "https://op.example", 300)
            .await
            .unwrap();

        replay.advance(300 + Validation::new().leeway + 2);
        let result = unpack_request_object(
            &replay,
            &mut signed_request(&key, json!(now - 20), json!(now + 3600)),
            &client,
            "https://op.example",
            REQUEST_OBJECT_MAX_AGE_LIMIT,
        )
        .await;
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("request object was already used")
        );
    }
}
