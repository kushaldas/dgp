//! Browser-bound, single-use external proofs with a second local authorization check.
use super::*;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use grindvakt::{
    AuthorizationResponseOptions, jose_rs::algorithm::JwsAlgorithm,
    parse_authorization_response_str, rp::IdTokenOptions,
};
use tunnelbana_runtime::actix_web::{
    HttpRequest,
    cookie::{Cookie, SameSite},
};

/// Only known local destinations may survive an external sign-in redirect.
#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Continuation {
    #[serde(default)]
    route: Option<String>,
    #[serde(default)]
    oauth_flow: Option<String>,
}
impl Continuation {
    fn validate(&self) -> Result<(), ApiError> {
        let route = self.route.as_deref().unwrap_or("portal");
        if !matches!(route, "portal" | "admin" | "device" | "oauth")
            || (route == "oauth") != self.oauth_flow.is_some()
            || self.oauth_flow.as_ref().is_some_and(|flow| {
                flow.is_empty()
                    || flow.len() > 8192
                    || !flow
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
            })
        {
            return Err(ApiError::Invalid("invalid sign-in continuation"));
        }
        Ok(())
    }
    fn location(&self) -> String {
        match self.route.as_deref().unwrap_or("portal") {
            "admin" => "/ui/admin".into(),
            "device" => "/ui/device".into(),
            "oauth" => format!(
                "/ui/oauth2#resume={}",
                self.oauth_flow.as_deref().unwrap_or_default()
            ),
            _ => "/ui".into(),
        }
    }
}
#[derive(Serialize, Deserialize)]
struct FlowSecret {
    nonce: String,
    verifier: String,
    continuation: Continuation,
}
struct Flow {
    hash: String,
    credential: Uuid,
    provider: Provider,
    person: Uuid,
    reauth: Option<Uuid>,
    material: Value,
    secret: FlowSecret,
    created_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
}
/// Lax is required for the top-level GET returning from the external provider.
fn cookie(value: String, seconds: i64) -> Cookie<'static> {
    Cookie::build("__Host-dgp-federation", value)
        .path("/")
        .http_only(true)
        .secure(true)
        .same_site(SameSite::Lax)
        .max_age(tunnelbana_runtime::actix_web::cookie::time::Duration::seconds(seconds))
        .finish()
}
/// Counters use wall-clock time after acquiring the graph lock.
async fn limit(tx: &DatabaseTransaction, bucket: String, max: i32) -> Result<bool, ApiError> {
    let row=sql::one(tx,"INSERT INTO federation_attempt(bucket,window_start,attempts) VALUES($1,clock_timestamp(),1) ON CONFLICT(bucket) DO UPDATE SET attempts=CASE WHEN federation_attempt.window_start<=clock_timestamp()-interval '1 minute' THEN 1 ELSE LEAST(federation_attempt.attempts+1,1000000) END,window_start=CASE WHEN federation_attempt.window_start<=clock_timestamp()-interval '1 minute' THEN clock_timestamp() ELSE federation_attempt.window_start END RETURNING attempts",vec![bucket.into()]).await?.ok_or(ApiError::Unavailable)?;
    Ok(row.try_get::<i32>("", "attempts")? <= max)
}
/// Start using pinned metadata, without holding the directory lock over network I/O.
pub(crate) async fn begin(
    tx: DatabaseTransaction,
    request: &HttpRequest,
    state: &AppState,
    person: Uuid,
    credential: Uuid,
    reauth: Option<Uuid>,
    continuation: Option<Continuation>,
) -> Result<HttpResponse, ApiError> {
    let continuation = continuation.unwrap_or_default();
    continuation.validate()?;
    let provider_id=sql::one(&tx,"SELECT federation_provider FROM credential WHERE id=$1 AND person_id=$2 AND kind='federated' AND revoked_at IS NULL",vec![credential.into(),person.into()]).await?.ok_or(ApiError::Unauthorized)?.try_get("","federation_provider")?;
    let provider = provider(&tx, provider_id).await?;
    if !provider.config.enabled {
        return Err(ApiError::Unauthorized);
    }
    let peer = request
        .peer_addr()
        .map(|addr| addr.ip().to_string())
        .unwrap_or_else(|| "unknown".into());
    let allowed = limit(&tx, "global".into(), 600).await?
        && limit(&tx, format!("credential:{credential}"), 10).await?
        && limit(&tx, format!("peer:{}", state.secrets.name_hash(&peer)), 60).await?;
    if !allowed {
        tx.commit().await?;
        return Ok(HttpResponse::TooManyRequests()
            .insert_header(("Retry-After", "60"))
            .json(json!({"error":"too many external sign-in attempts"})));
    }
    sql::exec(
        &tx,
        "DELETE FROM federation_attempt WHERE window_start<clock_timestamp()-interval '2 minutes'",
        vec![],
    )
    .await?;
    sql::exec(&tx,"DELETE FROM federation_flow WHERE expires_at<=clock_timestamp() OR (credential_id=$1 AND state_hash NOT IN (SELECT state_hash FROM federation_flow WHERE credential_id=$1 ORDER BY created_at DESC LIMIT 7))",vec![credential.into()]).await?;
    let nonce = security::token()?;
    let verifier = security::token()?;
    let state_token = security::token()?;
    let browser = security::token()?;
    let hash = security::token_hash(&state_token);
    let challenge = URL_SAFE_NO_PAD.encode(ring::digest::digest(
        &ring::digest::SHA256,
        verifier.as_bytes(),
    ));
    let extra = if reauth.is_some() {
        vec![("prompt", "login"), ("max_age", "0")]
    } else {
        vec![]
    };
    let url = rp::authorization_url(
        &provider.info(),
        &provider.client(state)?,
        &state_token,
        &nonce,
        Some(&challenge),
        &extra,
    )
    .map_err(|_| ApiError::Unavailable)?;
    let encrypted = state.secrets.seal(
        &format!("federation-flow:{hash}"),
        &FlowSecret {
            nonce,
            verifier,
            continuation,
        },
    )?;
    sql::exec(&tx,"INSERT INTO federation_flow(state_hash,browser_hash,credential_id,provider_id,provider_revision,reauth_session,secret) VALUES($1,$2,$3,$4,$5,$6,$7)",vec![hash.into(),security::token_hash(&browser).into(),credential.into(),provider.id.into(),provider.revision.into(),reauth.into(),encrypted.into()]).await?;
    tx.commit().await?;
    Ok(HttpResponse::Ok().cookie(cookie(browser, 300)).json(
        json!({"step":"federated","credential":credential,"challenge":{"authorization_url":url}}),
    ))
}
/// Step-up is bound to the exact original live session and its original credential.
async fn original(
    tx: &DatabaseTransaction,
    request: &HttpRequest,
    state: &AppState,
    reauth: Option<Uuid>,
    credential: Uuid,
) -> Result<(), ApiError> {
    if let Some(session) = reauth {
        let presented = crate::auth::extract_token(request)?;
        if !state.secrets.verify_session(&presented) {
            return Err(ApiError::Unauthorized);
        }
        let access = Operator::Session(security::token_hash(&presented))
            .access(tx)
            .await?;
        if access.session != Some(session) || access.credential != Some(credential) {
            return Err(ApiError::Unauthorized);
        }
    }
    Ok(())
}
/// Consume a matched browser ceremony before exchanging a code with the provider.
async fn consume(
    request: &HttpRequest,
    state: &AppState,
    response: &grindvakt::AuthorizationResponse,
) -> Result<Flow, ApiError> {
    let token = response
        .state()
        .filter(|value| value.len() <= 128)
        .ok_or(ApiError::Unauthorized)?;
    let browser = request
        .cookie("__Host-dgp-federation")
        .filter(|cookie| cookie.value().len() <= 128)
        .ok_or(ApiError::Unauthorized)?;
    let hash = security::token_hash(token);
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let row=sql::one(&tx,"SELECT f.*,c.person_id,c.material FROM federation_flow f JOIN credential c ON c.id=f.credential_id WHERE f.state_hash=$1 AND f.browser_hash=$2 AND f.expires_at>clock_timestamp() AND c.kind='federated' AND c.revoked_at IS NULL AND (c.locked_until IS NULL OR c.locked_until<=clock_timestamp()) FOR UPDATE OF f",vec![hash.clone().into(),security::token_hash(browser.value()).into()]).await?.ok_or(ApiError::Unauthorized)?;
    let provider = provider(&tx, row.try_get("", "provider_id")?).await?;
    if !provider.config.enabled
        || provider.revision != row.try_get::<i64>("", "provider_revision")?
        || !response.matches_iss(
            &provider.config.issuer,
            provider
                .metadata
                .extra
                .get("authorization_response_iss_parameter_supported")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        )
    {
        return Err(ApiError::Unauthorized);
    }
    let person = row.try_get("", "person_id")?;
    credentials::live_person(&tx, person).await?;
    crate::observability::mark(request, &tx, &state.origin, person).await;
    if groups::effective_policy(&tx, person)
        .await?
        .credential_type_minimum
        > crate::policy::CredentialClass::Any
    {
        return Err(ApiError::Unauthorized);
    }
    let credential = row.try_get("", "credential_id")?;
    let reauth = row.try_get("", "reauth_session")?;
    original(&tx, request, state, reauth, credential).await?;
    let secret: FlowSecret = state.secrets.open(
        &format!("federation-flow:{hash}"),
        &row.try_get::<String>("", "secret")?,
    )?;
    sql::exec(
        &tx,
        "DELETE FROM federation_flow WHERE state_hash=$1",
        vec![hash.clone().into()],
    )
    .await?;
    tx.commit().await?;
    Ok(Flow {
        hash,
        person,
        credential,
        reauth,
        provider,
        material: row.try_get("", "material")?,
        secret,
        created_at: row.try_get("", "created_at")?,
        expires_at: row.try_get("", "expires_at")?,
    })
}
/// Verify remote proof, then repeat all mutable local decisions under the directory lock.
async fn complete(request: &HttpRequest, state: &AppState) -> Result<HttpResponse, ApiError> {
    let authority = request
        .uri()
        .authority()
        .map(|value| value.as_str())
        .or_else(|| {
            request
                .headers()
                .get("host")
                .and_then(|value| value.to_str().ok())
        });
    let expected = url::Url::parse(&state.origin).map_err(|_| ApiError::Unavailable)?;
    if request.query_string().len() > 16384
        || !authority
            .and_then(|value| url::Url::parse(&format!("https://{value}")).ok())
            .is_some_and(|url| {
                url.username().is_empty()
                    && url.password().is_none()
                    && url.origin() == expected.origin()
            })
    {
        return Err(ApiError::Unauthorized);
    }
    let response = parse_authorization_response_str(
        request.query_string(),
        &AuthorizationResponseOptions::new(),
    )
    .map_err(|_| ApiError::Unauthorized)?;
    let flow = consume(request, state, &response).await?;
    if response.is_error() {
        return Err(ApiError::Unauthorized);
    }
    let code = response.code().ok_or(ApiError::Unauthorized)?;
    let http = flow.provider.config.http()?;
    let info = flow.provider.info();
    let client = flow.provider.client(state)?;
    let tokens = rp::exchange_code(&http, &info, &client, code, Some(&flow.secret.verifier))
        .await
        .map_err(|_| ApiError::Unauthorized)?;
    let keys = rp::fetch_jwks(
        &http,
        info.jwks_uri.as_deref().ok_or(ApiError::Unavailable)?,
        &info.issuer,
    )
    .await
    .map_err(|_| ApiError::Unauthorized)?;
    let algorithms = [if flow.provider.config.legacy_crypto {
        JwsAlgorithm::RS256
    } else {
        JwsAlgorithm::ES256
    }];
    let mut options = IdTokenOptions::new()
        .with_leeway(5)
        .with_access_token(&tokens.access_token)
        .with_authorization_code(code);
    if flow.reauth.is_some() {
        options = options.with_max_age(300);
    }
    let verify = || {
        rp::verify_id_token_with(
            &keys,
            &tokens.id_token,
            &info.issuer,
            &client.client_id,
            Some(&flow.secret.nonce),
            &algorithms,
            &[],
            &options,
        )
        .map_err(|_| ApiError::Unauthorized)
    };
    let claims = verify()?;
    if flow.reauth.is_some()
        && !claims
            .extra
            .get("auth_time")
            .and_then(Value::as_f64)
            .is_some_and(|at| {
                at.is_finite() && at.floor() >= flow.created_at.timestamp() as f64 - 5.0
            })
    {
        return Err(ApiError::Unauthorized);
    }
    let subject = claims.sub.ok_or(ApiError::Unauthorized)?;
    let digest = subject_hash(state, flow.provider.id, &subject);
    if flow.material["subject_hash"].as_str() != Some(digest.as_str()) {
        return Err(ApiError::Unauthorized);
    }
    if let Some(endpoint) = &info.userinfo_endpoint {
        rp::fetch_userinfo(
            &http,
            endpoint,
            &tokens.access_token,
            &subject,
            &info.issuer,
        )
        .await
        .map_err(|_| ApiError::Unauthorized)?;
    }
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    // Repeat time validation after possible lock contention; no HTTP occurs here.
    verify()?;
    if flow.expires_at <= Utc::now() {
        return Err(ApiError::Unauthorized);
    }
    let current = provider(&tx, flow.provider.id).await?;
    if !current.config.enabled
        || current.revision != flow.provider.revision
        || !available(&tx, flow.credential).await?
    {
        return Err(ApiError::Unauthorized);
    }
    let row=sql::one(&tx,"SELECT material FROM credential WHERE id=$1 AND person_id=$2 AND federation_provider=$3 AND revoked_at IS NULL AND (locked_until IS NULL OR locked_until<=clock_timestamp())",vec![flow.credential.into(),flow.person.into(),flow.provider.id.into()]).await?.ok_or(ApiError::Unauthorized)?;
    let material: Value = row.try_get("", "material")?;
    if material["subject_hash"].as_str() != Some(digest.as_str()) {
        return Err(ApiError::Unauthorized);
    }
    credentials::live_person(&tx, flow.person).await?;
    original(&tx, request, state, flow.reauth, flow.credential).await?;
    let completed = crate::login::complete_federation(
        tx,
        state,
        flow.person,
        flow.credential,
        flow.reauth,
        material,
        flow.hash,
    )
    .await?;
    let mut result = HttpResponse::SeeOther();
    for cookie in completed.cookies() {
        result.cookie(cookie.into_owned());
    }
    Ok(result
        .cookie(cookie(String::new(), 0))
        .insert_header(("Location", flow.secret.continuation.location()))
        .insert_header(("Cache-Control", "no-store"))
        .insert_header(("Referrer-Policy", "no-referrer"))
        .finish())
}
/// Callback failures disclose neither provider responses nor issued token material.
pub(super) async fn callback(request: HttpRequest, state: web::Data<AppState>) -> HttpResponse {
    match complete(&request,&state).await {
        Ok(response)=>response,
        Err(_)=>HttpResponse::Unauthorized().insert_header(("Cache-Control","no-store")).insert_header(("Referrer-Policy","no-referrer")).insert_header(("Content-Security-Policy","default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'"))
            .content_type("text/html; charset=utf-8").body("<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><title>External sign-in</title><style>body{background:white;color:#18232b;font:18px system-ui;max-width:40rem;margin:4rem auto;padding:0 1.5rem}</style><h1>External sign-in could not be completed</h1><p>Start a new sign-in and use the external account enrolled for this identity.</p><a href=\"/ui\">Return to sign in</a></html>"),
    }
}
