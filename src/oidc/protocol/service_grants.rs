//! Machine grants preserve the service API credential's live authority and ceiling.
use super::*;
use grindvakt::tokens::AuthCodePayload;

const EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
const ACCESS: &str = "urn:ietf:params:oauth:token-type:access_token";

/// Tokens used as machine subjects must be signed service API credentials.
pub(super) fn subject(state: &AppState, value: &str) -> Result<Operator, Error> {
    if value.len() > 256
        || !value
            .strip_prefix("svc_")
            .is_some_and(|s| state.secrets.verify_session(s))
    {
        return Err(invalid());
    }
    Ok(Operator::Service(security::token_hash(value)))
}
/// Account and API-token expiration also bound externally verifiable ID tokens.
pub(super) async fn deadline<C: ConnectionTrait>(
    db: &C,
    access: &Access,
    maximum: DateTime<Utc>,
) -> Result<(DateTime<Utc>, DateTime<Utc>), ApiError> {
    let row=sql::one(db,"SELECT t.created_at,t.expires_at,s.expires_at AS account_expiry FROM service_token t JOIN service_account s ON s.id=t.service_id WHERE t.id=$1",vec![access.session.ok_or(ApiError::Unauthorized)?.into()]).await?.ok_or(ApiError::Unauthorized)?;
    let mut end = maximum;
    for key in ["expires_at", "account_expiry"] {
        if let Some(value) = row.try_get::<Option<DateTime<Utc>>>("", key)? {
            end = end.min(value);
        }
    }
    Ok((row.try_get("", "created_at")?, end))
}
/// Execute after loading the registration under the directory graph lock.
pub(super) async fn issue(
    tx: &DatabaseTransaction,
    state: &AppState,
    http: &HttpRequest,
    app: &Application,
    mut provider: Provider,
    key: Uuid,
    form: &[(String, String)],
) -> Result<HttpResponse, Error> {
    let exchange = param(form, "grant_type") == Some(EXCHANGE);
    let actor = if exchange {
        if auth_header(http)?.is_some()
            || [
                "client_secret",
                "client_assertion",
                "actor_token",
                "actor_token_type",
            ]
            .iter()
            .any(|k| param(form, k).is_some())
        {
            return Err(OAuthError::invalid_request(
                "token exchange accepts only the service subject credential",
            )
            .into());
        }
        if param(form, "subject_token_type") != Some(ACCESS)
            || param(form, "requested_token_type").is_some_and(|v| v != ACCESS)
        {
            return Err(OAuthError::invalid_request("unsupported token type").into());
        }
        if param(form, "audience") != Some(app.name.as_str()) {
            return Err(Error::Target);
        }
        if let Some(resource) = param(form, "resource") {
            if resource != provider.metadata.issuer
                && app.config.landing_url.as_deref() != Some(resource)
            {
                return Err(Error::Target);
            }
            if url::Url::parse(resource)
                .map_or(true, |u| u.fragment().is_some() || u.scheme() != "https")
            {
                return Err(Error::Target);
            }
        }
        subject(state, param(form, "subject_token").ok_or_else(invalid)?)?
    } else {
        if app.config.public {
            return Err(OAuthError::invalid_client("confidential client required").into());
        }
        provider
            .authenticate_client(form, auth_header(http)?, &provider.metadata.token_endpoint)
            .await?;
        Operator::Service(
            app.service_hash
                .clone()
                .ok_or_else(|| OAuthError::invalid_grant("client has no service binding"))?,
        )
    };
    let (access, memberships, granted, supplemental) = allowed(tx, &actor, app).await?;
    let requested: BTreeSet<String> = param(form, "scope")
        .unwrap_or("")
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    if requested.is_empty()
        || !requested.is_subset(&granted)
        || (!exchange && requested.contains("openid"))
    {
        return Err(OAuthError::new(
            OAuthErrorCode::InvalidScope,
            "requested service scopes are not granted",
        )
        .into());
    }
    let mut issued: BTreeSet<_> = requested.union(&supplemental).cloned().collect();
    if !exchange {
        issued.remove("openid");
    }
    let claims = claims(tx, state, app, &access, &memberships, &issued).await?;
    let (created, expiry) = deadline(
        tx,
        &access,
        Utc::now() + Duration::seconds(app.config.refresh_expiry as i64),
    )
    .await?;
    let remaining = (expiry - Utc::now()).num_seconds().max(0) as u64;
    if remaining == 0 {
        return Err(invalid());
    }
    provider.lifetimes.access_token_ttl = remaining.min(300);
    provider.lifetimes.id_token_ttl = remaining.min(300);
    provider.lifetimes.refresh_token_ttl = remaining;
    // Reuse the provider's existing, audited token minting. This code is internal
    // to the already-authorized machine grant, never delivered to a browser/client.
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
    let mut result = provider
        .handle_token_request(
            &internal_form,
            internal_auth.as_deref(),
            &provider.metadata.token_endpoint,
            None,
        )
        .await?;
    if !exchange {
        result.refresh_token = None;
        result.id_token = None;
    }
    let Operator::Service(hash) = actor else {
        return Err(ApiError::Forbidden.into());
    };
    let grant = Uuid::new_v4();
    sql::exec(tx,"INSERT INTO oauth_grant(id,client_id,principal_kind,principal_hash,requested_scopes,issued_scopes,expires_at,client_credentials) VALUES($1,$2,'service',$3,$4,$5,$6,$7)",vec![grant.into(),app.id.into(),hash.into(),json!(requested).into(),json!(issued).into(),expiry.into(),(!exchange).into()]).await?;
    let access_expiry = provider
        .codec
        .open_access_token(&result.access_token)
        .map_err(|_| ApiError::Unavailable)?
        .exp;
    artifact(
        tx,
        &result.access_token,
        grant,
        key,
        "access",
        DateTime::from_timestamp(access_expiry as i64, 0).ok_or(ApiError::Unavailable)?,
        &issued,
    )
    .await?;
    if let Some(refresh) = &result.refresh_token {
        artifact(tx, refresh, grant, key, "refresh", expiry, &issued).await?;
    }
    let mut value = json!(result);
    if exchange {
        value["issued_token_type"] = json!(ACCESS);
    }
    Ok(HttpResponse::Ok().json(value))
}
