//! RFC 8628 device grants: explicit human approval, bounded polling and live authority.
use super::*;
use ring::rand::{SecureRandom, SystemRandom};

/// Wire grant type advertised only for explicitly enabled registrations.
pub(in crate::oidc) const GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Errors that advance a rate/poll counter are returned as responses so callers commit.
fn failure(code: &str) -> HttpResponse {
    HttpResponse::BadRequest()
        .insert_header(("Cache-Control", "no-store"))
        .json(json!({"error":code}))
}
/// Persist bounded minute counters even when a request is rejected.
/// Wall-clock time includes any wait for the directory lock; transaction time does not.
async fn limit(tx: &DatabaseTransaction, bucket: String, maximum: i32) -> Result<bool, ApiError> {
    let row=sql::one(tx,"INSERT INTO oauth_device_limit(bucket) VALUES($1) ON CONFLICT(bucket) DO UPDATE SET requests=CASE WHEN oauth_device_limit.window_start<clock_timestamp()-interval '1 minute' THEN 1 ELSE LEAST(oauth_device_limit.requests+1,10000) END,window_start=CASE WHEN oauth_device_limit.window_start<clock_timestamp()-interval '1 minute' THEN clock_timestamp() ELSE oauth_device_limit.window_start END RETURNING requests",vec![bucket.into()]).await?.ok_or(ApiError::Unavailable)?;
    Ok(row.try_get::<i32>("", "requests")? <= maximum)
}
/// Socket peer identity cannot be forged through forwarded headers.
fn peer(http: &HttpRequest) -> String {
    http.peer_addr()
        .map(|a| a.ip().to_string())
        .unwrap_or_else(|| "unknown".into())
}
/// Accept human-friendly separators and ASCII case, preserving exactly 40 code bits.
fn normalized(value: &str) -> Option<String> {
    if value.len() > 32 {
        return None;
    }
    let code: String = value
        .chars()
        .filter(|c| *c != '-' && *c != ' ')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    (code.len() == 8 && code.bytes().all(|c| ALPHABET.contains(&c))).then_some(code)
}
/// Keep low-entropy display codes out of database dumps and cross-purpose indexes.
fn user_hash(state: &AppState, code: &str) -> String {
    state
        .secrets
        .name_hash(&format!("oauth-device-user:{code}"))
}
/// Retain a bounded expiry window for protocol errors and remove stale budgets.
async fn prune(tx: &DatabaseTransaction) -> Result<(), ApiError> {
    sql::exec(
        tx,
        "DELETE FROM oauth_device WHERE expires_at<clock_timestamp()-interval '1 hour'",
        vec![],
    )
    .await?;
    sql::exec(
        tx,
        "DELETE FROM oauth_device_confirmation WHERE expires_at<clock_timestamp()",
        vec![],
    )
    .await?;
    sql::exec(
        tx,
        "DELETE FROM oauth_device_limit WHERE window_start<clock_timestamp()-interval '1 hour'",
        vec![],
    )
    .await?;
    Ok(())
}
/// Authenticate/identify the client before creating the two independent code secrets.
pub(super) async fn authorize(
    state: web::Data<AppState>,
    http: HttpRequest,
    body: String,
) -> Result<HttpResponse, Error> {
    let form = pairs(&body)?;
    let name = client_hint(&http, &form)?;
    // Authenticate before the graph lock, then re-read and re-authenticate the
    // registration under it so a concurrent edit cannot be bypassed.
    {
        let app = application(&state.db, &state, &name)
            .await
            .map_err(|_| OAuthError::invalid_client("unknown client"))?;
        let (provider, _) = provider(&state.db, &state, &app).await?;
        provider
            .authenticate_client(
                &form,
                auth_header(&http)?,
                &provider.metadata.token_endpoint,
            )
            .await?;
    }
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let app = application(&tx, &state, &name)
        .await
        .map_err(|_| OAuthError::invalid_client("unknown client"))?;
    let (provider, _) = provider(&tx, &state, &app).await?;
    provider
        .authenticate_client(
            &form,
            auth_header(&http)?,
            &provider.metadata.token_endpoint,
        )
        .await?;
    if !app.config.device_flow {
        return Ok(failure("unauthorized_client"));
    }
    let scopes: BTreeSet<String> = param(&form, "scope")
        .unwrap_or("")
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    let available: BTreeSet<String> = app.config.scope_map.values().flatten().cloned().collect();
    if scopes.is_empty() || scopes.len() > 128 || !scopes.is_subset(&available) {
        return Ok(failure("invalid_scope"));
    }
    prune(&tx).await?;
    if !limit(&tx, "issue:global".into(), 600).await?
        || !limit(&tx, format!("issue:client:{}", app.id), 120).await?
        || !limit(&tx, format!("issue:peer:{}", peer(&http)), 60).await?
    {
        tx.commit().await?;
        return Ok(failure("slow_down"));
    }
    let mut random = [0u8; 8];
    SystemRandom::new()
        .fill(&mut random)
        .map_err(|_| ApiError::Unavailable)?;
    let user: String = random
        .iter()
        .map(|b| ALPHABET[(b & 31) as usize] as char)
        .collect();
    let display = format!("{}-{}", &user[..4], &user[4..]);
    let device = security::token()?;
    sql::exec(&tx,"INSERT INTO oauth_device(device_hash,user_hash,client_id,client_revision,requested_scopes) VALUES($1,$2,$3,$4,$5)",vec![security::token_hash(&device).into(),user_hash(&state,&user).into(),app.id.into(),app.revision.into(),json!(scopes).into()]).await?;
    tx.commit().await?;
    let uri = format!("{}/ui/device", state.origin);
    Ok(HttpResponse::Ok().json(json!({"device_code":device,"user_code":display,"verification_uri":uri,"verification_uri_complete":format!("{uri}?user_code={display}"),"expires_in":300,"interval":5})))
}

/// User-entered code; lookup alone never authorizes the requesting device.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Code {
    user_code: String,
}
/// A valid code is only displayed to a live human session with its requested scopes.
pub(super) async fn preview(
    actor: Operator,
    state: web::Data<AppState>,
    http: HttpRequest,
    input: web::Json<Code>,
) -> Result<HttpResponse, Error> {
    let Operator::Session(session) = &actor else {
        return Err(ApiError::Forbidden.into());
    };
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let access = actor.access(&tx).await?;
    if !limit(&tx, "review:global".into(), 300).await?
        || !limit(
            &tx,
            format!(
                "review:person:{}",
                access.person.ok_or(ApiError::Forbidden)?
            ),
            10,
        )
        .await?
        || !limit(&tx, format!("review:peer:{}", peer(&http)), 30).await?
    {
        tx.commit().await?;
        return Ok(failure("slow_down"));
    }
    // Keep failed lookups inside the committed counter transaction.
    let result = review(&tx, &state, &actor, session, &input.user_code).await;
    tx.commit().await?;
    result
}
/// Bind the visible client and scope set to an independent confirmation secret.
async fn review(
    tx: &DatabaseTransaction,
    state: &AppState,
    actor: &Operator,
    session: &str,
    value: &str,
) -> Result<HttpResponse, Error> {
    let code = normalized(value).ok_or_else(invalid)?;
    let row=sql::one(tx,"SELECT d.*,c.name FROM oauth_device d JOIN oauth_client c ON c.id=d.client_id WHERE d.user_hash=$1 AND d.status='pending' AND d.expires_at>clock_timestamp()",vec![user_hash(state,&code).into()]).await?.ok_or_else(invalid)?;
    let app = application(tx, state, &row.try_get::<String>("", "name")?).await?;
    if !app.config.device_flow || app.revision != row.try_get::<i64>("", "client_revision")? {
        return Err(invalid());
    }
    let (_, _, granted, supplemental) = allowed(tx, actor, &app).await?;
    let requested: BTreeSet<String> = serde_json::from_value(row.try_get("", "requested_scopes")?)
        .map_err(|_| ApiError::Unavailable)?;
    if !requested.is_subset(&granted) {
        return Err(invalid());
    }
    let scopes: BTreeSet<_> = requested.union(&supplemental).cloned().collect();
    let flow = security::token()?;
    sql::exec(tx,"INSERT INTO oauth_device_confirmation(token_hash,device_hash,session_hash,scopes,expires_at) VALUES($1,$2,$3,$4,$5)",vec![security::token_hash(&flow).into(),row.try_get::<String>("","device_hash")?.into(),session.into(),json!(scopes).into(),row.try_get::<DateTime<Utc>>("","expires_at")?.into()]).await?;
    Ok(HttpResponse::Ok().json(json!({"flow":flow,"application":app.config.display_name,"client_id":app.name,"scopes":scopes,"user_code":format!("{}-{}",&code[..4],&code[4..])})))
}
/// A decision is bound to the exact preview and originating session, never its caller's claim.
pub(super) async fn decide(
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
    actor.access(&tx).await?;
    let row=sql::one(&tx,"SELECT d.*,f.scopes AS preview_scopes,c.name FROM oauth_device_confirmation f JOIN oauth_device d ON d.device_hash=f.device_hash JOIN oauth_client c ON c.id=d.client_id WHERE f.token_hash=$1 AND f.session_hash=$2 AND f.expires_at>clock_timestamp() AND d.expires_at>clock_timestamp() AND d.status='pending'",vec![security::token_hash(&input.flow).into(),session.clone().into()]).await?.ok_or_else(invalid)?;
    let app = application(&tx, &state, &row.try_get::<String>("", "name")?).await?;
    if !app.config.device_flow || app.revision != row.try_get::<i64>("", "client_revision")? {
        return Err(invalid());
    }
    let (_, _, granted, supplemental) = allowed(&tx, &actor, &app).await?;
    let requested: BTreeSet<String> = serde_json::from_value(row.try_get("", "requested_scopes")?)
        .map_err(|_| ApiError::Unavailable)?;
    let scopes: BTreeSet<_> = requested.union(&supplemental).cloned().collect();
    if !requested.is_subset(&granted)
        || json!(scopes) != row.try_get::<Value>("", "preview_scopes")?
    {
        return Err(invalid());
    }
    sql::exec(
        &tx,
        "UPDATE oauth_device SET status=$2,session_hash=$3,approved_scopes=$4 WHERE device_hash=$1",
        vec![
            row.try_get::<String>("", "device_hash")?.into(),
            if input.approve { "approved" } else { "denied" }.into(),
            session.clone().into(),
            json!(scopes).into(),
        ],
    )
    .await?;
    tx.commit().await?;
    Ok(HttpResponse::Ok().json(json!({"approved":input.approve})))
}

/// Polling advances counters atomically; successful minting shares artifact replay state.
pub(super) async fn poll(
    tx: &DatabaseTransaction,
    state: &AppState,
    http: &HttpRequest,
    app: &Application,
    mut provider: Provider,
    key: Uuid,
    form: &[(String, String)],
) -> Result<HttpResponse, Error> {
    provider
        .authenticate_client(form, auth_header(http)?, &provider.metadata.token_endpoint)
        .await?;
    if !app.config.device_flow {
        return Ok(failure("unauthorized_client"));
    }
    let device = param(form, "device_code")
        .filter(|s| s.len() <= 128)
        .ok_or_else(invalid)?;
    let hash = security::token_hash(device);
    let row = sql::one(
        tx,
        "SELECT * FROM oauth_device WHERE device_hash=$1 AND client_id=$2",
        vec![hash.clone().into(), app.id.into()],
    )
    .await?
    .ok_or_else(invalid)?;
    if row.try_get::<DateTime<Utc>>("", "expires_at")? <= Utc::now() {
        return Ok(failure("expired_token"));
    }
    if app.revision != row.try_get::<i64>("", "client_revision")? {
        return Err(invalid());
    }
    let status: String = row.try_get("", "status")?;
    if status == "denied" {
        return Ok(failure("access_denied"));
    }
    if status == "consumed" {
        return Err(invalid());
    }
    if row.try_get::<DateTime<Utc>>("", "next_poll")? > Utc::now() {
        sql::exec(tx,"UPDATE oauth_device SET poll_interval=LEAST(poll_interval+5,3600),next_poll=clock_timestamp()+LEAST(poll_interval+5,3600)*interval '1 second' WHERE device_hash=$1",vec![hash.into()]).await?;
        return Ok(failure("slow_down"));
    }
    sql::exec(tx,"UPDATE oauth_device SET next_poll=clock_timestamp()+poll_interval*interval '1 second' WHERE device_hash=$1",vec![hash.clone().into()]).await?;
    if status == "pending" {
        return Ok(failure("authorization_pending"));
    }
    let session: String = row
        .try_get::<Option<String>>("", "session_hash")?
        .ok_or_else(invalid)?;
    let actor = Operator::Session(session.clone());
    let (access, memberships, granted, supplemental) = allowed(tx, &actor, app).await?;
    let requested: BTreeSet<String> = serde_json::from_value(row.try_get("", "requested_scopes")?)
        .map_err(|_| ApiError::Unavailable)?;
    if !requested.is_subset(&granted) {
        return Err(invalid());
    }
    let ceiling: BTreeSet<String> = serde_json::from_value(row.try_get("", "approved_scopes")?)
        .map_err(|_| ApiError::Unavailable)?;
    let current: BTreeSet<_> = requested.union(&supplemental).cloned().collect();
    let issued: BTreeSet<_> = current.intersection(&ceiling).cloned().collect();
    let claims = claims(tx, state, app, &access, &memberships, &issued).await?;
    let expiry = (Utc::now() + Duration::seconds(app.config.refresh_expiry as i64))
        .min(session_deadline(tx, &access).await?);
    let remaining = (expiry - Utc::now()).num_seconds().max(0) as u64;
    if remaining == 0 {
        return Err(invalid());
    }
    provider.lifetimes.access_token_ttl = remaining.min(300);
    provider.lifetimes.id_token_ttl = remaining.min(300);
    provider.lifetimes.refresh_token_ttl = remaining;
    let result = super::mint(
        &provider,
        app,
        &access,
        &issued,
        claims,
        auth_time(tx, &access).await?,
    )
    .await?;
    let grant = Uuid::new_v4();
    sql::exec(tx,"INSERT INTO oauth_grant(id,client_id,rp_client_id,subject,principal_kind,principal_hash,requested_scopes,issued_scopes,expires_at) VALUES($1,$2,$3,$4,'session',$5,$6,$7,$8)",vec![grant.into(),app.id.into(),app.name.clone().into(),access.person.ok_or(ApiError::Forbidden)?.to_string().into(),session.into(),json!(requested).into(),json!(issued).into(),expiry.into()]).await?;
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
    sql::exec(
        tx,
        "UPDATE oauth_device SET status='consumed' WHERE device_hash=$1",
        vec![hash.into()],
    )
    .await?;
    Ok(HttpResponse::Ok().json(result))
}
