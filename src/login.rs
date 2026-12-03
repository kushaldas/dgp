//! Stepped login, same-credential reauthentication and immediate session revocation.

use crate::{
    api::AppState,
    auth::Operator,
    auth_rate,
    auth_rate::Verdict,
    credentials::{self, Mfa},
    error::ApiError,
    groups, security, sql,
};
use chrono::{DateTime, Duration, Utc};
use sea_orm::{DatabaseTransaction, TransactionTrait};
use serde::Deserialize;
use serde_json::{Value, json};
use tunnelbana_runtime::actix_web::{
    HttpRequest, HttpResponse,
    cookie::{Cookie, SameSite},
    web,
};
use uuid::Uuid;
use webauthn_rs::prelude::*;

/// Bind authentication and session management under the common API scope.
pub fn configure(routes: &mut web::ServiceConfig) {
    routes
        .route("/auth/start", web::post().to(start))
        .route("/auth/totp", web::post().to(second_factor))
        .route("/auth/password", web::post().to(password))
        .route("/auth/passkey", web::post().to(passkey))
        .route("/auth/session", web::get().to(current))
        .route("/auth/logout", web::post().to(logout))
        .route("/persons/{id}/sessions", web::get().to(sessions))
        .route("/persons/{id}/sessions/{session}", web::delete().to(revoke))
        .route("/system/revoke-sessions", web::post().to(revoke_domain))
        .route("/bootstrap/complete", web::post().to(complete_bootstrap));
}

/// Browser cookies are host-only, HTTPS-only and unavailable to scripts.
fn cookie(name: &'static str, value: String, seconds: i64) -> Cookie<'static> {
    Cookie::build(name, value)
        .path("/")
        .http_only(true)
        .secure(true)
        .same_site(if name == "__Host-dgp-session" {
            SameSite::Lax
        } else {
            SameSite::Strict
        })
        .max_age(tunnelbana_runtime::actix_web::cookie::time::Duration::seconds(seconds))
        .finish()
}

/// Bind public authentication ceremonies to the configured relying-party origin.
fn origin(request: &HttpRequest, state: &AppState) -> Result<(), ApiError> {
    if let Some(value) = request.headers().get("origin")
        && value.to_str().ok() != Some(state.origin.as_str())
    {
        return Err(ApiError::Forbidden);
    }
    Ok(())
}

/// The connecting address used for admission and per-peer failure holds.
fn peer(request: &HttpRequest) -> Option<std::net::IpAddr> {
    request.peer_addr().map(|addr| addr.ip())
}

/// Resolve a login name to its undeleted person.
async fn live(tx: &DatabaseTransaction, name: &str) -> Result<Uuid, ApiError> {
    Ok(sql::one(
        tx,
        "SELECT id FROM person WHERE name=$1 AND deleted_at IS NULL",
        vec![name.into()],
    )
    .await?
    .ok_or(ApiError::Unauthorized)?
    .try_get("", "id")?)
}

/// Only clients without browser fetch metadata receive the session token in the body.
/// Browsers always send `Origin` or `Sec-Fetch-Mode` on these POSTs and page scripts
/// cannot suppress either, so script injection cannot read a browser session's bearer.
fn bearer_client(request: &HttpRequest) -> bool {
    let headers = request.headers();
    !headers.contains_key("origin") && !headers.contains_key("sec-fetch-mode")
}

/// Client chooses an enrolled credential, never claims its strength or account UUID.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Start {
    name: String,
    credential: Option<Uuid>,
    #[serde(default)]
    reauth: bool,
    continuation: Option<crate::federation::Continuation>,
}

/// Start a bounded server-held challenge, optionally bound to the existing session.
async fn start(
    request: HttpRequest,
    state: web::Data<AppState>,
    input: web::Json<Start>,
    actor: Option<Operator>,
) -> Result<HttpResponse, ApiError> {
    origin(&request, &state)?;
    if input.name.len() > 64 {
        return Err(ApiError::Unauthorized);
    }
    let peer = peer(&request);
    let name = input.name.to_ascii_lowercase();
    // Count the ceremony in its own short transaction: every later rejection keeps
    // its rate-limit evidence, and the shared counters are never held under the graph lock.
    let tx = state.db.begin().await?;
    let person = live(&tx, &name).await?;
    crate::observability::mark(&request, &tx, &state.origin, person).await;
    credentials::live_person(&tx, person).await?;
    let admitted = auth_rate::admit(&tx, &state, peer, person).await?;
    tx.commit().await?;
    if !admitted {
        return Err(ApiError::RateLimited);
    }
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    if live(&tx, &name).await? != person {
        return Err(ApiError::Unauthorized);
    }
    credentials::live_person(&tx, person).await?;
    let mut credential = input.credential;
    let reauth = if input.reauth {
        let access = actor.ok_or(ApiError::Unauthorized)?.access(&tx).await?;
        if access.person != Some(person)
            || (credential.is_some() && credential != access.credential)
        {
            return Err(ApiError::Forbidden);
        }
        credential = access.credential;
        Some(access.session.ok_or(ApiError::Forbidden)?)
    } else {
        None
    };
    let rows = sql::all(&tx, "SELECT id,label,kind,material FROM credential WHERE person_id=$1 AND revoked_at IS NULL AND ($2::uuid IS NULL OR id=$2) ORDER BY created_at LIMIT 64", vec![person.into(),credential.into()]).await?;
    let policy = groups::effective_policy(&tx, person).await?;
    let trust = crate::attestation::trust(&tx, &policy).await?;
    let mut available = Vec::new();
    for row in rows {
        let kind: String = row.try_get("", "kind")?;
        if crate::attestation::permitted(&kind, &row.try_get("", "material")?, &policy, &trust)
            && (kind != "federated"
                || crate::federation::available(&tx, row.try_get("", "id")?).await?)
        {
            available.push(row);
        }
    }
    if available.is_empty() {
        return Err(ApiError::Unauthorized);
    }
    if credential.is_none() && available.len() > 1 {
        let choices = available.iter().map(|r| Ok(json!({"uuid":r.try_get::<Uuid>("","id")?,"label":r.try_get::<String>("","label")?,"kind":r.try_get::<String>("","kind")?}))).collect::<Result<Vec<_>, ApiError>>()?;
        tx.commit().await?;
        return Ok(HttpResponse::Ok().json(json!({"step":"choose","credentials":choices})));
    }
    let row = &available[0];
    let id: Uuid = row.try_get("", "id")?;
    if auth_rate::locked(&tx, &state, peer, auth_rate::Proof::Credential(id)).await? {
        return Err(ApiError::Unauthorized);
    }
    let kind: String = row.try_get("", "kind")?;
    if kind == "federated" {
        return crate::federation::begin(
            tx,
            &request,
            &state,
            person,
            id,
            reauth,
            input.continuation.clone(),
        )
        .await;
    }
    let (step, challenge, stored) = if kind == "mfa" {
        ("totp", Value::Null, Value::Null)
    } else if kind == "password" {
        ("password", Value::Null, Value::Null)
    } else if kind == "attested_passkey" {
        let key: AttestedPasskey = serde_json::from_value(row.try_get("", "material")?)
            .map_err(|_| ApiError::Unavailable)?;
        let (challenge, auth) = state
            .webauthn
            .start_attested_passkey_authentication(&[key])
            .map_err(|_| ApiError::Unauthorized)?;
        ("passkey", json!(challenge), json!(auth))
    } else {
        let key: Passkey = serde_json::from_value(row.try_get("", "material")?)
            .map_err(|_| ApiError::Unavailable)?;
        let (challenge, auth) = state
            .webauthn
            .start_passkey_authentication(&[key])
            .map_err(|_| ApiError::Unauthorized)?;
        ("passkey", json!(challenge), json!(auth))
    };
    // Bound outstanding challenges per credential, regardless of how many clients retry.
    sql::exec(&tx, "DELETE FROM auth_challenge WHERE expires_at<=now() OR (credential_id=$1 AND token_hash NOT IN (SELECT token_hash FROM auth_challenge WHERE credential_id=$1 ORDER BY expires_at DESC LIMIT 7))", vec![id.into()]).await?;
    let token = security::token()?;
    sql::exec(&tx, "INSERT INTO auth_challenge(token_hash,person_id,credential_id,reauth_session,stage,state,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7)", vec![security::token_hash(&token).into(),person.into(),id.into(),reauth.into(),step.into(),stored.into(),(Utc::now()+Duration::minutes(5)).into()]).await?;
    tx.commit().await?;
    Ok(HttpResponse::Ok()
        .cookie(cookie("__Host-dgp-login", token, 300))
        .json(json!({"step":step,"credential":id,"challenge":challenge})))
}

/// Server-held challenge and current credential material, fetched under row locks.
struct Challenge {
    hash: String,
    person: Uuid,
    credential: Uuid,
    reauth: Option<Uuid>,
    state: Value,
    material: Value,
    kind: String,
    last_totp: i64,
}

/// Require the Secure challenge cookie and check its account and credential again.
/// `lock` takes the graph lock first; the password step reads without it and rechecks
/// everything under the lock after its KDF.
async fn challenge(
    tx: &DatabaseTransaction,
    request: &HttpRequest,
    state: &AppState,
    step: &str,
    lock: bool,
) -> Result<Challenge, ApiError> {
    origin(request, state)?;
    if lock {
        groups::lock_graph(tx).await?;
    }
    let token = request
        .cookie("__Host-dgp-login")
        .ok_or(ApiError::Unauthorized)?;
    if token.value().len() > 128 {
        return Err(ApiError::Unauthorized);
    }
    let hash = security::token_hash(token.value());
    let row = sql::one(tx, "SELECT a.person_id,a.credential_id,a.reauth_session,a.state,c.kind,c.material,c.last_totp_step FROM auth_challenge a JOIN credential c ON c.id=a.credential_id WHERE a.token_hash=$1 AND a.stage=$2 AND a.expires_at>now() AND c.revoked_at IS NULL AND (c.locked_until IS NULL OR c.locked_until<=now()) FOR UPDATE OF a,c", vec![hash.clone().into(),step.into()]).await?.ok_or(ApiError::Unauthorized)?;
    let attempt = Challenge {
        hash,
        person: row.try_get("", "person_id")?,
        credential: row.try_get("", "credential_id")?,
        reauth: row.try_get("", "reauth_session")?,
        state: row.try_get("", "state")?,
        material: row.try_get("", "material")?,
        kind: row.try_get("", "kind")?,
        last_totp: row.try_get("", "last_totp_step")?,
    };
    crate::observability::mark(request, tx, &state.origin, attempt.person).await;
    if auth_rate::locked(
        tx,
        state,
        peer(request),
        auth_rate::Proof::Credential(attempt.credential),
    )
    .await?
    {
        return Err(ApiError::Unauthorized);
    }
    admissible(tx, request, state, &attempt).await?;
    Ok(attempt)
}

/// Recheck the live account, credential policy and any session bound for step-up.
async fn admissible(
    tx: &DatabaseTransaction,
    request: &HttpRequest,
    state: &AppState,
    attempt: &Challenge,
) -> Result<(), ApiError> {
    credentials::live_person(tx, attempt.person).await?;
    let policy = groups::effective_policy(tx, attempt.person).await?;
    let trust = crate::attestation::trust(tx, &policy).await?;
    if !crate::attestation::permitted(&attempt.kind, &attempt.material, &policy, &trust) {
        return Err(ApiError::Unauthorized);
    }
    if let Some(session) = attempt.reauth {
        let row = sql::one(
            tx,
            "SELECT token_hash FROM user_session WHERE id=$1",
            vec![session.into()],
        )
        .await?
        .ok_or(ApiError::Unauthorized)?;
        let session_hash: String = row.try_get("", "token_hash")?;
        let presented = crate::auth::extract_token(request)?;
        if !state.secrets.verify_session(&presented)
            || security::token_hash(&presented) != session_hash
        {
            return Err(ApiError::Unauthorized);
        }
        Operator::Session(session_hash).access(tx).await?;
    }
    Ok(())
}

/// Escalate this peer's hold, and consume the attempt. `second_factor` marks a wrong
/// TOTP or recovery code submitted with the correct password, which also escalates the
/// account-wide hold.
async fn fail(
    tx: DatabaseTransaction,
    request: &HttpRequest,
    state: &AppState,
    attempt: Challenge,
    second_factor: bool,
) -> Result<HttpResponse, ApiError> {
    auth_rate::fail(
        &tx,
        state,
        peer(request),
        auth_rate::Proof::Credential(attempt.credential),
        second_factor,
    )
    .await?;
    sql::exec(
        &tx,
        "DELETE FROM auth_challenge WHERE token_hash=$1",
        vec![attempt.hash.into()],
    )
    .await?;
    credentials::event(
        &tx,
        attempt.person,
        Some(attempt.credential),
        "authentication.failed",
    )
    .await?;
    tx.commit().await?;
    Err(ApiError::Unauthorized)
}

/// One TOTP or one recovery code is required before a password can be evaluated.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Factor {
    code: String,
}

/// Consume the exact TOTP time step or recovery digest atomically before continuing.
///
/// Every code advances to the password step and the outcome is only applied there, so
/// this response is no oracle for the code, and only a caller who also knows the
/// password can escalate the account-wide hold.
async fn second_factor(
    request: HttpRequest,
    state: web::Data<AppState>,
    input: web::Json<Factor>,
) -> Result<HttpResponse, ApiError> {
    let tx = state.db.begin().await?;
    let attempt = challenge(&tx, &request, &state, "totp", true).await?;
    let mut mfa = Mfa::open(
        &state.secrets,
        attempt.credential,
        attempt.material.as_str().ok_or(ApiError::Unavailable)?,
    )?;
    // An oversized code is treated as wrong; the empty code matches nothing.
    let code = if input.code.len() <= 128 {
        input.code.as_str()
    } else {
        ""
    };
    let step = credentials::totp(&mfa.secret)?.check_current(code);
    let proved = if let Some(step) = step.filter(|step| *step as i64 > attempt.last_totp) {
        sql::exec(
            &tx,
            "UPDATE credential SET last_totp_step=$2 WHERE id=$1",
            vec![attempt.credential.into(), (step as i64).into()],
        )
        .await?;
        true
    } else if let Some(index) = mfa
        .recovery
        .iter()
        .position(|hash| hash == &security::token_hash(code))
    {
        mfa.recovery.remove(index);
        // A proven one-time code may consume recovery material even when enrollment
        // belongs to an external source. This capability is transaction-local.
        sql::one(
            &tx,
            "SELECT set_config('dgp.verified_credential',$1,true)",
            vec![attempt.credential.to_string().into()],
        )
        .await?;
        sql::exec(
            &tx,
            "UPDATE credential SET material=$2 WHERE id=$1",
            vec![
                attempt.credential.into(),
                json!(mfa.seal(&state.secrets, attempt.credential)?).into(),
            ],
        )
        .await?;
        true
    } else {
        false
    };
    sql::exec(&tx, "UPDATE auth_challenge SET stage='password',state=$2,expires_at=LEAST(expires_at,now()+interval '60 seconds') WHERE token_hash=$1", vec![attempt.hash.into(),json!({"second_factor":proved}).into()]).await?;
    tx.commit().await?;
    Ok(HttpResponse::Ok().json(json!({"step":"password"})))
}

/// MFA requires its second factor; migration-only password challenges remain single factor.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Password {
    password: String,
}

/// Verify only the server-selected credential path, preserving its actual assurance.
///
/// The password KDF runs without the graph lock. The challenge is consumed first, so
/// concurrent requests cannot multiply its cost; afterwards the credential, account,
/// policy, holds and any step-up session are rechecked under the lock before writing.
async fn password(
    request: HttpRequest,
    state: web::Data<AppState>,
    input: web::Json<Password>,
) -> Result<HttpResponse, ApiError> {
    let attempt = {
        let tx = state.db.begin().await?;
        let attempt = challenge(&tx, &request, &state, "password", false).await?;
        sql::exec(
            &tx,
            "DELETE FROM auth_challenge WHERE token_hash=$1",
            vec![attempt.hash.clone().into()],
        )
        .await?;
        tx.commit().await?;
        attempt
    };
    let verdict = if input.password.chars().count() > 128 {
        Verdict::Invalid
    } else {
        match attempt.kind.as_str() {
            "mfa" => {
                let mfa = Mfa::open(
                    &state.secrets,
                    attempt.credential,
                    attempt.material.as_str().ok_or(ApiError::Unavailable)?,
                )?;
                if security::verify_password(input.password.clone(), mfa.password).await? {
                    Verdict::Valid(None)
                } else {
                    Verdict::Invalid
                }
            }
            "password" => {
                credentials::legacy::check(
                    &state,
                    attempt.credential,
                    &attempt.material,
                    input.password.clone(),
                )
                .await?
            }
            _ => Verdict::Invalid,
        }
    };
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    // Any change to the verified credential since it was read voids this proof.
    let current = sql::one(
        &tx,
        "SELECT kind,material FROM credential WHERE id=$1 AND person_id=$2 AND revoked_at IS NULL FOR UPDATE",
        vec![attempt.credential.into(), attempt.person.into()],
    )
    .await?
    .ok_or(ApiError::Unauthorized)?;
    if current.try_get::<String>("", "kind")? != attempt.kind
        || current.try_get::<Value>("", "material")? != attempt.material
    {
        return Err(ApiError::Unauthorized);
    }
    // MFA succeeds only with both factors; the TOTP step recorded its outcome.
    let second = attempt.kind != "mfa" || attempt.state["second_factor"] == json!(true);
    let upgrade = match verdict {
        Verdict::Invalid => return fail(tx, &request, &state, attempt, false).await,
        Verdict::Valid(_) if !second => return fail(tx, &request, &state, attempt, true).await,
        Verdict::Valid(upgrade) => upgrade,
    };
    // A hold set by a concurrent failure also blocks a correct guess.
    if auth_rate::locked(
        &tx,
        &state,
        peer(&request),
        auth_rate::Proof::Credential(attempt.credential),
    )
    .await?
    {
        return Err(ApiError::Unauthorized);
    }
    admissible(&tx, &request, &state, &attempt).await?;
    if let Some(sealed) = upgrade {
        credentials::legacy::upgrade(&tx, attempt.person, attempt.credential, sealed).await?;
    }
    let bearer = bearer_client(&request);
    success(tx, &state, attempt, bearer).await
}

/// Verify the stored server challenge and update authenticator counter/backup state.
async fn passkey(
    request: HttpRequest,
    state: web::Data<AppState>,
    input: web::Json<PublicKeyCredential>,
) -> Result<HttpResponse, ApiError> {
    let tx = state.db.begin().await?;
    let attempt = challenge(&tx, &request, &state, "passkey", true).await?;
    let material = if attempt.kind == "attested_passkey" {
        let auth: AttestedPasskeyAuthentication =
            serde_json::from_value(attempt.state.clone()).map_err(|_| ApiError::Unavailable)?;
        let result = match state
            .webauthn
            .finish_attested_passkey_authentication(&input, &auth)
        {
            Ok(result) => result,
            Err(_) => return fail(tx, &request, &state, attempt, false).await,
        };
        let mut key: AttestedPasskey =
            serde_json::from_value(attempt.material.clone()).map_err(|_| ApiError::Unavailable)?;
        if key.update_credential(&result).is_none() {
            return fail(tx, &request, &state, attempt, false).await;
        }
        json!(key)
    } else {
        let auth: PasskeyAuthentication =
            serde_json::from_value(attempt.state.clone()).map_err(|_| ApiError::Unavailable)?;
        let result = match state.webauthn.finish_passkey_authentication(&input, &auth) {
            Ok(result) => result,
            Err(_) => return fail(tx, &request, &state, attempt, false).await,
        };
        let mut key: Passkey =
            serde_json::from_value(attempt.material.clone()).map_err(|_| ApiError::Unavailable)?;
        if key.update_credential(&result).is_none() {
            return fail(tx, &request, &state, attempt, false).await;
        }
        json!(key)
    };
    // Only verified authenticator bookkeeping may bypass enrollment ownership.
    sql::one(
        &tx,
        "SELECT set_config('dgp.verified_credential',$1,true)",
        vec![attempt.credential.to_string().into()],
    )
    .await?;
    sql::exec(
        &tx,
        "UPDATE credential SET material=$2 WHERE id=$1",
        vec![attempt.credential.into(), material.into()],
    )
    .await?;
    let bearer = bearer_client(&request);
    success(tx, &state, attempt, bearer).await
}

/// Complete exactly one challenge; initial sessions are read-only, step-up is bounded.
async fn success(
    tx: DatabaseTransaction,
    state: &AppState,
    attempt: Challenge,
    bearer: bool,
) -> Result<HttpResponse, ApiError> {
    let policy = groups::effective_policy(&tx, attempt.person).await?;
    let trust = crate::attestation::trust(&tx, &policy).await?;
    if !crate::attestation::permitted(&attempt.kind, &attempt.material, &policy, &trust) {
        return Err(ApiError::Unauthorized);
    }
    sql::exec(
        &tx,
        "DELETE FROM auth_challenge WHERE token_hash=$1",
        vec![attempt.hash.into()],
    )
    .await?;
    sql::exec(
        &tx,
        "UPDATE credential SET failures=0,locked_until=NULL WHERE id=$1",
        vec![attempt.credential.into()],
    )
    .await?;
    let mut response = HttpResponse::Ok();
    response.cookie(cookie("__Host-dgp-login", String::new(), 0));
    let result = if let Some(session) = attempt.reauth {
        sql::exec(
            &tx,
            "UPDATE user_session SET elevated_at=now() WHERE id=$1",
            vec![session.into()],
        )
        .await?;
        json!({"session":session,"writable":true,"privilege_expires_in":policy.privilege_expiry})
    } else {
        let token = state.secrets.session_token()?;
        let id = Uuid::new_v4();
        let expires = Utc::now() + Duration::seconds(policy.auth_expiry.into());
        sql::exec(&tx, "INSERT INTO user_session(id,token_hash,person_id,credential_id,expires_at,epoch) SELECT $1,$2,$3,$4,$5,session_epoch FROM domain_security", vec![id.into(),security::token_hash(&token).into(),attempt.person.into(),attempt.credential.into(),expires.into()]).await?;
        response.cookie(cookie(
            "__Host-dgp-session",
            token.clone(),
            policy.auth_expiry.into(),
        ));
        let mut result = json!({"session":id,"expires_at":expires,"writable":false});
        if bearer {
            result["token"] = json!(token);
        }
        result
    };
    credentials::event(
        &tx,
        attempt.person,
        Some(attempt.credential),
        if attempt.reauth.is_some() {
            "authentication.elevated"
        } else {
            "authentication.succeeded"
        },
    )
    .await?;
    tx.commit().await?;
    Ok(response.json(result))
}

/// Show a safe summary of the current identity and effective permissions.
async fn current(actor: Operator, state: web::Data<AppState>) -> Result<HttpResponse, ApiError> {
    let access = actor.access(&state.db).await?;
    Ok(HttpResponse::Ok().json(json!({"person":access.person,"session":access.session,"credential":access.credential,"writable":access.writable,"roles":access.roles,"policy":access.policy})))
}

/// Read-only sessions can revoke themselves; signing out does not require step-up.
async fn logout(actor: Operator, state: web::Data<AppState>) -> Result<HttpResponse, ApiError> {
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let access = actor.access(&tx).await?;
    if let Some(id) = access.session {
        sql::exec(
            &tx,
            "UPDATE user_session SET revoked_at=now() WHERE id=$1",
            vec![id.into()],
        )
        .await?;
    }
    tx.commit().await?;
    Ok(HttpResponse::NoContent()
        .cookie(cookie("__Host-dgp-session", String::new(), 0))
        .finish())
}

/// Session metadata excludes opaque bearer material even for administrators.
async fn sessions(
    actor: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
) -> Result<HttpResponse, ApiError> {
    let access = actor.access(&state.db).await?;
    if access.person != Some(*id) && !access.has("idm_people_admins") {
        return Err(ApiError::Forbidden);
    }
    let rows = sql::all(&state.db, "SELECT id,credential_id,created_at,expires_at,elevated_at,revoked_at FROM user_session WHERE person_id=$1 ORDER BY created_at DESC LIMIT 100", vec![(*id).into()]).await?;
    let mut results = Vec::new();
    for r in rows {
        results.push(json!({"uuid":r.try_get::<Uuid>("","id")?,"credential":r.try_get::<Uuid>("","credential_id")?,"created_at":r.try_get::<DateTime<Utc>>("","created_at")?,"expires_at":r.try_get::<DateTime<Utc>>("","expires_at")?,"elevated_at":r.try_get::<Option<DateTime<Utc>>>("","elevated_at")?,"revoked_at":r.try_get::<Option<DateTime<Utc>>>("","revoked_at")?}));
    }
    Ok(HttpResponse::Ok().json(results))
}

/// Revoke one account session; ownership and privileged-target rules apply.
async fn revoke(
    actor: Operator,
    state: web::Data<AppState>,
    path: web::Path<(Uuid, Uuid)>,
) -> Result<HttpResponse, ApiError> {
    let (person, session) = path.into_inner();
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    actor.credential_write(&tx, person, true).await?;
    let result = sql::exec(
        &tx,
        "UPDATE user_session SET revoked_at=now() WHERE id=$1 AND person_id=$2",
        vec![session.into(), person.into()],
    )
    .await?;
    if result.rows_affected() != 1 {
        return Err(ApiError::NotFound);
    }
    credentials::event(&tx, person, None, "session.revoked").await?;
    tx.commit().await?;
    Ok(HttpResponse::NoContent().finish())
}

/// Advance the domain signing epoch, invalidating every existing user session.
async fn revoke_domain(
    actor: Operator,
    state: web::Data<AppState>,
) -> Result<HttpResponse, ApiError> {
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    actor.access(&tx).await?.write("domain_admins")?;
    sql::exec(
        &tx,
        "UPDATE domain_security SET session_epoch=session_epoch+1",
        vec![],
    )
    .await?;
    tx.commit().await?;
    Ok(HttpResponse::NoContent().finish())
}

/// Retire provisioning only after both administration silos have usable named accounts.
async fn complete_bootstrap(
    actor: Operator,
    state: web::Data<AppState>,
) -> Result<HttpResponse, ApiError> {
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    actor.access(&tx).await?.write("domain_admins")?;
    for role in ["idm_admins", "system_admins"] {
        let row = sql::one(&tx, "SELECT p.id FROM person p WHERE p.deleted_at IS NULL AND (p.valid_from IS NULL OR p.valid_from<=now()) AND (p.expires_at IS NULL OR p.expires_at>now()) AND EXISTS(SELECT 1 FROM credential c WHERE c.person_id=p.id AND c.revoked_at IS NULL) AND EXISTS(SELECT 1 FROM dgp_memberof(p.id) m JOIN directory_group g ON g.id=m.id WHERE g.name=$1) LIMIT 1", vec![role.into()]).await?;
        if row.is_none() {
            return Err(ApiError::Invalid(
                "enroll named people and platform administrators before retiring bootstrap",
            ));
        }
    }
    sql::exec(
        &tx,
        "UPDATE domain_security SET bootstrap_enabled=false",
        vec![],
    )
    .await?;
    // Outstanding provisioning invitations and edits must not outlive bootstrap.
    sql::exec(
        &tx,
        "DELETE FROM credential_update WHERE actor='bootstrap'",
        vec![],
    )
    .await?;
    sql::exec(
        &tx,
        "DELETE FROM credential_reset WHERE actor='bootstrap' AND consumed_at IS NULL",
        vec![],
    )
    .await?;
    tx.commit().await?;
    Ok(HttpResponse::NoContent().finish())
}

/// Reuse ordinary session issuance after a consumed, independently verified remote proof.
/// The federation caller rechecks provider, credential, policy and original session first.
pub(crate) async fn complete_federation(
    tx: DatabaseTransaction,
    state: &AppState,
    person: Uuid,
    credential: Uuid,
    reauth: Option<Uuid>,
    material: Value,
    hash: String,
) -> Result<HttpResponse, ApiError> {
    success(
        tx,
        state,
        Challenge {
            hash,
            person,
            credential,
            reauth,
            state: Value::Null,
            material,
            kind: "federated".into(),
            last_totp: -1,
        },
        false,
    )
    .await
}
