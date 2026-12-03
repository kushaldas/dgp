//! Durable outgoing mail, lease-bound delivery and opt-in mailbox recovery.
//!
//! The web process never connects to SMTP. Queue payloads are encrypted, claims
//! are transactional, and acknowledgements require the current claiming token.
//! Public forms return one response shape after a fixed minimum processing time.

use crate::{
    api::AppState, auth::Operator, credentials, domain::PersonInput, error::ApiError, groups,
    security, sql, system,
};
use chrono::{DateTime, Duration, Utc};
use sea_orm::{ConnectionTrait, DatabaseTransaction, TransactionTrait};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tunnelbana_runtime::actix_web::{HttpRequest, HttpResponse, web};
use uuid::Uuid;

/// Bind all queue and public-account workflows beneath the versioned API.
pub fn configure(routes: &mut web::ServiceConfig) {
    routes
        .route("/system/mail", web::get().to(settings))
        .route("/system/mail", web::put().to(set_settings))
        .route("/system/message-queue", web::get().to(list))
        .route("/system/message-queue/test", web::post().to(send_test))
        .route("/system/message-queue/{id}", web::get().to(get))
        .route("/system/message-queue/{id}/sent", web::post().to(mark_sent))
        .route("/system/message-queue/{id}/resend", web::post().to(resend))
        .route("/message-queue/claim", web::post().to(claim))
        .route("/message-queue/{id}/ack", web::post().to(ack))
        .route("/message-queue/{id}/retry", web::post().to(retry))
        .route(
            "/persons/{id}/credential-reset-email",
            web::post().to(reset_email),
        )
        .route("/auth/features", web::get().to(features))
        .route("/auth/recovery", web::post().to(recover))
        .route("/auth/signup", web::post().to(signup))
        .route("/auth/signup/verify", web::post().to(verify_signup));
}

/// Queue recipients and bodies are available only to the currently authorized sender.
#[derive(Serialize, Deserialize)]
struct Message {
    to: String,
    subject: String,
    body: String,
}
/// Minimal public feature discovery; never exposes mail infrastructure or addresses.
async fn features(state: web::Data<AppState>) -> Result<HttpResponse, ApiError> {
    let row=sql::one(&state.db,"SELECT mail_enabled AND allow_account_recovery AS recovery,mail_enabled AND allow_signup AS signup FROM domain_config",vec![]).await?.ok_or(ApiError::Unavailable)?;
    Ok(HttpResponse::Ok().json(json!({"recovery":row.try_get::<bool>("","recovery")?,"signup":row.try_get::<bool>("","signup")?})))
}
/// Explicit opt-in; enabling a public form requires the mail queue to be enabled too.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    enabled: bool,
    allow_account_recovery: bool,
    allow_signup: bool,
    revision: i64,
}
/// Administrative configuration is distinct from public feature discovery.
async fn settings(actor: Operator, state: web::Data<AppState>) -> Result<HttpResponse, ApiError> {
    if !actor.access(&state.db).await?.has("domain_admins") {
        return Err(ApiError::Forbidden);
    }
    let row = sql::one(
        &state.db,
        "SELECT mail_enabled,allow_account_recovery,allow_signup,revision FROM domain_config",
        vec![],
    )
    .await?
    .ok_or(ApiError::Unavailable)?;
    Ok(HttpResponse::Ok().json(json!({"enabled":row.try_get::<bool>("","mail_enabled")?,"allow_account_recovery":row.try_get::<bool>("","allow_account_recovery")?,"allow_signup":row.try_get::<bool>("","allow_signup")?,"revision":row.try_get::<i64>("","revision")?})))
}
/// Disabling a public workflow invalidates its unconsumed capabilities at their next use.
async fn set_settings(
    actor: Operator,
    state: web::Data<AppState>,
    input: web::Json<Settings>,
) -> Result<HttpResponse, ApiError> {
    if !input.enabled && (input.allow_account_recovery || input.allow_signup) {
        return Err(ApiError::Invalid(
            "public recovery and signup require outgoing mail",
        ));
    }
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let access = actor.access(&tx).await?;
    access.write("domain_admins")?;
    if sql::exec(&tx,"UPDATE domain_config SET mail_enabled=$1,allow_account_recovery=$2,allow_signup=$3,revision=revision+1 WHERE revision=$4",vec![input.enabled.into(),input.allow_account_recovery.into(),input.allow_signup.into(),input.revision.into()]).await?.rows_affected()!=1{return Err(ApiError::Conflict);}
    system::audit(&tx, &access.actor(), "mail.settings.update").await?;
    tx.commit().await?;
    Ok(HttpResponse::Ok().json(json!({"revision":input.revision+1})))
}
/// Confirm configuration inside the caller's transaction, not in an earlier HTTP read.
async fn enabled<C: ConnectionTrait>(db: &C, feature: &str) -> Result<bool, ApiError> {
    let row = sql::one(
        db,
        "SELECT mail_enabled,allow_account_recovery,allow_signup FROM domain_config",
        vec![],
    )
    .await?
    .ok_or(ApiError::Unavailable)?;
    Ok(row.try_get::<bool>("", "mail_enabled")?
        && match feature {
            "recovery" => row.try_get("", "allow_account_recovery")?,
            "signup" => row.try_get("", "allow_signup")?,
            _ => true,
        })
}
/// Enqueue within the state change transaction, with private contents authenticated to its UUID.
async fn enqueue(
    tx: &DatabaseTransaction,
    state: &AppState,
    template: &str,
    message: Message,
) -> Result<Uuid, ApiError> {
    if !enabled(tx, "mail").await? {
        return Err(ApiError::Invalid("outgoing mail is disabled"));
    }
    let id = Uuid::new_v4();
    let payload = state.secrets.seal(&format!("message:{id}"), &message)?;
    sql::exec(
        tx,
        "INSERT INTO message_queue(id,template,payload) VALUES($1,$2,$3)",
        vec![id.into(), template.into(), payload.into()],
    )
    .await?;
    Ok(id)
}
/// Choose only an address already on the account; callers cannot redirect recovery mail.
async fn recipient<C: ConnectionTrait>(
    db: &C,
    id: Uuid,
    requested: Option<&str>,
) -> Result<String, ApiError> {
    credentials::live_person(db, id).await?;
    let row = sql::one(db, "SELECT mail FROM person WHERE id=$1", vec![id.into()])
        .await?
        .ok_or(ApiError::NotFound)?;
    let mail: Value = row.try_get("", "mail")?;
    let addresses = mail.as_array().ok_or(ApiError::Unavailable)?;
    addresses
        .iter()
        .filter_map(Value::as_str)
        .find(|address| requested.is_none_or(|value| address.eq_ignore_ascii_case(value)))
        .map(str::to_owned)
        .ok_or(ApiError::Invalid(
            "destination must be an existing account email address",
        ))
}
/// Address and optional duration are deliberately independent from the reset token itself.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResetEmail {
    mail: Option<String>,
    ttl: Option<u32>,
}
/// One transaction creates the invitation and queues its delivery; the response contains no token.
async fn reset_email(
    actor: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
    input: web::Json<ResetEmail>,
) -> Result<HttpResponse, ApiError> {
    let ttl = input.ttl.unwrap_or(3600);
    if !(1..=86400).contains(&ttl) {
        return Err(ApiError::Invalid("reset lifetime must be 1..86400 seconds"));
    }
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let access = actor.credential_write(&tx, *id, false).await?;
    let to = recipient(&tx, *id, input.mail.as_deref()).await?;
    let message = queue_reset(&tx, &state, *id, &access.actor(), to, ttl).await?;
    tx.commit().await?;
    Ok(HttpResponse::Accepted().json(json!({"message_id":message})))
}
/// Bind emailed resets to the delivery address so later removal invalidates an old link.
async fn queue_reset(
    tx: &DatabaseTransaction,
    state: &AppState,
    id: Uuid,
    actor: &str,
    to: String,
    ttl: u32,
) -> Result<Uuid, ApiError> {
    let token = security::token()?;
    sql::exec(tx,"INSERT INTO credential_reset(token_hash,person_id,expires_at,actor,delivery_mail_hash) VALUES($1,$2,$3,$4,$5)",vec![security::token_hash(&token).into(),id.into(),(Utc::now()+Duration::seconds(ttl.into())).into(),actor.into(),state.secrets.name_hash(&to.to_lowercase()).into()]).await?;
    let message=enqueue(tx,state,"credential_reset_v1",Message {to,subject:"Reset your account credentials".into(),body:format!("Open this link to enroll credentials. It expires in {ttl} seconds.\n\n{}/ui/reset#token={token}\n\nIf you did not request this, ignore this message.",state.origin)}).await?;
    credentials::event(tx, id, None, "credential.reset_queued").await?;
    Ok(message)
}
/// Test mail still targets an existing account address rather than an arbitrary open relay.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TestMessage {
    person: Uuid,
    mail: Option<String>,
}
/// Queue a harmless delivery probe under the queue administration capability.
async fn send_test(
    actor: Operator,
    state: web::Data<AppState>,
    input: web::Json<TestMessage>,
) -> Result<HttpResponse, ApiError> {
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let access = actor.access(&tx).await?;
    access.write("idm_message_admins")?;
    let to = recipient(&tx, input.person, input.mail.as_deref()).await?;
    let id = enqueue(
        &tx,
        &state,
        "test_message_v1",
        Message {
            to,
            subject: "Identity mail delivery test".into(),
            body: "Your identity service can deliver outgoing messages.".into(),
        },
    )
    .await?;
    system::audit(&tx, &access.actor(), "message.test_queued").await?;
    tx.commit().await?;
    Ok(HttpResponse::Accepted().json(json!({"message_id":id})))
}
/// Return queue metadata; even administrators do not receive emailed bearer capabilities here.
fn metadata(row: &sea_orm::QueryResult, state: &AppState) -> Result<Value, ApiError> {
    let id: Uuid = row.try_get("", "id")?;
    let message: Message = state.secrets.open(
        &format!("message:{id}"),
        &row.try_get::<String>("", "payload")?,
    )?;
    Ok(
        json!({"message_id":id,"template":row.try_get::<String>("","template")?,"to":message.to,"send_after":row.try_get::<DateTime<Utc>>("","send_after")?,"sent_at":row.try_get::<Option<DateTime<Utc>>>("","sent_at")?,"delete_after":row.try_get::<DateTime<Utc>>("","delete_after")?,"attempts":row.try_get::<i32>("","attempts")?}),
    )
}
/// Bounded queue inspection follows the same stable UUID cursor convention as entries.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Page {
    after: Option<Uuid>,
    limit: Option<u32>,
}
/// List only retained metadata in stable UUID order.
async fn list(
    actor: Operator,
    state: web::Data<AppState>,
    page: web::Query<Page>,
) -> Result<HttpResponse, ApiError> {
    if !actor.access(&state.db).await?.has("idm_message_admins") {
        return Err(ApiError::Forbidden);
    }
    let limit = page.limit.unwrap_or(50);
    if !(1..=100).contains(&limit) {
        return Err(ApiError::Invalid("limit must be 1..100"));
    }
    let rows=sql::all(&state.db,"SELECT * FROM message_queue WHERE delete_after>now() AND ($1::uuid IS NULL OR id>$1) ORDER BY id LIMIT $2",vec![page.after.into(),(i64::from(limit)+1).into()]).await?;
    let items = rows
        .iter()
        .take(limit as usize)
        .map(|row| metadata(row, &state))
        .collect::<Result<Vec<_>, _>>()?;
    let next = if rows.len() > limit as usize {
        Some(rows[limit as usize - 1].try_get::<Uuid>("", "id")?)
    } else {
        None
    };
    Ok(HttpResponse::Ok().json(json!({"items":items,"next":next})))
}
/// Inspect one retained message without revealing its body or embedded capabilities.
async fn get(
    actor: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
) -> Result<HttpResponse, ApiError> {
    if !actor.access(&state.db).await?.has("idm_message_admins") {
        return Err(ApiError::Forbidden);
    }
    let row = sql::one(
        &state.db,
        "SELECT * FROM message_queue WHERE id=$1 AND delete_after>now()",
        vec![(*id).into()],
    )
    .await?
    .ok_or(ApiError::NotFound)?;
    Ok(HttpResponse::Ok().json(metadata(&row, &state)?))
}
/// Administrative state changes invalidate any in-flight sender lease.
async fn change(
    actor: Operator,
    state: &AppState,
    id: Uuid,
    resend: bool,
) -> Result<HttpResponse, ApiError> {
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let access = actor.access(&tx).await?;
    access.write("idm_message_admins")?;
    if sql::exec(&tx,"UPDATE message_queue SET sent_at=CASE WHEN $2 THEN NULL ELSE now() END,send_after=now(),lease_hash=NULL,lease_owner=NULL,lease_until=NULL WHERE id=$1 AND delete_after>now()",vec![id.into(),resend.into()]).await?.rows_affected()!=1{return Err(ApiError::NotFound);}
    system::audit(
        &tx,
        &access.actor(),
        if resend {
            "message.resend"
        } else {
            "message.suppress"
        },
    )
    .await?;
    tx.commit().await?;
    Ok(HttpResponse::NoContent().finish())
}
/// Suppress delivery and invalidate any outstanding sender claim.
async fn mark_sent(
    actor: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
) -> Result<HttpResponse, ApiError> {
    change(actor, &state, *id, false).await
}
/// Requeue retained content without extending its retention or capability lifetime.
async fn resend(
    actor: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
) -> Result<HttpResponse, ApiError> {
    change(actor, &state, *id, true).await
}
/// Only dedicated machine tokens may act as queue workers, with live write privilege.
async fn sender(tx: &DatabaseTransaction, actor: &Operator) -> Result<Uuid, ApiError> {
    if !matches!(actor, Operator::Service(_)) {
        return Err(ApiError::Forbidden);
    }
    let access = actor.access(tx).await?;
    access.write("idm_message_senders")?;
    access.session.ok_or(ApiError::Forbidden)
}
/// Claim one message; expired leases permit safe at-least-once recovery after worker crashes.
async fn claim(actor: Operator, state: web::Data<AppState>) -> Result<HttpResponse, ApiError> {
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let owner = sender(&tx, &actor).await?;
    sql::exec(
        &tx,
        "DELETE FROM message_queue WHERE delete_after<=now()",
        vec![],
    )
    .await?;
    if !enabled(&tx, "mail").await? {
        tx.commit().await?;
        return Ok(HttpResponse::NoContent().finish());
    }
    let Some(row)=sql::one(&tx,"SELECT * FROM message_queue WHERE sent_at IS NULL AND send_after<=now() AND (lease_until IS NULL OR lease_until<=now()) ORDER BY send_after,id LIMIT 1 FOR UPDATE SKIP LOCKED",vec![]).await? else {tx.commit().await?;return Ok(HttpResponse::NoContent().finish());};
    let id: Uuid = row.try_get("", "id")?;
    let lease = security::token()?;
    sql::exec(&tx,"UPDATE message_queue SET lease_hash=$2,lease_owner=$3,lease_until=now()+interval '5 minutes',attempts=attempts+1 WHERE id=$1",vec![id.into(),security::token_hash(&lease).into(),owner.into()]).await?;
    let message: Message = state.secrets.open(
        &format!("message:{id}"),
        &row.try_get::<String>("", "payload")?,
    )?;
    tx.commit().await?;
    Ok(HttpResponse::Ok().json(json!({"message_id":id,"lease":lease,"message":message})))
}
/// The lease token is an additional capability and never appears in request URLs.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Lease {
    lease: String,
}
/// Acknowledge or defer only a live lease owned by the current service credential.
async fn finish(
    actor: Operator,
    state: &AppState,
    id: Uuid,
    lease: &str,
    sent: bool,
) -> Result<HttpResponse, ApiError> {
    if lease.len() > 128 {
        return Err(ApiError::Forbidden);
    }
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let owner = sender(&tx, &actor).await?;
    if sql::exec(&tx,"UPDATE message_queue SET sent_at=CASE WHEN $4 THEN now() ELSE NULL END,send_after=CASE WHEN $4 THEN send_after ELSE now()+make_interval(secs=>LEAST(3600,power(2,LEAST(attempts,11))::integer)) END,lease_hash=NULL,lease_owner=NULL,lease_until=NULL WHERE id=$1 AND lease_hash=$2 AND lease_owner=$3 AND lease_until>now() AND sent_at IS NULL AND delete_after>now()",vec![id.into(),security::token_hash(lease).into(),owner.into(),sent.into()]).await?.rows_affected()!=1{return Err(ApiError::Conflict);}
    tx.commit().await?;
    Ok(HttpResponse::NoContent().finish())
}
/// Mark a leased message delivered after SMTP accepts it.
async fn ack(
    actor: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
    input: web::Json<Lease>,
) -> Result<HttpResponse, ApiError> {
    finish(actor, &state, *id, &input.lease, true).await
}
/// Release a failed delivery for a bounded delayed retry.
async fn retry(
    actor: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
    input: web::Json<Lease>,
) -> Result<HttpResponse, ApiError> {
    finish(actor, &state, *id, &input.lease, false).await
}

/// Rate-limit both the real network peer and the requested mailbox without storing either in plaintext.
async fn allow_public(
    tx: &DatabaseTransaction,
    state: &AppState,
    request: &HttpRequest,
    mail: &str,
    kind: &str,
) -> Result<bool, ApiError> {
    let peer = request
        .peer_addr()
        .map(|p| p.ip().to_string())
        .unwrap_or_else(|| "unknown".into());
    sql::exec(
        tx,
        "DELETE FROM public_request_rate WHERE bucket<now()-interval '2 days'",
        vec![],
    )
    .await?;
    let mut allowed = true;
    for value in [
        format!("peer:{kind}:{peer}"),
        format!("mail:{kind}:{}", mail.to_lowercase()),
    ] {
        let count:i32=sql::one(tx,"INSERT INTO public_request_rate(identity_hash,bucket,count) VALUES($1,date_trunc('hour',now()),1) ON CONFLICT(identity_hash,bucket) DO UPDATE SET count=LEAST(public_request_rate.count+1,1000) RETURNING count",vec![state.secrets.name_hash(&value).into()]).await?.ok_or(ApiError::Unavailable)?.try_get("","count")?;
        allowed &= count <= 10;
    }
    Ok(allowed)
}
/// Recovery accepts only mailbox knowledge; possession is proved by opening the emailed capability.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Recovery {
    mail: String,
}
/// Use one public response shape and fixed minimum delay for every valid request.
async fn recover(
    state: web::Data<AppState>,
    request: HttpRequest,
    input: web::Json<Recovery>,
) -> Result<HttpResponse, ApiError> {
    let start = tokio::time::Instant::now();
    let result = recover_inner(&state, &request, &input.mail).await;
    tokio::time::sleep_until(start + std::time::Duration::from_millis(500)).await;
    result?;
    Ok(HttpResponse::Accepted().json(json!({"accepted":true})))
}
/// Queue recovery only for one unambiguous currently valid account.
async fn recover_inner(
    state: &AppState,
    request: &HttpRequest,
    mail: &str,
) -> Result<(), ApiError> {
    if mail.len() > 254 {
        return Ok(());
    }
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    if enabled(&tx, "recovery").await?
        && allow_public(&tx, state, request, mail, "recovery").await?
    {
        let rows=sql::all(&tx,"SELECT id FROM person WHERE deleted_at IS NULL AND (valid_from IS NULL OR valid_from<=now()) AND (expires_at IS NULL OR expires_at>now()) AND EXISTS(SELECT 1 FROM jsonb_array_elements_text(mail) address WHERE lower(address)=lower($1)) LIMIT 2",vec![mail.into()]).await?;
        // Ambiguous shared addresses never silently choose an account to recover.
        if rows.len() == 1 {
            let id: Uuid = rows[0].try_get("", "id")?;
            queue_reset(
                &tx,
                state,
                id,
                "mail-recovery",
                recipient(&tx, id, Some(mail)).await?,
                3600,
            )
            .await?;
        }
    }
    tx.commit().await?;
    Ok(())
}
/// Pending signup contents are encrypted until the mailbox is proved.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Signup {
    name: String,
    display_name: String,
    mail: String,
}
/// Keep malformed, conflicting and eligible public signups externally indistinguishable.
async fn signup(
    state: web::Data<AppState>,
    request: HttpRequest,
    input: web::Json<Signup>,
) -> Result<HttpResponse, ApiError> {
    let start = tokio::time::Instant::now();
    let result = signup_inner(&state, &request, input.into_inner()).await;
    tokio::time::sleep_until(start + std::time::Duration::from_millis(500)).await;
    result?;
    Ok(HttpResponse::Accepted().json(json!({"accepted":true})))
}
async fn signup_available<C: ConnectionTrait>(
    db: &C,
    name: &str,
    mail: &str,
) -> Result<bool, ApiError> {
    Ok(sql::one(db,"SELECT id FROM directory_entry WHERE name=$1 UNION ALL SELECT id FROM dgp_live_account WHERE EXISTS(SELECT 1 FROM jsonb_array_elements_text(mail) address WHERE lower(address)=lower($2)) LIMIT 1",vec![name.into(),mail.into()]).await?.is_none())
}
/// Store only a pending encrypted signup until the mailbox is proved.
async fn signup_inner(
    state: &AppState,
    request: &HttpRequest,
    input: Signup,
) -> Result<(), ApiError> {
    let candidate = PersonInput {
        name: input.name,
        display_name: input.display_name,
        legal_name: None,
        mail: vec![input.mail],
        valid_from: None,
        expires_at: None,
    }
    .validate();
    let Ok(candidate) = candidate else {
        return Ok(());
    };
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    if enabled(&tx, "signup").await?
        && allow_public(&tx, state, request, &candidate.mail[0], "signup").await?
        && signup_available(&tx, &candidate.name, &candidate.mail[0]).await?
    {
        let token = security::token()?;
        let input = Signup {
            name: candidate.name,
            display_name: candidate.display_name,
            mail: candidate.mail[0].clone(),
        };
        // Bind the payload to its row, so a database writer cannot swap pending signups.
        let hash = security::token_hash(&token);
        let payload = state.secrets.seal(&format!("signup:{hash}"), &input)?;
        sql::exec(
            &tx,
            "DELETE FROM signup_pending WHERE expires_at<=now()",
            vec![],
        )
        .await?;
        sql::exec(&tx,"INSERT INTO signup_pending(token_hash,payload,expires_at) VALUES($1,$2,now()+interval '1 hour')",vec![hash.into(),payload.into()]).await?;
        enqueue(&tx,state,"signup_verify_v1",Message {to:input.mail,subject:"Verify your new account".into(),body:format!("Open this link to verify your email and enroll credentials. It expires in one hour.\n\n{}/ui/signup#token={token}\n\nIf you did not request this, ignore this message.",state.origin)}).await?;
    }
    tx.commit().await?;
    Ok(())
}
/// A verified mailbox receives an ordinary enrollment capability, never an authenticated session.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Verification {
    token: String,
}
/// Consume one mailbox proof and create the person and enrollment capability atomically.
async fn verify_signup(
    state: web::Data<AppState>,
    input: web::Json<Verification>,
) -> Result<HttpResponse, ApiError> {
    if input.token.len() > 128 {
        return Err(ApiError::Unauthorized);
    }
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    if !enabled(&tx, "signup").await? {
        return Err(ApiError::Forbidden);
    }
    let hash = security::token_hash(&input.token);
    let row=sql::one(&tx,"SELECT payload FROM signup_pending WHERE token_hash=$1 AND consumed_at IS NULL AND expires_at>now() FOR UPDATE",vec![hash.clone().into()]).await?.ok_or(ApiError::Unauthorized)?;
    // Payloads sealed before row binding used the bare purpose; they expire in an hour.
    let payload: String = row.try_get("", "payload")?;
    let pending: Signup = state
        .secrets
        .open(&format!("signup:{hash}"), &payload)
        .or_else(|_| state.secrets.open("signup", &payload))?;
    if !signup_available(&tx, &pending.name, &pending.mail).await? {
        return Err(ApiError::Conflict);
    }
    let id = Uuid::new_v4();
    system::reserve(&tx, &state.secrets, id, &pending.name).await?;
    sql::exec(&tx,"INSERT INTO person(id,name,display_name,mail,revision,created_at,updated_at) VALUES($1,$2,$3,$4,1,now(),now())",vec![id.into(),pending.name.into(),pending.display_name.into(),json!([pending.mail.clone()]).into()]).await?;
    sql::exec(&tx,"INSERT INTO audit_event(id,person_id,actor,action,revision,occurred_at) VALUES($1,$2,'mail-signup','create',1,now())",vec![Uuid::new_v4().into(),id.into()]).await?;
    let reset = security::token()?;
    sql::exec(&tx,"INSERT INTO credential_reset(token_hash,person_id,expires_at,actor,delivery_mail_hash) VALUES($1,$2,now()+interval '1 hour','mail-signup',$3)",vec![security::token_hash(&reset).into(),id.into(),state.secrets.name_hash(&pending.mail.to_lowercase()).into()]).await?;
    sql::exec(
        &tx,
        "UPDATE signup_pending SET consumed_at=now() WHERE token_hash=$1",
        vec![hash.into()],
    )
    .await?;
    credentials::event(&tx, id, None, "account.signup_verified").await?;
    tx.commit().await?;
    Ok(HttpResponse::Created().json(json!({"reset_token":reset})))
}
