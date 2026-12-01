//! Mutual short-code proof binds two live accounts without granting reset authority.
use crate::{
    api::AppState,
    auth::{Access, Operator},
    error::ApiError,
    groups, security, sql,
};
use chrono::{DateTime, Utc};
use sea_orm::{ConnectionTrait, DatabaseTransaction, TransactionTrait};
use serde::Deserialize;
use serde_json::json;
use subtle::ConstantTimeEq;
use tunnelbana_runtime::actix_web::{HttpResponse, web};
use uuid::Uuid;

/// Bind self-service verification endpoints; every operation requires a live user session.
pub fn configure(routes: &mut web::ServiceConfig) {
    routes
        .route("/self/identify", web::post().to(start))
        .route("/self/identify/{id}", web::get().to(status))
        .route("/self/identify/{id}", web::delete().to(cancel))
        .route("/self/identify/{id}/accept", web::post().to(accept))
        .route("/self/identify/{id}/confirm", web::post().to(confirm));
}
/// Account being verified, selected before either code is exchanged.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Target {
    person: Uuid,
}
/// An eight-digit code delivered through the user's existing conversation.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Code {
    code: String,
}
/// Session UUIDs and person UUIDs are distinct even when both parties have multiple sessions.
async fn session(tx: &DatabaseTransaction, actor: &Operator) -> Result<Access, ApiError> {
    if !matches!(actor, Operator::Session(_)) {
        return Err(ApiError::Forbidden);
    }
    actor.access(tx).await
}
/// Every reference is checked against current credential, account and policy state.
async fn source(tx: &DatabaseTransaction, id: Uuid) -> Result<Access, ApiError> {
    let row = sql::one(
        tx,
        "SELECT token_hash FROM user_session WHERE id=$1",
        vec![id.into()],
    )
    .await?
    .ok_or(ApiError::Unauthorized)?;
    Operator::Session(row.try_get("", "token_hash")?)
        .access(tx)
        .await
}
/// Rejection sampling avoids modulo bias while producing a human-readable code.
fn code() -> Result<String, ApiError> {
    loop {
        let value = u32::from_be_bytes(security::random::<4>()?);
        if value < 4_200_000_000 {
            return Ok(format!("{:08}", value % 100_000_000));
        }
    }
}
/// A keyed, domain-bound digest prevents offline guessing from database contents.
fn digest(state: &AppState, id: Uuid, phase: &str, code: &str) -> String {
    state
        .secrets
        .name_hash(&format!("identity-verification:{id}:{phase}:{code}"))
}
/// Return current public identity labels; UUID is the stable comparison identifier.
async fn person<C: ConnectionTrait>(
    db: &C,
    id: Uuid,
    origin: &str,
) -> Result<serde_json::Value, ApiError> {
    let row=sql::one(db,"SELECT name,display_name FROM person WHERE id=$1 AND deleted_at IS NULL AND (valid_from IS NULL OR valid_from<=now()) AND (expires_at IS NULL OR expires_at>now())",vec![id.into()]).await?.ok_or(ApiError::NotFound)?;
    let name: String = row.try_get("", "name")?;
    let url = url::Url::parse(origin).map_err(|_| ApiError::Unavailable)?;
    Ok(
        json!({"uuid":id,"spn":format!("{name}@{}",url.host_str().ok_or(ApiError::Unavailable)?),"display_name":row.try_get::<String>("","display_name")?}),
    )
}
/// Create one bounded invitation; rate limits survive switching sessions.
async fn start(
    actor: Operator,
    state: web::Data<AppState>,
    input: web::Json<Target>,
) -> Result<HttpResponse, ApiError> {
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let access = session(&tx, &actor).await?;
    let initiator = access.person.ok_or(ApiError::Forbidden)?;
    if initiator == input.person {
        return Err(ApiError::Invalid("choose another person to verify"));
    }
    let target = person(&tx, input.person, &state.origin).await?;
    let count:i64=sql::one(&tx,"SELECT count(*) AS n FROM identity_verification WHERE initiator=$1 AND created_at>now()-interval '1 hour'",vec![initiator.into()]).await?.ok_or(ApiError::Unavailable)?.try_get("","n")?;
    if count >= 10 {
        return Err(ApiError::Invalid(
            "at most ten identity verifications per hour",
        ));
    }
    sql::exec(
        &tx,
        "DELETE FROM identity_verification WHERE expires_at<now()-interval '1 day'",
        vec![],
    )
    .await?;
    let id = Uuid::new_v4();
    let code = code()?;
    let row=sql::one(&tx,"INSERT INTO identity_verification(id,initiator,initiator_session,recipient,invitation_hash,expires_at) VALUES($1,$2,$3,$4,$5,now()+interval '5 minutes') RETURNING expires_at",vec![id.into(),initiator.into(),access.session.ok_or(ApiError::Forbidden)?.into(),input.person.into(),digest(&state,id,"invitation",&code).into()]).await?.ok_or(ApiError::Unavailable)?;
    tx.commit().await?;
    Ok(HttpResponse::Created().json(json!({"uuid":id,"person":target,"code":code,"expires_at":row.try_get::<DateTime<Utc>>("","expires_at")?})))
}
/// Load under the graph lock and validate both bound sessions on every action.
async fn current(
    tx: &DatabaseTransaction,
    id: Uuid,
    access: &Access,
) -> Result<sea_orm::QueryResult, ApiError> {
    let row=sql::one(tx,"SELECT * FROM identity_verification WHERE id=$1 AND expires_at>now() AND attempts<5 FOR UPDATE",vec![id.into()]).await?.ok_or(ApiError::NotFound)?;
    let initiator: Uuid = row.try_get("", "initiator")?;
    let recipient: Uuid = row.try_get("", "recipient")?;
    if access.person != Some(initiator) && access.person != Some(recipient) {
        return Err(ApiError::Forbidden);
    }
    let a: Uuid = row.try_get("", "initiator_session")?;
    if source(tx, a).await?.person != Some(initiator) {
        return Err(ApiError::Unauthorized);
    }
    if access.person == Some(initiator) && access.session != Some(a) {
        return Err(ApiError::Forbidden);
    }
    if let Some(b) = row.try_get::<Option<Uuid>>("", "recipient_session")? {
        if source(tx, b).await?.person != Some(recipient) {
            return Err(ApiError::Unauthorized);
        }
        if access.person == Some(recipient) && access.session != Some(b) {
            return Err(ApiError::Forbidden);
        }
    }
    Ok(row)
}
/// Count each incorrect proof in the same transaction, including malformed codes.
async fn matches(
    tx: &DatabaseTransaction,
    state: &AppState,
    id: Uuid,
    phase: &str,
    code: &str,
    expected: &str,
) -> Result<bool, ApiError> {
    let valid = code.len() == 8
        && code.bytes().all(|c| c.is_ascii_digit())
        && bool::from(
            digest(state, id, phase, code)
                .as_bytes()
                .ct_eq(expected.as_bytes()),
        );
    if !valid {
        sql::exec(
            tx,
            "UPDATE identity_verification SET attempts=attempts+1 WHERE id=$1",
            vec![id.into()],
        )
        .await?;
    }
    Ok(valid)
}
/// The selected recipient proves the first code and receives a distinct return code.
async fn accept(
    actor: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
    input: web::Json<Code>,
) -> Result<HttpResponse, ApiError> {
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let access = session(&tx, &actor).await?;
    let row = current(&tx, *id, &access).await?;
    if access.person != Some(row.try_get("", "recipient")?)
        || row
            .try_get::<Option<Uuid>>("", "recipient_session")?
            .is_some()
    {
        return Err(ApiError::Forbidden);
    }
    if !matches(
        &tx,
        &state,
        *id,
        "invitation",
        &input.code,
        &row.try_get::<String>("", "invitation_hash")?,
    )
    .await?
    {
        tx.commit().await?;
        return Err(ApiError::Unauthorized);
    }
    let code = loop {
        let generated = code()?;
        if generated != input.code {
            break generated;
        }
    };
    sql::exec(
        &tx,
        "UPDATE identity_verification SET recipient_session=$2,confirmation_hash=$3 WHERE id=$1",
        vec![
            (*id).into(),
            access.session.ok_or(ApiError::Forbidden)?.into(),
            digest(&state, *id, "confirmation", &code).into(),
        ],
    )
    .await?;
    let initiator = person(&tx, row.try_get("", "initiator")?, &state.origin).await?;
    tx.commit().await?;
    Ok(HttpResponse::Ok()
        .json(json!({"uuid":*id,"person":initiator,"code":code,"confirmed":false})))
}
/// Only the original initiating session can complete the reciprocal proof.
async fn confirm(
    actor: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
    input: web::Json<Code>,
) -> Result<HttpResponse, ApiError> {
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let access = session(&tx, &actor).await?;
    let row = current(&tx, *id, &access).await?;
    if access.person != Some(row.try_get("", "initiator")?)
        || row
            .try_get::<Option<DateTime<Utc>>>("", "confirmed_at")?
            .is_some()
    {
        return Err(ApiError::Forbidden);
    }
    let expected = row
        .try_get::<Option<String>>("", "confirmation_hash")?
        .ok_or(ApiError::Invalid(
            "the other person has not accepted this verification",
        ))?;
    if !matches(&tx, &state, *id, "confirmation", &input.code, &expected).await? {
        tx.commit().await?;
        return Err(ApiError::Unauthorized);
    }
    sql::exec(
        &tx,
        "UPDATE identity_verification SET confirmed_at=now() WHERE id=$1",
        vec![(*id).into()],
    )
    .await?;
    crate::credentials::event(
        &tx,
        access.person.ok_or(ApiError::Forbidden)?,
        None,
        "identity.verified",
    )
    .await?;
    let recipient = person(&tx, row.try_get("", "recipient")?, &state.origin).await?;
    tx.commit().await?;
    Ok(HttpResponse::Ok().json(json!({"uuid":*id,"person":recipient,"confirmed":true})))
}
/// Return participants and state only, never either short code or its digest.
async fn status(
    actor: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
) -> Result<HttpResponse, ApiError> {
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let access = session(&tx, &actor).await?;
    let row = current(&tx, *id, &access).await?;
    let a = person(&tx, row.try_get("", "initiator")?, &state.origin).await?;
    let b = person(&tx, row.try_get("", "recipient")?, &state.origin).await?;
    let result = json!({"uuid":*id,"initiator":a,"recipient":b,"accepted":row.try_get::<Option<Uuid>>("","recipient_session")?.is_some(),"confirmed":row.try_get::<Option<DateTime<Utc>>>("","confirmed_at")?.is_some(),"expires_at":row.try_get::<DateTime<Utc>>("","expires_at")?});
    tx.commit().await?;
    Ok(HttpResponse::Ok().json(result))
}
/// Either bound party may cancel; expired rows remain unavailable.
async fn cancel(
    actor: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
) -> Result<HttpResponse, ApiError> {
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let access = session(&tx, &actor).await?;
    current(&tx, *id, &access).await?;
    // Expire rather than delete so cancellation cannot bypass the issuance rate limit.
    sql::exec(
        &tx,
        "UPDATE identity_verification SET expires_at=now() WHERE id=$1",
        vec![(*id).into()],
    )
    .await?;
    tx.commit().await?;
    Ok(HttpResponse::NoContent().finish())
}
