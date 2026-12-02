//! Shared, durable admission control for local authentication proofs.

use crate::{api::AppState, error::ApiError, sql};
use sea_orm::DatabaseTransaction;
use std::net::IpAddr;
use uuid::Uuid;

const GLOBAL_LIMIT: i32 = 5_000;
// Shared gateways and NATs may legitimately authenticate many distinct accounts.
const PEER_LIMIT: i32 = 1_000;
const PEER_ACCOUNT_LIMIT: i32 = 20;

/// Count one authentication ceremony without storing a network address or account name.
///
/// The caller must commit the transaction even when this returns `false`; otherwise the
/// rejected attempt would roll back its own rate-limit evidence.
pub(crate) async fn admit(
    tx: &DatabaseTransaction,
    state: &AppState,
    peer: Option<IpAddr>,
    account: Uuid,
) -> Result<bool, ApiError> {
    let peer = peer.map_or_else(|| "unknown".to_owned(), |value| value.to_string());
    let peer = state
        .secrets
        .name_hash(&format!("authentication-peer:{peer}"));
    let account = state
        .secrets
        .name_hash(&format!("authentication-account:{account}"));
    let global = limit(tx, "global".into(), GLOBAL_LIMIT).await?;
    let peer_allowed = limit(tx, format!("peer:{peer}"), PEER_LIMIT).await?;
    let account_allowed = limit(
        tx,
        format!("peer-account:{peer}:{account}"),
        PEER_ACCOUNT_LIMIT,
    )
    .await?;
    sql::exec(
        tx,
        "DELETE FROM authentication_attempt WHERE window_start<clock_timestamp()-interval '2 minutes'",
        vec![],
    )
    .await?;
    Ok(global && peer_allowed && account_allowed)
}

/// Advance one fixed-window bucket under the caller's authentication transaction.
async fn limit(tx: &DatabaseTransaction, bucket: String, maximum: i32) -> Result<bool, ApiError> {
    let row=sql::one(tx,"INSERT INTO authentication_attempt(bucket,window_start,attempts) VALUES($1,clock_timestamp(),1) ON CONFLICT(bucket) DO UPDATE SET attempts=CASE WHEN authentication_attempt.window_start<=clock_timestamp()-interval '1 minute' THEN 1 ELSE LEAST(authentication_attempt.attempts+1,1000000) END,window_start=CASE WHEN authentication_attempt.window_start<=clock_timestamp()-interval '1 minute' THEN clock_timestamp() ELSE authentication_attempt.window_start END RETURNING attempts",vec![bucket.into()]).await?.ok_or(ApiError::Unavailable)?;
    Ok(row.try_get::<i32>("", "attempts")? <= maximum)
}
