//! Source-owned host and primary-password attributes inside an authenticated batch.
//!
//! This path does not accept local enrollment tokens or declarative assertions.
//! Omitted attributes remain unchanged; yielded attributes are never imported.
use crate::{api::AppState, error::ApiError, sql, unix};
use sea_orm::DatabaseTransaction;
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeSet;
use uuid::Uuid;

/// Source-supplied numbers below this would land in host system ranges.
///
/// Host daemons apply their own configurable floor as well; this one stops an
/// external source from assigning a system group such as `docker` or `shadow`.
const MIN_SOURCE_ID: i64 = 1000;

/// Explicit source number and shell, using the same single UID/private-GID model.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Posix {
    gidnumber: i64,
    #[serde(default = "default_shell")]
    shell: String,
}
fn default_shell() -> String {
    "/bin/sh".into()
}

/// Separate host attributes so ordinary/declarative metadata validation stays strict.
pub(super) fn take(attrs: &mut Value) -> Value {
    let mut result = serde_json::Map::new();
    if let Some(attrs) = attrs.as_object_mut() {
        for field in [
            "posix",
            "ssh_public_keys",
            "unix_password",
            "primary_password",
        ] {
            if let Some(value) = attrs.remove(field) {
                result.insert(field.into(), value);
            }
        }
    }
    Value::Object(result)
}

/// Preserve local yields, retain numeric allocations, and encrypt imported hashes.
pub(super) async fn apply(
    tx: &DatabaseTransaction,
    state: &AppState,
    id: Uuid,
    kind: &str,
    attrs: Value,
    yielded: &BTreeSet<String>,
) -> Result<(), ApiError> {
    if let Some(value) = attrs.get("posix").filter(|_| !yielded.contains("posix")) {
        let input: Posix = serde_json::from_value(value.clone())
            .map_err(|_| ApiError::Invalid("POSIX import requires a number and optional shell"))?;
        let shell = &input.shell;
        if !(MIN_SOURCE_ID..=2147483647).contains(&input.gidnumber)
            || !shell.starts_with('/')
            || shell.len() > 256
            || shell.contains("..")
            || shell
                .chars()
                .any(|c| c.is_control() || c.is_whitespace() || c == ':')
        {
            return Err(ApiError::Invalid(
                "POSIX import requires a number 1000..2147483647 and an absolute shell path",
            ));
        }
        sql::exec(tx,"INSERT INTO unix_identity(entry_id,gidnumber,shell) VALUES($1,$2,$3) ON CONFLICT(entry_id) DO UPDATE SET gidnumber=EXCLUDED.gidnumber,shell=EXCLUDED.shell,revision=unix_identity.revision+1 WHERE (unix_identity.gidnumber,unix_identity.shell) IS DISTINCT FROM (EXCLUDED.gidnumber,EXCLUDED.shell)",vec![id.into(),input.gidnumber.into(),input.shell.into()]).await?;
    }
    if let Some(value) = attrs
        .get("ssh_public_keys")
        .filter(|_| !yielded.contains("ssh_public_keys"))
    {
        if kind != "person" {
            return Err(ApiError::Invalid("SSH keys require an account"));
        }
        let keys = value
            .as_object()
            .filter(|v| v.len() <= 64)
            .ok_or(ApiError::Invalid(
                "SSH import requires at most 64 labeled keys",
            ))?;
        let mut validated = Vec::new();
        let mut fingerprints = BTreeSet::new();
        for (label, value) in keys {
            let key = unix::validated_key(
                label,
                value
                    .as_str()
                    .ok_or(ApiError::Invalid("SSH key must be text"))?,
            )?;
            let encoded = key["public_key"]
                .as_str()
                .ok_or(ApiError::Unavailable)?
                .to_owned();
            let fingerprint = key["fingerprint"]
                .as_str()
                .ok_or(ApiError::Unavailable)?
                .to_owned();
            if !fingerprints.insert(fingerprint.clone()) {
                return Err(ApiError::Invalid("duplicate SSH key"));
            }
            validated.push((label, encoded, fingerprint));
        }
        sql::exec(
            tx,
            "SELECT dgp_sync_check($1,'ssh_public_keys')",
            vec![id.into()],
        )
        .await?;
        sql::exec(
            tx,
            "DELETE FROM ssh_public_key WHERE entry_id=$1",
            vec![id.into()],
        )
        .await?;
        for (label, encoded, fingerprint) in validated {
            sql::exec(tx,"INSERT INTO ssh_public_key(entry_id,label,public_key,fingerprint) VALUES($1,$2,$3,$4)",vec![id.into(),label.clone().into(),encoded.into(),fingerprint.into()]).await?;
        }
    }
    if let Some(value) = attrs
        .get("unix_password")
        .filter(|_| !yielded.contains("unix_password"))
    {
        if kind != "person" {
            return Err(ApiError::Invalid("machine passwords require an account"));
        }
        if value.is_null() {
            sql::exec(
                tx,
                "SELECT dgp_sync_check($1,'unix_password')",
                vec![id.into()],
            )
            .await?;
            sql::exec(
                tx,
                "DELETE FROM unix_password WHERE entry_id=$1",
                vec![id.into()],
            )
            .await?;
        } else {
            let encoded = value.as_str().ok_or(ApiError::Invalid(
                "machine-password import must be encoded text or null",
            ))?;
            unix::store_import(tx, state, id, encoded).await?;
        }
    }
    if let Some(value) = attrs
        .get("primary_password")
        .filter(|_| !yielded.contains("primary_password"))
    {
        if kind != "person" {
            return Err(ApiError::Invalid("primary passwords require a person"));
        }
        if value.is_null() {
            crate::credentials::legacy::remove(tx, id).await?;
        } else {
            crate::credentials::legacy::store(
                tx,
                state,
                id,
                value.as_str().ok_or(ApiError::Invalid(
                    "primary-password import must be encoded text or null",
                ))?,
            )
            .await?;
        }
    }
    Ok(())
}
