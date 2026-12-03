//! Migration-only primary passwords retain single-factor assurance after upgrades.
//!
//! Imported hashes never become MFA merely because they use a strong algorithm.
//! Local imports require people administration; source imports retain source guards.
use super::*;

/// Encrypted, credential-bound primary material; no second-factor assertion.
#[derive(Serialize, Deserialize)]
pub(crate) struct Material {
    pub password: security::PasswordHash,
}

/// Write-only migration input, never a normal plaintext-password setter.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Import {
    hash: String,
}

/// Require an elevated people administrator even when importing for oneself.
/// Importing sets credential material directly, so like authenticated credential
/// edits it is never available to machine tokens, and it respects silo boundaries.
pub(super) async fn import(
    actor: Operator,
    state: web::Data<AppState>,
    person: web::Path<Uuid>,
    input: web::Json<Import>,
) -> Result<HttpResponse, ApiError> {
    if matches!(actor, Operator::Service(_)) {
        return Err(ApiError::Forbidden);
    }
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    actor
        .credential_write(&tx, *person, false)
        .await?
        .write("idm_people_admins")?;
    let id = store(&tx, &state, *person, &input.hash).await?;
    tx.commit().await?;
    Ok(HttpResponse::Ok().json(json!({"credential":id,"kind":"password"})))
}

/// Replace only the dedicated migration credential; unchanged input preserves proofs.
pub(crate) async fn store(
    tx: &DatabaseTransaction,
    state: &AppState,
    person: Uuid,
    encoded: &str,
) -> Result<Uuid, ApiError> {
    sql::one(
        tx,
        "SELECT id FROM person WHERE id=$1 AND deleted_at IS NULL AND name<>'anonymous'",
        vec![person.into()],
    )
    .await?
    .ok_or(ApiError::NotFound)?;
    sql::exec(
        tx,
        "SELECT dgp_sync_check($1,'primary_password')",
        vec![person.into()],
    )
    .await?;
    let password = security::PasswordHash::import(encoded.to_owned())?;
    let fingerprint = state
        .secrets
        .name_hash(&format!("dgp:legacy-primary:{person}:{encoded}"));
    let current = sql::one(tx,"SELECT id,import_fingerprint FROM credential WHERE person_id=$1 AND kind='password' AND revoked_at IS NULL",vec![person.into()]).await?;
    let id = if let Some(row) = &current {
        let id = row.try_get("", "id")?;
        if row
            .try_get::<Option<String>>("", "import_fingerprint")?
            .as_deref()
            == Some(&fingerprint)
        {
            return Ok(id);
        }
        id
    } else {
        let count: i64 = sql::one(
            tx,
            "SELECT count(*) AS count FROM credential WHERE person_id=$1 AND revoked_at IS NULL",
            vec![person.into()],
        )
        .await?
        .ok_or(ApiError::Unavailable)?
        .try_get("", "count")?;
        if count >= 64 {
            return Err(ApiError::Invalid("maximum 64 credentials"));
        }
        Uuid::new_v4()
    };
    let material = json!(
        state
            .secrets
            .seal(&format!("primary-password:{id}"), &Material { password })?
    );
    if current.is_some() {
        sql::exec(tx,"UPDATE credential SET material=$2,import_fingerprint=$3,password_changed_at=now(),failures=0,locked_until=NULL WHERE id=$1",vec![id.into(),material.into(),fingerprint.into()]).await?;
        invalidate(tx, id).await?;
    } else {
        sql::exec(tx,"INSERT INTO credential(id,person_id,label,kind,material,import_fingerprint,password_changed_at) VALUES($1,$2,'Imported password','password',$3,$4,now())",vec![id.into(),person.into(),material.into(),fingerprint.into()]).await?;
    }
    event(tx, person, Some(id), "credential.password_imported").await?;
    Ok(id)
}

/// Replacement or source removal immediately retires every bound session/challenge.
pub(crate) async fn invalidate(tx: &DatabaseTransaction, id: Uuid) -> Result<(), ApiError> {
    sql::exec(
        tx,
        "UPDATE user_session SET revoked_at=now() WHERE credential_id=$1 AND revoked_at IS NULL",
        vec![id.into()],
    )
    .await?;
    sql::exec(
        tx,
        "DELETE FROM auth_challenge WHERE credential_id=$1",
        vec![id.into()],
    )
    .await?;
    Ok(())
}

/// Verify with bounded legacy work; callers hold no database lock while it runs.
/// A legacy hash that verifies is resealed as Argon2id for [`upgrade`].
pub(crate) async fn check(
    state: &AppState,
    id: Uuid,
    material: &Value,
    password: String,
) -> Result<crate::auth_rate::Verdict, ApiError> {
    let current: Material = state.secrets.open(
        &format!("primary-password:{id}"),
        material.as_str().ok_or(ApiError::Unavailable)?,
    )?;
    let upgrade = current.password.needs_upgrade();
    if !security::verify_password(password.clone(), current.password).await? {
        return Ok(crate::auth_rate::Verdict::Invalid);
    }
    let sealed = if upgrade {
        let material = Material {
            password: security::hash_password(password).await?,
        };
        Some(
            state
                .secrets
                .seal(&format!("primary-password:{id}"), &material)?,
        )
    } else {
        None
    };
    Ok(crate::auth_rate::Verdict::Valid(sealed))
}

/// Store a proved upgrade, retaining credential identity and password age. The caller
/// has rechecked, under lock, that the verified material is still current.
pub(crate) async fn upgrade(
    tx: &DatabaseTransaction,
    person: Uuid,
    id: Uuid,
    sealed: String,
) -> Result<(), ApiError> {
    sql::exec(
        tx,
        "SELECT set_config('dgp.verified_credential',$1,true)",
        vec![id.to_string().into()],
    )
    .await?;
    sql::exec(
        tx,
        "UPDATE credential SET material=$2 WHERE id=$1",
        vec![id.into(), json!(sealed).into()],
    )
    .await?;
    event(tx, person, Some(id), "credential.password_upgraded").await
}

/// A source may retire its imported password without touching locally yielded passkeys.
pub(crate) async fn remove(tx: &DatabaseTransaction, person: Uuid) -> Result<(), ApiError> {
    sql::exec(
        tx,
        "SELECT dgp_sync_check($1,'primary_password')",
        vec![person.into()],
    )
    .await?;
    if let Some(row) = sql::one(tx,"UPDATE credential SET revoked_at=now() WHERE person_id=$1 AND kind='password' AND revoked_at IS NULL RETURNING id",vec![person.into()]).await? {
        let id = row.try_get("", "id")?;
        invalidate(tx,id).await?;
        event(tx,person,Some(id),"credential.revoked").await?;
    }
    Ok(())
}
