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
pub(super) async fn import(
    actor: Operator,
    state: web::Data<AppState>,
    person: web::Path<Uuid>,
    input: web::Json<Import>,
) -> Result<HttpResponse, ApiError> {
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    actor.access(&tx).await?.write("idm_people_admins")?;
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

/// Verify with bounded legacy work, then retain credential identity and password age.
pub(crate) async fn verify(
    tx: &DatabaseTransaction,
    state: &AppState,
    person: Uuid,
    id: Uuid,
    material: &Value,
    password: String,
) -> Result<bool, ApiError> {
    let current: Material = state.secrets.open(
        &format!("primary-password:{id}"),
        material.as_str().ok_or(ApiError::Unavailable)?,
    )?;
    let upgrade = current.password.needs_upgrade();
    if !security::verify_password(password.clone(), current.password).await? {
        return Ok(false);
    }
    if upgrade {
        let material = Material {
            password: security::hash_password(password).await?,
        };
        sql::exec(
            tx,
            "SELECT set_config('dgp.verified_credential',$1,true)",
            vec![id.to_string().into()],
        )
        .await?;
        sql::exec(
            tx,
            "UPDATE credential SET material=$2 WHERE id=$1",
            vec![
                id.into(),
                json!(
                    state
                        .secrets
                        .seal(&format!("primary-password:{id}"), &material)?
                )
                .into(),
            ],
        )
        .await?;
        event(tx, person, Some(id), "credential.password_upgraded").await?;
    }
    Ok(true)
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
