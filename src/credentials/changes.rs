//! Field-level staged edits preserve authentication state written after staging.
use super::*;
use tunnelbana_runtime::actix_web;

/// Explicit changes only: commit never copies a stale credential snapshot.
#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
pub(super) struct Change {
    pub label: Option<String>,
    pub recovery: Option<Vec<String>>,
    pub password: Option<String>,
}

/// A credential identifier with its replacement label.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Rename {
    credential: Uuid,
    label: String,
}

/// A replacement primary password, encrypted while staged.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Password {
    credential: Uuid,
    password: String,
}

/// Password material is bound to the exact credential, retaining policy evidence.
#[derive(Serialize, Deserialize)]
struct PasswordMaterial {
    hash: security::PasswordHash,
    length: usize,
}

/// Require an existing, locally editable credential belonging to this edit.
async fn current(
    tx: &DatabaseTransaction,
    edit: &Edit,
    id: Uuid,
) -> Result<sea_orm::QueryResult, ApiError> {
    if edit.addition_only {
        return Err(ApiError::Forbidden);
    }
    if edit.staged.remove.contains(&id) {
        return Err(ApiError::Invalid("credential is staged for removal"));
    }
    let row = sql::one(tx,"SELECT kind,material FROM credential WHERE id=$1 AND person_id=$2 AND revoked_at IS NULL FOR UPDATE",vec![id.into(),edit.person.into()]).await?.ok_or(ApiError::NotFound)?;
    let kind: String = row.try_get("", "kind")?;
    let field = if matches!(kind.as_str(), "mfa" | "password" | "federated") {
        "primary_password"
    } else {
        "passkeys"
    };
    // Rechecked at staging and commit; database guards also protect every write.
    sql::exec(
        tx,
        "SELECT dgp_sync_check($1,$2)",
        vec![edit.person.into(), field.into()],
    )
    .await?;
    Ok(row)
}

/// Rename without replacing proof material or invalidating sessions.
pub(super) async fn rename(
    state: web::Data<AppState>,
    token: EditToken,
    input: web::Json<Rename>,
) -> Result<HttpResponse, ApiError> {
    label(&input.label)?;
    let tx = state.db.begin().await?;
    let mut edit = edit(&tx, &state.secrets, &token.0).await?;
    current(&tx, &edit, input.credential).await?;
    edit.staged
        .changes
        .entry(input.credential)
        .or_default()
        .label = Some(input.label.clone());
    save(&tx, &edit).await?;
    tx.commit().await?;
    Ok(HttpResponse::Ok().json(json!({"unsaved":true})))
}

/// Replace backup codes only on commit; plaintext is returned once at staging.
pub(super) async fn recovery(
    state: web::Data<AppState>,
    token: EditToken,
    input: web::Json<Remove>,
    request: actix_web::HttpRequest,
) -> Result<HttpResponse, ApiError> {
    let tx = state.db.begin().await?;
    let mut edit = edit(&tx, &state.secrets, &token.0).await?;
    if current(&tx, &edit, input.credential)
        .await?
        .try_get::<String>("", "kind")?
        != "mfa"
    {
        return Err(ApiError::Invalid(
            "recovery codes require a password/authenticator credential",
        ));
    }
    let codes = if request.method() == actix_web::http::Method::DELETE {
        vec![]
    } else {
        (0..10)
            .map(|_| security::token())
            .collect::<Result<Vec<_>, _>>()?
    };
    edit.staged
        .changes
        .entry(input.credential)
        .or_default()
        .recovery = Some(
        codes
            .iter()
            .map(|code| security::token_hash(code))
            .collect(),
    );
    save(&tx, &edit).await?;
    tx.commit().await?;
    Ok(HttpResponse::Ok().json(json!({"recovery_codes":codes,"unsaved":true})))
}

/// Change the password while retaining the authenticator and its replay counter.
pub(super) async fn password(
    state: web::Data<AppState>,
    token: EditToken,
    input: web::Json<Password>,
) -> Result<HttpResponse, ApiError> {
    let tx = state.db.begin().await?;
    let mut edit = edit(&tx, &state.secrets, &token.0).await?;
    let kind = current(&tx, &edit, input.credential)
        .await?
        .try_get::<String>("", "kind")?;
    if !matches!(kind.as_str(), "mfa" | "password") {
        return Err(ApiError::Invalid("credential has no primary password"));
    }
    check_password(
        &tx,
        edit.person,
        &input.password,
        if kind == "password" { 15 } else { 10 },
    )
    .await?;
    let material = PasswordMaterial {
        hash: security::hash_password(input.password.clone()).await?,
        length: input.password.chars().count(),
    };
    edit.staged
        .changes
        .entry(input.credential)
        .or_default()
        .password = Some(
        state
            .secrets
            .seal(&format!("password-change:{}", input.credential), &material)?,
    );
    save(&tx, &edit).await?;
    tx.commit().await?;
    Ok(HttpResponse::Ok().json(json!({"unsaved":true})))
}

/// Merge changes into current locked material, never restoring consumed codes or counters.
pub(super) async fn commit(
    tx: &DatabaseTransaction,
    edit: &Edit,
    secrets: &security::Secrets,
    minimum: u32,
) -> Result<(), ApiError> {
    for (id, change) in &edit.staged.changes {
        let row = current(tx, edit, *id).await?;
        if let Some(label) = &change.label {
            sql::exec(
                tx,
                "UPDATE credential SET label=$2 WHERE id=$1",
                vec![(*id).into(), label.clone().into()],
            )
            .await?;
        }
        if row.try_get::<String>("", "kind")? == "password" {
            if change.recovery.is_some() {
                return Err(ApiError::Invalid(
                    "single-factor passwords have no recovery codes",
                ));
            }
            if let Some(password) = &change.password {
                let password: PasswordMaterial =
                    secrets.open(&format!("password-change:{id}"), password)?;
                if password.length < minimum.max(15) as usize {
                    return Err(ApiError::Invalid(
                        "password no longer meets the current account policy",
                    ));
                }
                let material = legacy::Material {
                    password: password.hash,
                };
                sql::exec(tx,"UPDATE credential SET material=$2,password_changed_at=now(),failures=0,locked_until=NULL,import_fingerprint=NULL WHERE id=$1",vec![(*id).into(),json!(secrets.seal(&format!("primary-password:{id}"),&material)?).into()]).await?;
                legacy::invalidate(tx, *id).await?;
            }
        } else if change.recovery.is_some() || change.password.is_some() {
            if row.try_get::<String>("", "kind")? != "mfa" {
                return Err(ApiError::Invalid("credential has no primary password"));
            }
            let material: Value = row.try_get("", "material")?;
            let mut mfa = Mfa::open(
                secrets,
                *id,
                material.as_str().ok_or(ApiError::Unavailable)?,
            )?;
            if let Some(codes) = &change.recovery {
                mfa.recovery = codes.clone();
            }
            if let Some(password) = &change.password {
                let password: PasswordMaterial =
                    secrets.open(&format!("password-change:{id}"), password)?;
                if password.length < minimum.max(10) as usize {
                    return Err(ApiError::Invalid(
                        "password no longer meets the current account policy",
                    ));
                }
                mfa.password = password.hash;
                mfa.password_length = password.length;
                sql::exec(tx,"UPDATE credential SET password_changed_at=now(),failures=0,locked_until=NULL WHERE id=$1",vec![(*id).into()]).await?;
                sql::exec(tx,"UPDATE user_session SET revoked_at=now() WHERE credential_id=$1 AND revoked_at IS NULL",vec![(*id).into()]).await?;
                sql::exec(
                    tx,
                    "DELETE FROM auth_challenge WHERE credential_id=$1",
                    vec![(*id).into()],
                )
                .await?;
            }
            sql::exec(
                tx,
                "UPDATE credential SET material=$2 WHERE id=$1",
                vec![(*id).into(), json!(mfa.seal(secrets, *id)?).into()],
            )
            .await?;
        }
        event(tx, edit.person, Some(*id), "credential.updated").await?;
    }
    Ok(())
}
