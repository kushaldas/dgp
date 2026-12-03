//! Transactional credential enrollment and recovery with single-use invitations.

mod changes;
pub(crate) mod legacy;
mod strength;

use crate::{api::AppState, auth::Operator, error::ApiError, groups, security, sql};
use chrono::{DateTime, Duration, Utc};
use sea_orm::{ConnectionTrait, DatabaseTransaction, TransactionTrait};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tunnelbana_runtime::actix_web::{HttpResponse, web};
use uuid::Uuid;
use webauthn_rs::prelude::*;

/// A short-lived edit capability travels in a header, never in URLs or access logs.
struct EditToken(String);
impl tunnelbana_runtime::actix_web::FromRequest for EditToken {
    type Error = ApiError;
    type Future = std::future::Ready<Result<Self, ApiError>>;
    fn from_request(
        request: &tunnelbana_runtime::actix_web::HttpRequest,
        _: &mut tunnelbana_runtime::actix_web::dev::Payload,
    ) -> Self::Future {
        let mut values = request.headers().get_all("x-dgp-credential-update");
        let token = values
            .next()
            .and_then(|v| v.to_str().ok())
            .filter(|v| v.len() <= 128);
        std::future::ready(if values.next().is_some() {
            Err(ApiError::Unauthorized)
        } else {
            token.map(|v| Self(v.into())).ok_or(ApiError::Unauthorized)
        })
    }
}

/// Bind all credential routes to the version-one scope.
pub fn configure(routes: &mut web::ServiceConfig) {
    routes
        .route(
            "/persons/{id}/credentials/import-password",
            web::post().to(legacy::import),
        )
        .route("/persons/{id}/credential-reset", web::post().to(reset))
        .route("/persons/{id}/credentials", web::get().to(status))
        .route("/self/device-invitations", web::post().to(invite_device))
        .route(
            "/persons/{id}/credential-updates",
            web::post().to(start_authenticated),
        )
        .route(
            "/persons/{id}/softlock-reset",
            web::post().to(softlock_reset),
        )
        .route("/credential-updates", web::post().to(start_reset))
        .route("/credential-updates/current", web::get().to(update_status))
        .route("/credential-updates/current", web::delete().to(cancel))
        .route(
            "/credential-updates/current/password-feedback",
            web::post().to(strength::preview),
        )
        .route(
            "/credential-updates/current/mfa/start",
            web::post().to(mfa_start),
        )
        .route(
            "/credential-updates/current/mfa/finish",
            web::post().to(mfa_finish),
        )
        .route(
            "/credential-updates/current/passkey/start",
            web::post().to(passkey_start),
        )
        .route(
            "/credential-updates/current/passkey/finish",
            web::post().to(passkey_finish),
        )
        .route(
            "/credential-updates/current/label",
            web::put().to(changes::rename),
        )
        .route(
            "/credential-updates/current/password",
            web::put().to(changes::password),
        )
        .route(
            "/credential-updates/current/recovery-codes",
            web::post().to(changes::recovery),
        )
        .route(
            "/credential-updates/current/recovery-codes",
            web::delete().to(changes::recovery),
        )
        .route("/credential-updates/current/remove", web::post().to(remove))
        .route("/credential-updates/current/commit", web::post().to(commit))
        .route("/credential-updates/current/ssh", web::put().to(stage_ssh))
        .route(
            "/credential-updates/current/unix-password",
            web::put().to(stage_unix_password),
        );
}

/// Invitation lifetime; extensions are bounded even for administrators.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResetInput {
    ttl: Option<u32>,
}

/// Issue a secret invitation, with target authority checked in the same transaction.
async fn reset(
    actor: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
    input: web::Json<ResetInput>,
) -> Result<HttpResponse, ApiError> {
    let ttl = input.ttl.unwrap_or(3600);
    if !(1..=86400).contains(&ttl) {
        return Err(ApiError::Invalid("reset lifetime must be 1..86400 seconds"));
    }
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let access = actor.credential_write(&tx, *id, false).await?;
    live_person(&tx, *id).await?;
    let token = security::token()?;
    sql::exec(
        &tx,
        "INSERT INTO credential_reset(token_hash,person_id,expires_at,actor) VALUES($1,$2,$3,$4)",
        vec![
            security::token_hash(&token).into(),
            (*id).into(),
            (Utc::now() + Duration::seconds(ttl.into())).into(),
            access.actor().into(),
        ],
    )
    .await?;
    event(&tx, *id, None, "credential.reset_issued").await?;
    tx.commit().await?;
    Ok(HttpResponse::Created().json(json!({"token":token,"expires_in":ttl,"url":format!("{}/ui/reset#token={token}",state.origin)})))
}

/// Keep account existence and validity checks shared by every credential path.
pub async fn live_person<C: ConnectionTrait>(
    db: &C,
    id: Uuid,
) -> Result<(String, String), ApiError> {
    let row = sql::one(db, "SELECT name,display_name FROM person WHERE id=$1 AND deleted_at IS NULL AND (valid_from IS NULL OR valid_from<=now()) AND (expires_at IS NULL OR expires_at>now())", vec![id.into()]).await?.ok_or(ApiError::Unauthorized)?;
    Ok((row.try_get("", "name")?, row.try_get("", "display_name")?))
}

/// Append an event without passwords, codes, email addresses or bearer values.
pub async fn event<C: ConnectionTrait>(
    db: &C,
    person: Uuid,
    credential: Option<Uuid>,
    event: &str,
) -> Result<(), ApiError> {
    sql::exec(
        db,
        "INSERT INTO auth_event(id,person_id,credential_id,event) VALUES($1,$2,$3,$4)",
        vec![
            Uuid::new_v4().into(),
            person.into(),
            credential.into(),
            event.into(),
        ],
    )
    .await?;
    Ok(())
}

/// Return safe credential metadata, never credential material or WebAuthn internals.
async fn status(
    actor: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
) -> Result<HttpResponse, ApiError> {
    let access = actor.access(&state.db).await?;
    if access.person != Some(*id)
        && !access.has("idm_people_admins")
        && !access.has("idm_service_desk")
    {
        return Err(ApiError::Forbidden);
    }
    let rows = sql::all(&state.db, "SELECT id,label,kind,created_at,locked_until FROM credential WHERE person_id=$1 AND revoked_at IS NULL ORDER BY created_at LIMIT 64", vec![(*id).into()]).await?;
    let mut items = Vec::new();
    for row in rows {
        items.push(json!({"uuid":row.try_get::<Uuid>("","id")?,"label":row.try_get::<String>("","label")?,"kind":row.try_get::<String>("","kind")?,"created_at":row.try_get::<DateTime<Utc>>("","created_at")?,"locked_until":row.try_get::<Option<DateTime<Utc>>>("","locked_until")?}));
    }
    Ok(HttpResponse::Ok().json(items))
}

/// An invitation is exchanged for a separate, short-lived edit capability.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StartReset {
    reset_token: String,
}

/// Begin a reset without consuming its invitation until successful commit.
async fn start_reset(
    state: web::Data<AppState>,
    input: web::Json<StartReset>,
) -> Result<HttpResponse, ApiError> {
    if input.reset_token.len() > 128 {
        return Err(ApiError::Unauthorized);
    }
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let hash = security::token_hash(&input.reset_token);
    let row = sql::one(&tx, "SELECT person_id,actor,expires_at FROM credential_reset WHERE token_hash=$1 AND consumed_at IS NULL AND expires_at>now()", vec![hash.clone().into()]).await?.ok_or(ApiError::Unauthorized)?;
    let id: Uuid = row.try_get("", "person_id")?;
    live_person(&tx, id).await?;
    let actor: String = row.try_get("", "actor")?;
    let device_invitation = actor.starts_with("device:");
    // Replacing an uncommitted attempt avoids an unbounded set of usable edit tokens.
    sql::exec(
        &tx,
        "DELETE FROM credential_update WHERE reset_hash=$1",
        vec![hash.clone().into()],
    )
    .await?;
    let token = create_update(
        &tx,
        id,
        Some(hash),
        None,
        actor,
        row.try_get("", "expires_at")?,
    )
    .await?;
    if device_invitation {
        edit(&tx, &state.secrets, &token).await?;
    }
    tx.commit().await?;
    Ok(HttpResponse::Created().json(json!({"token":token,"person":id,"unsaved":false})))
}

/// Self-service and explicit administrative edits remain bound to their live session.
async fn start_authenticated(
    actor: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
) -> Result<HttpResponse, ApiError> {
    if matches!(actor, Operator::Service(_)) {
        return Err(ApiError::Forbidden);
    }
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let access = actor.credential_write(&tx, *id, true).await?;
    live_person(&tx, *id).await?;
    let token = create_update(
        &tx,
        *id,
        None,
        access.session,
        access.actor(),
        Utc::now() + Duration::hours(1),
    )
    .await?;
    tx.commit().await?;
    Ok(HttpResponse::Created().json(json!({"token":token,"person":*id,"unsaved":false})))
}

/// Persist an edit session; pending challenge state never leaves this table.
async fn create_update(
    tx: &DatabaseTransaction,
    id: Uuid,
    reset: Option<String>,
    session: Option<Uuid>,
    actor: String,
    expires: DateTime<Utc>,
) -> Result<String, ApiError> {
    let token = security::token()?;
    sql::exec(tx, "INSERT INTO credential_update(token_hash,person_id,reset_hash,session_id,actor,expires_at) VALUES($1,$2,$3,$4,$5,$6)", vec![security::token_hash(&token).into(),id.into(),reset.into(),session.into(),actor.into(),expires.into()]).await?;
    Ok(token)
}

/// A new credential that has passed its complete proof ceremony but is not live yet.
#[derive(Serialize, Deserialize)]
struct Addition {
    id: Uuid,
    label: String,
    kind: String,
    material: Value,
    webauthn_id: Option<String>,
    last_totp_step: i64,
}
/// Edits are applied together, so cancellation leaves existing credentials untouched.
#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
struct Staged {
    changes: std::collections::BTreeMap<Uuid, changes::Change>,
    ssh: std::collections::BTreeMap<String, Option<Value>>,
    unix_password: Option<UnixPasswordStage>,
    add: Vec<Addition>,
    remove: Vec<Uuid>,
}
/// Encrypted staged machine credential, with a retained length for commit-time policy checks.
#[derive(Serialize, Deserialize)]
struct UnixPasswordStage {
    material: Option<String>,
    length: usize,
}
/// Server-held edit context with the original authority binding.
struct Edit {
    addition_only: bool,
    hash: String,
    person: Uuid,
    reset: Option<String>,
    staged: Staged,
    pending: Option<Value>,
}

/// Lock and revalidate the reset or named-session authority before every edit step.
async fn edit(
    tx: &DatabaseTransaction,
    secrets: &crate::security::Secrets,
    token: &str,
) -> Result<Edit, ApiError> {
    if token.len() > 128 {
        return Err(ApiError::Unauthorized);
    }
    groups::lock_graph(tx).await?;
    let hash = security::token_hash(token);
    let row = sql::one(
        tx,
        "SELECT * FROM credential_update WHERE token_hash=$1 AND expires_at>now() FOR UPDATE",
        vec![hash.clone().into()],
    )
    .await?
    .ok_or(ApiError::Unauthorized)?;
    let person = row.try_get("", "person_id")?;
    live_person(tx, person).await?;
    let reset: Option<String> = row.try_get("", "reset_hash")?;
    let session: Option<Uuid> = row.try_get("", "session_id")?;
    let mut addition_only = false;
    if let Some(reset) = &reset {
        let reset_row = sql::one(tx, "SELECT actor,delivery_mail_hash FROM credential_reset WHERE token_hash=$1 AND consumed_at IS NULL AND expires_at>now()", vec![reset.clone().into()]).await?.ok_or(ApiError::Unauthorized)?;
        let actor: String = reset_row.try_get("", "actor")?;
        // Emailed capabilities cease to work if their delivery address is removed.
        if let Some(expected) = reset_row.try_get::<Option<String>>("", "delivery_mail_hash")? {
            let row = sql::one(
                tx,
                "SELECT mail FROM person WHERE id=$1",
                vec![person.into()],
            )
            .await?
            .ok_or(ApiError::Unauthorized)?;
            let addresses: Value = row.try_get("", "mail")?;
            if !addresses.as_array().is_some_and(|values| {
                values
                    .iter()
                    .filter_map(Value::as_str)
                    .any(|mail| secrets.name_hash(&mail.to_lowercase()) == expected)
            }) {
                return Err(ApiError::Unauthorized);
            }
        }
        // Mailbox proof is enabled explicitly; it never inherits an administrator's role.
        if matches!(actor.as_str(), "mail-recovery" | "mail-signup") {
            let settings = sql::one(
                tx,
                "SELECT mail_enabled,allow_account_recovery,allow_signup FROM domain_config",
                vec![],
            )
            .await?
            .ok_or(ApiError::Unavailable)?;
            let allowed = settings.try_get::<bool>("", "mail_enabled")?
                && settings.try_get::<bool>(
                    "",
                    if actor == "mail-recovery" {
                        "allow_account_recovery"
                    } else {
                        "allow_signup"
                    },
                )?;
            if !allowed {
                return Err(ApiError::Forbidden);
            }
        } else if let Some(session) = actor.strip_prefix("device:") {
            let session = Uuid::parse_str(session).map_err(|_| ApiError::Unavailable)?;
            let issuer = sql::one(
                tx,
                "SELECT token_hash FROM user_session WHERE id=$1",
                vec![session.into()],
            )
            .await?
            .ok_or(ApiError::Unauthorized)?;
            let access = Operator::Session(issuer.try_get("", "token_hash")?)
                .access(tx)
                .await?;
            if access.person != Some(person) {
                return Err(ApiError::Forbidden);
            }
            // Issuance required elevation. Its 15-minute capability may outlive
            // the write window, but never its source session or credential.
            addition_only = true;
        } else if actor == "bootstrap" {
            // Provisioning invitations stop working once bootstrap is retired.
            Operator::Bootstrap.access(tx).await?;
        } else {
            let issuer = Uuid::parse_str(&actor).map_err(|_| ApiError::Unavailable)?;
            sql::one(tx,"SELECT id FROM dgp_live_account WHERE id=$1 AND (valid_from IS NULL OR valid_from<=now()) AND (expires_at IS NULL OR expires_at>now())",vec![issuer.into()]).await?.ok_or(ApiError::Unauthorized)?;
            let roles = groups::memberships(tx, issuer).await?;
            let admin = roles.iter().any(|g| g.name == "idm_people_admins");
            let helper = roles
                .iter()
                .any(|g| g.name == "idm_people_on_boarding" || g.name == "idm_service_desk");
            let target = groups::memberships(tx, person).await?;
            let holds = |silo: &str| roles.iter().any(|g| g.name == silo);
            let names = || target.iter().map(|g| g.name.as_str());
            let silos = crate::auth::within_silos(holds, names());
            let peer = crate::auth::silo_peer(holds, names());
            if !silos || (!admin && !peer && (!helper || groups::privileged(tx, person).await?)) {
                return Err(ApiError::Forbidden);
            }
        }
    } else if let Some(session) = session {
        let row = sql::one(
            tx,
            "SELECT token_hash FROM user_session WHERE id=$1",
            vec![session.into()],
        )
        .await?
        .ok_or(ApiError::Unauthorized)?;
        Operator::Session(row.try_get("", "token_hash")?)
            .credential_write(tx, person, true)
            .await?;
    } else {
        Operator::Bootstrap.access(tx).await?;
    }
    let staged: Staged =
        serde_json::from_value(row.try_get("", "staged")?).map_err(|_| ApiError::Unavailable)?;
    // Enforce the narrower capability centrally, including its eventual commit.
    if addition_only
        && (!staged.changes.is_empty()
            || !staged.remove.is_empty()
            || !staged.ssh.is_empty()
            || staged.unix_password.is_some())
    {
        return Err(ApiError::Forbidden);
    }
    Ok(Edit {
        addition_only,
        hash,
        person,
        reset,
        staged,
        pending: row.try_get("", "pending")?,
    })
}

/// Save the complete staged set and its optional in-progress proof.
async fn save(tx: &DatabaseTransaction, edit: &Edit) -> Result<(), ApiError> {
    sql::exec(
        tx,
        "UPDATE credential_update SET staged=$2,pending=$3 WHERE token_hash=$1",
        vec![
            edit.hash.clone().into(),
            json!(edit.staged).into(),
            edit.pending.clone().into(),
        ],
    )
    .await?;
    Ok(())
}

/// Return only a safe summary of pending changes for confirmation/cancel interfaces.
async fn update_status(
    state: web::Data<AppState>,
    token: EditToken,
) -> Result<HttpResponse, ApiError> {
    let tx = state.db.begin().await?;
    let edit = edit(&tx, &state.secrets, &token.0).await?;
    let existing=sql::all(&tx,"SELECT id,label,kind FROM credential WHERE person_id=$1 AND revoked_at IS NULL ORDER BY created_at",vec![edit.person.into()]).await?.iter().map(|r|Ok(json!({"uuid":r.try_get::<Uuid>("","id")?,"label":r.try_get::<String>("","label")?,"kind":r.try_get::<String>("","kind")?}))).collect::<Result<Vec<_>,sea_orm::DbErr>>()?;
    let posix = sql::one(
        &tx,
        "SELECT entry_id FROM unix_identity WHERE entry_id=$1",
        vec![edit.person.into()],
    )
    .await?
    .is_some();
    let mut result = json!({"person":edit.person,"addition_only":edit.addition_only,"unsaved":!edit.staged.changes.is_empty() || !edit.staged.add.is_empty() || !edit.staged.remove.is_empty() || !edit.staged.ssh.is_empty() || edit.staged.unix_password.is_some(),"add":edit.staged.add.iter().map(|a| json!({"uuid":a.id,"label":a.label,"kind":a.kind})).collect::<Vec<_>>(),"remove":edit.staged.remove,"pending":edit.pending.is_some(),"existing":existing,"ssh_existing":crate::unix::keys(&tx,edit.person).await?,"ssh":edit.staged.ssh.iter().map(|(label,key)|json!({"label":label,"remove":key.is_none()})).collect::<Vec<_>>(),"unix_password":edit.staged.unix_password.as_ref().map(|p|if p.material.is_some(){"set"}else{"remove"}),"posix":posix});
    result["changes"] = json!(edit.staged.changes.iter().map(|(id,change)|json!({"uuid":id,"label":change.label,"recovery_codes":change.recovery.as_ref().map(Vec::len),"password":change.password.is_some()})).collect::<Vec<_>>());
    result["allowed_fields"] = json!(editable_fields(&tx, edit.person).await?);
    let policy = groups::effective_policy(&tx, edit.person).await?;
    result["attestation_required"] = json!(
        policy.webauthn_attestation_ca_list.is_some()
            || policy.credential_type_minimum == crate::policy::CredentialClass::AttestedPasskey
    );
    result["attestation_available"] =
        json!(!crate::attestation::trust(&tx, &policy).await?.is_empty());
    if edit.addition_only {
        result["existing"] = json!([]);
        result["ssh_existing"] = json!([]);
        result["posix"] = json!(false);
    }
    tx.commit().await?;
    Ok(HttpResponse::Ok().json(result))
}

/// Cancel pending credentials without consuming the invitation or changing live data.
async fn cancel(state: web::Data<AppState>, token: EditToken) -> Result<HttpResponse, ApiError> {
    let tx = state.db.begin().await?;
    let edit = edit(&tx, &state.secrets, &token.0).await?;
    sql::exec(
        &tx,
        "DELETE FROM credential_update WHERE token_hash=$1",
        vec![edit.hash.into()],
    )
    .await?;
    tx.commit().await?;
    Ok(HttpResponse::NoContent().finish())
}

/// Enforce strength, account-specific patterns and the current group minimum.
pub(crate) async fn check_password(
    tx: &DatabaseTransaction,
    person: Uuid,
    password: &str,
    floor: u32,
) -> Result<(), ApiError> {
    let report = strength::assess(tx, person, password, floor).await?;
    if let Some(reason) = report.reason {
        return Err(ApiError::Invalid(reason.message()));
    }
    Ok(())
}

/// MFA enrollment includes a label for the whole password/authenticator credential.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MfaInput {
    label: String,
    password: String,
}
/// Encrypted server-held MFA data, including one-way recovery code digests.
#[derive(Serialize, Deserialize)]
pub struct Mfa {
    /// Password hash, never plaintext.
    pub password: security::PasswordHash,
    /// Character count retained so stricter policy can be checked at commit.
    pub password_length: usize,
    /// Recoverable TOTP secret, protected by instance encryption at rest.
    pub secret: String,
    /// Single-use recovery-code digests.
    pub recovery: Vec<String>,
}

impl Mfa {
    /// Seal committed material to its credential, so a database writer cannot move a
    /// blob between credentials.
    pub(crate) fn seal(
        &self,
        secrets: &security::Secrets,
        credential: Uuid,
    ) -> Result<String, ApiError> {
        secrets.seal(&format!("mfa:{credential}"), self)
    }

    /// Open committed material. Material sealed before credential binding used the bare
    /// `mfa` purpose; it remains readable and is rebound at its next rewrite.
    pub(crate) fn open(
        secrets: &security::Secrets,
        credential: Uuid,
        sealed: &str,
    ) -> Result<Self, ApiError> {
        secrets
            .open(&format!("mfa:{credential}"), sealed)
            .or_else(|_| secrets.open("mfa", sealed))
    }
}

/// Validate device labels independently of authentication identifiers.
fn label(value: &str) -> Result<(), ApiError> {
    if value.trim().is_empty() || value.chars().count() > 128 || value.chars().any(char::is_control)
    {
        Err(ApiError::Invalid(
            "credential label must be 1..128 printable characters",
        ))
    } else {
        Ok(())
    }
}

/// Construct the exact interoperable TOTP policy used at enrollment and sign-in.
pub fn totp(secret: &str) -> Result<totp_rs::Totp, ApiError> {
    let secret = totp_rs::Secret::try_from_base32(secret).map_err(|_| ApiError::Unavailable)?;
    totp_rs::Builder::new()
        .with_secret(secret)
        .with_skew(1)
        .build()
        .map_err(|_| ApiError::Unavailable)
}

/// Stage a password and freshly generated authenticator secret; require proof next.
async fn mfa_start(
    state: web::Data<AppState>,
    token: EditToken,
    input: web::Json<MfaInput>,
) -> Result<HttpResponse, ApiError> {
    label(&input.label)?;
    let tx = state.db.begin().await?;
    let mut edit = edit(&tx, &state.secrets, &token.0).await?;
    check_password(&tx, edit.person, &input.password, 10).await?;
    let secret = totp_rs::Secret::from(security::random::<20>()?).to_base32();
    let password = security::hash_password(input.password.clone()).await?;
    // Pending material is bound to the account until the credential id exists.
    let material = state.secrets.seal(
        &format!("mfa-pending:{}", edit.person),
        &Mfa {
            password,
            password_length: input.password.chars().count(),
            secret: secret.clone(),
            recovery: vec![],
        },
    )?;
    edit.pending = Some(json!({"kind":"mfa","label":input.label,"material":material,"attempts":0}));
    save(&tx, &edit).await?;
    let (name, _) = live_person(&tx, edit.person).await?;
    tx.commit().await?;
    let mut uri = url::Url::parse("otpauth://totp/DGP").map_err(|_| ApiError::Unavailable)?;
    uri.set_path(&format!("DGP:{name}"));
    uri.query_pairs_mut()
        .append_pair("secret", &secret)
        .append_pair("issuer", "DGP")
        .append_pair("algorithm", "SHA1")
        .append_pair("digits", "6")
        .append_pair("period", "30");
    Ok(HttpResponse::Ok().json(json!({"secret":secret,"uri":uri.as_str()})))
}

/// Proof of the newly staged authenticator.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Code {
    code: String,
}

/// Only a demonstrated authenticator can become a committed MFA credential.
async fn mfa_finish(
    state: web::Data<AppState>,
    token: EditToken,
    input: web::Json<Code>,
) -> Result<HttpResponse, ApiError> {
    let tx = state.db.begin().await?;
    let mut edit = edit(&tx, &state.secrets, &token.0).await?;
    let mut pending = edit
        .pending
        .take()
        .ok_or(ApiError::Invalid("no pending authenticator"))?;
    if pending["kind"] != "mfa" {
        return Err(ApiError::Invalid("wrong enrollment step"));
    }
    let attempts = pending["attempts"].as_u64().unwrap_or(0);
    if attempts >= 5 {
        return Err(ApiError::Forbidden);
    }
    let sealed = pending["material"].as_str().ok_or(ApiError::Unavailable)?;
    let mut mfa: Mfa = state
        .secrets
        .open(&format!("mfa-pending:{}", edit.person), sealed)
        .or_else(|_| state.secrets.open("mfa", sealed))?;
    let Some(step) = totp(&mfa.secret)?.check_current(&input.code) else {
        pending["attempts"] = json!(attempts + 1);
        edit.pending = Some(pending);
        save(&tx, &edit).await?;
        tx.commit().await?;
        return Err(ApiError::Unauthorized);
    };
    let codes = (0..10)
        .map(|_| security::token())
        .collect::<Result<Vec<_>, _>>()?;
    mfa.recovery = codes
        .iter()
        .map(|code| security::token_hash(code))
        .collect();
    let id = Uuid::new_v4();
    edit.staged.add.push(Addition {
        id,
        label: pending["label"]
            .as_str()
            .ok_or(ApiError::Unavailable)?
            .into(),
        kind: "mfa".into(),
        material: json!(mfa.seal(&state.secrets, id)?),
        webauthn_id: None,
        last_totp_step: step as i64,
    });
    save(&tx, &edit).await?;
    tx.commit().await?;
    Ok(HttpResponse::Ok().json(json!({"uuid":id,"recovery_codes":codes,"unsaved":true})))
}

/// Label for a passkey enrollment ceremony.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PasskeyInput {
    label: String,
    #[serde(default)]
    attested: bool,
}

/// Create server-bound WebAuthn registration state with existing IDs excluded.
async fn passkey_start(
    state: web::Data<AppState>,
    token: EditToken,
    input: web::Json<PasskeyInput>,
) -> Result<HttpResponse, ApiError> {
    label(&input.label)?;
    let tx = state.db.begin().await?;
    let mut edit = edit(&tx, &state.secrets, &token.0).await?;
    let (name, display) = live_person(&tx, edit.person).await?;
    let policy = groups::effective_policy(&tx, edit.person).await?;
    let attested = input.attested
        || policy.webauthn_attestation_ca_list.is_some()
        || policy.credential_type_minimum == crate::policy::CredentialClass::AttestedPasskey;
    let rows = sql::all(&tx, "SELECT webauthn_id FROM credential WHERE person_id=$1 AND webauthn_id IS NOT NULL AND revoked_at IS NULL LIMIT 64", vec![edit.person.into()]).await?;
    let mut exclude: Vec<CredentialID> = Vec::new();
    for row in rows {
        let id: String = row.try_get("", "webauthn_id")?;
        exclude.push(serde_json::from_str(&id).map_err(|_| ApiError::Unavailable)?);
    }
    for add in &edit.staged.add {
        if let Some(id) = &add.webauthn_id {
            exclude.push(serde_json::from_str(id).map_err(|_| ApiError::Unavailable)?);
        }
    }
    let (challenge, registration, kind) = if attested {
        let trust = crate::attestation::trust(&tx, &policy).await?;
        if trust.is_empty() {
            return Err(ApiError::Invalid(
                "no approved authenticator models are available",
            ));
        }
        let (challenge, registration) = state
            .webauthn
            .start_attested_passkey_registration(
                edit.person,
                &name,
                &display,
                Some(exclude),
                trust,
                None,
            )
            .map_err(|_| ApiError::Invalid("cannot start attested passkey enrollment"))?;
        (challenge, json!(registration), "attested_passkey")
    } else {
        let (challenge, registration) = state
            .webauthn
            .start_passkey_registration(edit.person, &name, &display, Some(exclude))
            .map_err(|_| ApiError::Invalid("cannot start passkey enrollment"))?;
        (challenge, json!(registration), "passkey")
    };
    edit.pending = Some(json!({"kind":kind,"label":input.label,"registration":registration}));
    save(&tx, &edit).await?;
    tx.commit().await?;
    Ok(HttpResponse::Ok().json(challenge))
}

/// Verify origin, challenge, user verification and the new key before staging it.
async fn passkey_finish(
    state: web::Data<AppState>,
    token: EditToken,
    input: web::Json<RegisterPublicKeyCredential>,
) -> Result<HttpResponse, ApiError> {
    let tx = state.db.begin().await?;
    let mut edit = edit(&tx, &state.secrets, &token.0).await?;
    let pending = edit
        .pending
        .take()
        .ok_or(ApiError::Invalid("no pending passkey"))?;
    let kind = pending["kind"].as_str().ok_or(ApiError::Unavailable)?;
    if !matches!(kind, "passkey" | "attested_passkey") {
        return Err(ApiError::Invalid("wrong enrollment step"));
    }
    // Failed proofs consume the challenge too; retry always requires a fresh ceremony.
    save(&tx, &edit).await?;
    let proof = if kind == "attested_passkey" {
        let registration: AttestedPasskeyRegistration =
            serde_json::from_value(pending["registration"].clone())
                .map_err(|_| ApiError::Unavailable)?;
        state
            .webauthn
            .finish_attested_passkey_registration(&input, &registration)
            .map(|key| (json!(key), key.cred_id().clone()))
    } else {
        let registration: PasskeyRegistration =
            serde_json::from_value(pending["registration"].clone())
                .map_err(|_| ApiError::Unavailable)?;
        state
            .webauthn
            .finish_passkey_registration(&input, &registration)
            .map(|key| (json!(key), key.cred_id().clone()))
    };
    let (material, credential_id) = match proof {
        Ok(proof) => proof,
        Err(_) => {
            tx.commit().await?;
            return Err(ApiError::Unauthorized);
        }
    };
    let policy = groups::effective_policy(&tx, edit.person).await?;
    let trust = crate::attestation::trust(&tx, &policy).await?;
    if !crate::attestation::permitted(kind, &material, &policy, &trust) {
        tx.commit().await?;
        return Err(ApiError::Unauthorized);
    }
    let webauthn_id = serde_json::to_string(&credential_id).map_err(|_| ApiError::Unavailable)?;
    if sql::one(
        &tx,
        "SELECT id FROM credential WHERE webauthn_id=$1",
        vec![webauthn_id.clone().into()],
    )
    .await?
    .is_some()
        || edit
            .staged
            .add
            .iter()
            .any(|a| a.webauthn_id.as_ref() == Some(&webauthn_id))
    {
        tx.commit().await?;
        return Err(ApiError::Conflict);
    }
    let id = Uuid::new_v4();
    edit.staged.add.push(Addition {
        id,
        label: pending["label"]
            .as_str()
            .ok_or(ApiError::Unavailable)?
            .into(),
        kind: kind.into(),
        material,
        webauthn_id: Some(webauthn_id),
        last_totp_step: -1,
    });
    save(&tx, &edit).await?;
    tx.commit().await?;
    Ok(HttpResponse::Ok().json(json!({"uuid":id,"unsaved":true})))
}

/// Stage a removal by stable credential UUID.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Remove {
    credential: Uuid,
}

/// Removal is deferred until commit, including immediate dependent-session revocation.
async fn remove(
    state: web::Data<AppState>,
    token: EditToken,
    input: web::Json<Remove>,
) -> Result<HttpResponse, ApiError> {
    let tx = state.db.begin().await?;
    let mut edit = edit(&tx, &state.secrets, &token.0).await?;
    if let Some(index) = edit
        .staged
        .add
        .iter()
        .position(|a| a.id == input.credential)
    {
        edit.staged.add.remove(index);
    } else {
        if edit.addition_only {
            return Err(ApiError::Forbidden);
        }
        sql::one(
            &tx,
            "SELECT id FROM credential WHERE id=$1 AND person_id=$2 AND revoked_at IS NULL",
            vec![input.credential.into(), edit.person.into()],
        )
        .await?
        .ok_or(ApiError::NotFound)?;
        if !edit.staged.remove.contains(&input.credential) {
            edit.staged.changes.remove(&input.credential);
            edit.staged.remove.push(input.credential);
        }
    }
    save(&tx, &edit).await?;
    tx.commit().await?;
    Ok(HttpResponse::Ok().json(json!({"unsaved":true})))
}

/// Atomically activate a complete edit and destroy its invitation and all sibling edits.
async fn commit(state: web::Data<AppState>, token: EditToken) -> Result<HttpResponse, ApiError> {
    let tx = state.db.begin().await?;
    let edit = edit(&tx, &state.secrets, &token.0).await?;
    if edit.pending.is_some() {
        return Err(ApiError::Invalid(
            "finish or cancel the pending credential before committing",
        ));
    }
    if edit.addition_only && edit.staged.add.is_empty() {
        return Err(ApiError::Invalid(
            "enroll a new credential before completing a device invitation",
        ));
    }
    let policy = groups::effective_policy(&tx, edit.person).await?;
    let trust = crate::attestation::trust(&tx, &policy).await?;
    let rows = sql::all(&tx, "SELECT id,kind,material FROM credential WHERE person_id=$1 AND revoked_at IS NULL LIMIT 65", vec![edit.person.into()]).await?;
    let mut count = 0;
    let mut usable = false;
    for row in rows {
        let id: Uuid = row.try_get("", "id")?;
        if !edit.staged.remove.contains(&id) {
            count += 1;
            let permitted = crate::attestation::permitted(
                &row.try_get::<String>("", "kind")?,
                &row.try_get("", "material")?,
                &policy,
                &trust,
            );
            usable |= permitted && crate::federation::available(&tx, id).await?;
        }
    }
    for addition in &edit.staged.add {
        count += 1;
        let permitted =
            crate::attestation::permitted(&addition.kind, &addition.material, &policy, &trust);
        // New passkeys must still meet the current policy when the edit is committed.
        if addition.webauthn_id.is_some() && !permitted {
            return Err(ApiError::Invalid(
                "passkey no longer meets the current account policy",
            ));
        }
        usable |= permitted;
    }
    if count == 0 || count > 64 || !usable {
        return Err(ApiError::Invalid(
            "at least one credential must satisfy the current account policy; maximum 64 credentials",
        ));
    }
    changes::commit(&tx, &edit, &state.secrets, policy.password_minimum_length).await?;
    for id in &edit.staged.remove {
        sql::exec(
            &tx,
            "UPDATE credential SET revoked_at=now() WHERE id=$1 AND person_id=$2",
            vec![(*id).into(), edit.person.into()],
        )
        .await?;
        event(&tx, edit.person, Some(*id), "credential.revoked").await?;
    }
    for addition in &edit.staged.add {
        if addition.kind == "mfa" {
            let mfa = Mfa::open(
                &state.secrets,
                addition.id,
                addition.material.as_str().ok_or(ApiError::Unavailable)?,
            )?;
            if mfa.password_length < policy.password_minimum_length.max(10) as usize {
                return Err(ApiError::Invalid(
                    "password no longer meets the current account policy",
                ));
            }
        }
        sql::exec(&tx, "INSERT INTO credential(id,person_id,label,kind,material,webauthn_id,last_totp_step,password_changed_at) VALUES($1,$2,$3,$4,$5,$6,$7,CASE WHEN $4='mfa' THEN now() END)", vec![addition.id.into(),edit.person.into(),addition.label.clone().into(),addition.kind.clone().into(),addition.material.clone().into(),addition.webauthn_id.clone().into(),addition.last_totp_step.into()]).await?;
        event(&tx, edit.person, Some(addition.id), "credential.enrolled").await?;
    }
    for (label, key) in &edit.staged.ssh {
        if let Some(key) = key {
            sql::exec(&tx,"INSERT INTO ssh_public_key(entry_id,label,public_key,fingerprint) VALUES($1,$2,$3,$4) ON CONFLICT(entry_id,label) DO UPDATE SET public_key=EXCLUDED.public_key,fingerprint=EXCLUDED.fingerprint,created_at=now()",vec![edit.person.into(),label.clone().into(),key["public_key"].as_str().ok_or(ApiError::Unavailable)?.into(),key["fingerprint"].as_str().ok_or(ApiError::Unavailable)?.into()]).await?;
        } else {
            sql::exec(
                &tx,
                "DELETE FROM ssh_public_key WHERE entry_id=$1 AND label=$2",
                vec![edit.person.into(), label.clone().into()],
            )
            .await?;
        }
    }
    let key_count: i64 = sql::one(
        &tx,
        "SELECT count(*) AS n FROM ssh_public_key WHERE entry_id=$1",
        vec![edit.person.into()],
    )
    .await?
    .ok_or(ApiError::Unavailable)?
    .try_get("", "n")?;
    if key_count > 64 {
        return Err(ApiError::Invalid("at most 64 SSH keys per account"));
    }
    if let Some(password) = &edit.staged.unix_password {
        if let Some(material) = &password.material {
            if password.length < policy.password_minimum_length.max(15) as usize {
                return Err(ApiError::Invalid(
                    "machine password no longer meets account policy",
                ));
            }
            sql::exec(&tx,"INSERT INTO unix_password(entry_id,material) VALUES($1,$2) ON CONFLICT(entry_id) DO UPDATE SET material=EXCLUDED.material,changed_at=now(),failures=0,locked_until=NULL,last_failure=NULL,import_fingerprint=NULL",vec![edit.person.into(),material.clone().into()]).await?;
        } else {
            sql::exec(
                &tx,
                "DELETE FROM unix_password WHERE entry_id=$1",
                vec![edit.person.into()],
            )
            .await?;
        }
    }
    if !edit.staged.ssh.is_empty() || edit.staged.unix_password.is_some() {
        event(&tx, edit.person, None, "credential.machine_committed").await?;
    }
    let reauth_required = sql::one(&tx,"SELECT s.id FROM credential_update u JOIN user_session s ON s.id=u.session_id JOIN credential c ON c.id=s.credential_id WHERE u.token_hash=$1 AND (s.revoked_at IS NOT NULL OR c.revoked_at IS NOT NULL)",vec![edit.hash.clone().into()]).await?.is_some();
    if let Some(hash) = edit.reset {
        sql::exec(
            &tx,
            "UPDATE credential_reset SET consumed_at=now() WHERE token_hash=$1",
            vec![hash.clone().into()],
        )
        .await?;
        sql::exec(
            &tx,
            "DELETE FROM credential_update WHERE reset_hash=$1",
            vec![hash.into()],
        )
        .await?;
    } else {
        sql::exec(
            &tx,
            "DELETE FROM credential_update WHERE token_hash=$1",
            vec![edit.hash.into()],
        )
        .await?;
    }
    tx.commit().await?;
    Ok(HttpResponse::Ok().json(json!({"committed":true,"reauth_required":reauth_required})))
}

/// Explicit support action; has the same privileged-target protection as reset.
async fn softlock_reset(
    actor: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
) -> Result<HttpResponse, ApiError> {
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    actor.credential_write(&tx, *id, false).await?;
    sql::exec(
        &tx,
        "UPDATE credential SET failures=0,locked_until=NULL WHERE person_id=$1",
        vec![(*id).into()],
    )
    .await?;
    sql::exec(
        &tx,
        "UPDATE unix_password SET failures=0,locked_until=NULL,last_failure=NULL WHERE entry_id=$1",
        vec![(*id).into()],
    )
    .await?;
    event(&tx, *id, None, "credential.softlock_reset").await?;
    tx.commit().await?;
    Ok(HttpResponse::NoContent().finish())
}

/// A null public key stages deletion; labels remain explicit and bounded.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SshStageInput {
    label: String,
    public_key: Option<String>,
}
/// Keep SSH edits within the same cancellable, authority-bound enrollment transaction.
async fn stage_ssh(
    state: web::Data<AppState>,
    token: EditToken,
    input: web::Json<SshStageInput>,
) -> Result<HttpResponse, ApiError> {
    if input.label.is_empty() || input.label.len() > 64 || input.label.chars().any(char::is_control)
    {
        return Err(ApiError::Invalid("invalid SSH key label"));
    }
    let key = input
        .public_key
        .as_ref()
        .map(|value| crate::unix::validated_key(&input.label, value))
        .transpose()?;
    let tx = state.db.begin().await?;
    let mut edit = edit(&tx, &state.secrets, &token.0).await?;
    if edit.addition_only {
        return Err(ApiError::Forbidden);
    }

    if edit.staged.ssh.len() >= 64 && !edit.staged.ssh.contains_key(&input.label) {
        return Err(ApiError::Invalid("at most 64 SSH edits per session"));
    }
    edit.staged.ssh.insert(input.label.clone(), key);
    save(&tx, &edit).await?;
    tx.commit().await?;
    Ok(HttpResponse::Ok().json(json!({"unsaved":true})))
}
/// A null password stages removal, without accepting a precomputed password hash.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UnixPasswordInput {
    password: Option<String>,
}
/// Stage only encrypted password material; recheck the inherited length floor at commit.
async fn stage_unix_password(
    state: web::Data<AppState>,
    token: EditToken,
    input: web::Json<UnixPasswordInput>,
) -> Result<HttpResponse, ApiError> {
    let tx = state.db.begin().await?;
    let mut edit = edit(&tx, &state.secrets, &token.0).await?;
    if edit.addition_only {
        return Err(ApiError::Forbidden);
    }

    let mut staged = UnixPasswordStage {
        material: None,
        length: 0,
    };
    if let Some(password) = &input.password {
        sql::one(
            &tx,
            "SELECT entry_id FROM unix_identity WHERE entry_id=$1",
            vec![edit.person.into()],
        )
        .await?
        .ok_or(ApiError::Invalid(
            "enable POSIX before setting a machine password",
        ))?;
        check_password(&tx, edit.person, password, 15).await?;
        let hash = security::hash_password(password.clone()).await?;
        staged.material = Some(
            state
                .secrets
                .seal(&format!("unix-password:{}", edit.person), &hash)?,
        );
        staged.length = password.chars().count();
    }
    edit.staged.unix_password = Some(staged);
    save(&tx, &edit).await?;
    tx.commit().await?;
    Ok(HttpResponse::Ok().json(json!({"unsaved":true})))
}

/// Self-issued, short-lived capability for adding a credential on another device.
async fn invite_device(
    actor: Operator,
    state: web::Data<AppState>,
) -> Result<HttpResponse, ApiError> {
    if !matches!(actor, Operator::Session(_)) {
        return Err(ApiError::Forbidden);
    }
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let access = actor.access(&tx).await?;
    let person = access.person.ok_or(ApiError::Forbidden)?;
    actor.credential_write(&tx, person, true).await?;
    let session = access.session.ok_or(ApiError::Forbidden)?;
    live_person(&tx, person).await?;
    if sql::one(&tx,"SELECT e.entry_id FROM sync_entry e JOIN sync_account s ON s.id=e.source_id WHERE e.entry_id=$1 AND NOT (s.yield_attributes ?| ARRAY['passkeys','primary_password'])",vec![person.into()]).await?.is_some(){return Err(ApiError::Forbidden);}
    let row = sql::one(
        &tx,
        "SELECT created_at,expires_at FROM user_session WHERE id=$1",
        vec![session.into()],
    )
    .await?
    .ok_or(ApiError::Unauthorized)?;
    let created: DateTime<Utc> = row.try_get("", "created_at")?;
    let expires: DateTime<Utc> = row.try_get("", "expires_at")?;
    let expires = expires
        .min(created + Duration::seconds(i64::from(access.policy.auth_expiry)))
        .min(Utc::now() + Duration::minutes(15));
    let token = security::token()?;
    // Issuing a replacement invalidates any abandoned device invitation and edit.
    sql::exec(&tx,"DELETE FROM credential_update u USING credential_reset r WHERE u.reset_hash=r.token_hash AND r.person_id=$1 AND r.actor LIKE 'device:%'",vec![person.into()]).await?;
    sql::exec(
        &tx,
        "DELETE FROM credential_reset WHERE person_id=$1 AND actor LIKE 'device:%'",
        vec![person.into()],
    )
    .await?;
    sql::exec(
        &tx,
        "INSERT INTO credential_reset(token_hash,person_id,expires_at,actor) VALUES($1,$2,$3,$4)",
        vec![
            security::token_hash(&token).into(),
            person.into(),
            expires.into(),
            format!("device:{session}").into(),
        ],
    )
    .await?;
    event(&tx, person, None, "credential.device_invited").await?;
    let url = format!("{}/ui/reset#token={token}", state.origin);
    let qr = qrcode::QrCode::new(url.as_bytes())
        .map_err(|_| ApiError::Unavailable)?
        .render::<qrcode::render::svg::Color>()
        .min_dimensions(256, 256)
        .build();
    tx.commit().await?;
    Ok(HttpResponse::Created().json(
        json!({"token":token,"url":url,"qr_svg":qr,"expires_at":expires,"addition_only":true}),
    ))
}

/// UI guidance mirrors source ownership; database triggers remain authoritative at commit.
async fn editable_fields<C: ConnectionTrait>(
    db: &C,
    person: Uuid,
) -> Result<Vec<String>, ApiError> {
    let fields = [
        "passkeys",
        "primary_password",
        "ssh_public_keys",
        "unix_password",
    ];
    let row=sql::one(db,"SELECT s.yield_attributes FROM sync_entry e JOIN sync_account s ON s.id=e.source_id WHERE e.entry_id=$1",vec![person.into()]).await?;
    if let Some(row) = row {
        let yielded: Vec<String> = serde_json::from_value(row.try_get("", "yield_attributes")?)
            .map_err(|_| ApiError::Unavailable)?;
        Ok(yielded
            .into_iter()
            .filter(|value| fields.contains(&value.as_str()))
            .collect())
    } else {
        Ok(fields.into_iter().map(str::to_owned).collect())
    }
}
