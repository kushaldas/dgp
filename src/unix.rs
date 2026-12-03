//! POSIX identities, isolated machine passwords and validated SSH public keys.
//!
//! Account UID and private GID share a database-enforced namespace with group GIDs.
//! Directory reads never contain password material; machine authentication never
//! creates an interactive session or grants directory write privileges.

use crate::{
    api::AppState,
    auth::{Access, Operator},
    auth_rate,
    domain::EntrySelector,
    error::ApiError,
    groups, security, services, sql, system,
};
use chrono::{DateTime, Utc};
use sea_orm::{ConnectionTrait, DatabaseTransaction, TransactionTrait};
use serde::Deserialize;
use serde_json::{Value, json};
use tunnelbana_runtime::actix_web::{HttpRequest, HttpResponse, web};
use uuid::Uuid;

/// Register POSIX administration and the deliberately restricted host-reader API.
pub fn configure(routes: &mut web::ServiceConfig) {
    routes
        .route("/entries/{id}/posix", web::put().to(set_posix))
        .route("/entries/{id}/posix", web::get().to(get_posix))
        .route("/entries/{id}/ssh", web::get().to(ssh_list))
        .route("/entries/{id}/ssh/{label}", web::put().to(ssh_put))
        .route("/entries/{id}/ssh/{label}", web::delete().to(ssh_delete))
        .route("/entries/{id}/unix-password", web::put().to(set_password))
        .route(
            "/entries/{id}/unix-password/import",
            web::post().to(import_password),
        )
        .route(
            "/entries/{id}/unix-password",
            web::delete().to(delete_password),
        )
        .route("/unix/accounts", web::get().to(accounts))
        .route("/unix/groups", web::get().to(group_list))
        .route("/unix/accounts/{entry}", web::get().to(account))
        .route("/unix/groups/{entry}", web::get().to(group))
        .route("/unix/ssh/{entry}", web::get().to(public_ssh))
        .route("/unix/authenticate", web::post().to(authenticate));
}

/// Require live account ownership or the correct administrative capability.
pub async fn account_write(
    tx: &DatabaseTransaction,
    actor: &Operator,
    id: Uuid,
) -> Result<Access, ApiError> {
    let row = sql::one(
        tx,
        "SELECT kind,name FROM directory_entry WHERE id=$1 AND deleted_at IS NULL",
        vec![id.into()],
    )
    .await?
    .ok_or(ApiError::NotFound)?;
    if row.try_get::<String>("", "name")? == "anonymous" {
        return Err(ApiError::Forbidden);
    }
    let access = actor.access(tx).await?;
    if !access.writable {
        return Err(ApiError::Forbidden);
    }
    // POSIX data and machine passwords may not cross an administration silo; silo
    // members manage their own silo's accounts.
    let peer = access.person != Some(id) && crate::auth::account_write(tx, &access, id).await?;
    match row.try_get::<String>("", "kind")?.as_str() {
        "person" if access.person == Some(id) || peer || access.has("idm_people_admins") => {}
        "service" => {
            let owner = sql::one(
                tx,
                "SELECT entry_managed_by FROM service_account WHERE id=$1",
                vec![id.into()],
            )
            .await?
            .ok_or(ApiError::NotFound)?
            .try_get("", "entry_managed_by")?;
            if !access.has("idm_service_account_admins")
                && !services::owns(tx, &access, id, owner).await?
            {
                return Err(ApiError::Forbidden);
            }
        }
        _ => return Err(ApiError::Forbidden),
    }
    Ok(access)
}

/// Existing identities use optimistic revisions; zero explicitly means create.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PosixInput {
    gidnumber: Option<i64>,
    shell: Option<String>,
    revision: i64,
}

/// UUID-derived IDs are reproducible; uniqueness is enforced even for manual values.
async fn set_posix(
    actor: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
    input: web::Json<PosixInput>,
) -> Result<HttpResponse, ApiError> {
    let id = *id;
    let gid = input
        .gidnumber
        .unwrap_or(0x7000_0000 | (id.as_u128() as i64 & 0x00ff_ffff));
    let shell = input.shell.as_deref().unwrap_or("/bin/sh");
    if !(1..=2147483647).contains(&gid)
        || !shell.starts_with('/')
        || shell.len() > 256
        || shell.contains("..")
        || shell
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == ':')
    {
        return Err(ApiError::Invalid(
            "invalid POSIX number or absolute shell path",
        ));
    }
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let access = actor.access(&tx).await?;
    access.write("idm_unix_admins")?;
    let row = sql::one(
        &tx,
        "SELECT name FROM directory_entry WHERE id=$1 AND deleted_at IS NULL",
        vec![id.into()],
    )
    .await?
    .ok_or(ApiError::NotFound)?;
    if row.try_get::<String>("", "name")? == "anonymous" {
        return Err(ApiError::Forbidden);
    }
    if input.revision==0 {
        sql::exec(&tx,"INSERT INTO unix_identity(entry_id,gidnumber,shell) VALUES($1,$2,$3)",vec![id.into(),gid.into(),shell.into()]).await?;
    } else if sql::exec(&tx,"UPDATE unix_identity SET gidnumber=$2,shell=$3,revision=revision+1 WHERE entry_id=$1 AND revision=$4",vec![id.into(),gid.into(),shell.into(),input.revision.into()]).await?.rows_affected()!=1 {return Err(ApiError::Conflict);}
    system::audit(&tx, &access.actor(), "unix.identity.update").await?;
    tx.commit().await?;
    Ok(HttpResponse::Ok()
        .json(json!({"uuid":id,"gidnumber":gid,"shell":shell,"revision":input.revision+1})))
}

/// POSIX metadata is public under the same anonymous-reader policy as directory names.
async fn get_posix(
    actor: Option<Operator>,
    state: web::Data<AppState>,
    request: HttpRequest,
    id: web::Path<Uuid>,
) -> Result<HttpResponse, ApiError> {
    system::public_access(&state, actor.as_ref(), &request).await?;
    let row=sql::one(&state.db,"SELECT u.* FROM unix_identity u JOIN directory_entry e ON e.id=u.entry_id WHERE u.entry_id=$1 AND e.deleted_at IS NULL",vec![(*id).into()]).await?.ok_or(ApiError::NotFound)?;
    Ok(HttpResponse::Ok().json(json!({"uuid":*id,"gidnumber":row.try_get::<i64>("","gidnumber")?,"shell":row.try_get::<String>("","shell")?,"revision":row.try_get::<i64>("","revision")?})))
}

/// Canonical host-visible account; stable home paths are based on immutable UUIDs.
pub async fn account_value<C: ConnectionTrait>(db: &C, entry: &str) -> Result<Value, ApiError> {
    let (column, value) =
        EntrySelector::parse_numeric(entry).bind("a.id", "a.name", Some("u.gidnumber"));
    let row=sql::one(db,&format!("SELECT a.*,u.gidnumber,u.shell FROM dgp_live_account a JOIN unix_identity u ON u.entry_id=a.id WHERE {column}=$1"),vec![value]).await?.ok_or(ApiError::NotFound)?;
    let id: Uuid = row.try_get("", "id")?;
    let memberships=sql::all(db,"SELECT g.id,g.name,u.gidnumber FROM dgp_memberof($1) m JOIN directory_group g ON g.id=m.id JOIN unix_identity u ON u.entry_id=g.id ORDER BY g.name",vec![id.into()]).await?;
    let memberships=memberships.iter().map(|g|Ok(json!({"uuid":g.try_get::<Uuid>("","id")?,"name":g.try_get::<String>("","name")?,"gidnumber":g.try_get::<i64>("","gidnumber")?}))).collect::<Result<Vec<_>,sea_orm::DbErr>>()?;
    let start: Option<DateTime<Utc>> = row.try_get("", "valid_from")?;
    let end: Option<DateTime<Utc>> = row.try_get("", "expires_at")?;
    let valid = start.is_none_or(|t| t <= Utc::now()) && end.is_none_or(|t| t > Utc::now());
    Ok(
        json!({"uuid":id,"name":row.try_get::<String>("","name")?,"display_name":row.try_get::<String>("","display_name")?,"gidnumber":row.try_get::<i64>("","gidnumber")?,"shell":row.try_get::<String>("","shell")?,"home":format!("/home/{id}"),"valid":valid,"valid_from":start,"expires_at":end,"groups":memberships,"ssh_publickeys":if valid {keys(db,id).await?} else {vec![]}}),
    )
}

/// Private groups contain exactly their account; ordinary groups include nested POSIX accounts.
pub async fn group_value<C: ConnectionTrait>(db: &C, entry: &str) -> Result<Value, ApiError> {
    let (column, value) =
        EntrySelector::parse_numeric(entry).bind("e.id", "e.name", Some("u.gidnumber"));
    let row=sql::one(db,&format!("SELECT e.id,e.name,e.kind,u.gidnumber FROM directory_entry e JOIN unix_identity u ON u.entry_id=e.id WHERE e.deleted_at IS NULL AND e.kind IN ('group','person','service') AND {column}=$1"),vec![value]).await?.ok_or(ApiError::NotFound)?;
    let id: Uuid = row.try_get("", "id")?;
    let name: String = row.try_get("", "name")?;
    let private = row.try_get::<String>("", "kind")? != "group";
    let members = if private {
        vec![name.clone()]
    } else {
        sql::all(db,"SELECT a.name FROM dgp_live_account a JOIN unix_identity u ON u.entry_id=a.id JOIN LATERAL dgp_memberof(a.id) m ON m.id=$1 ORDER BY a.name LIMIT 4097",vec![id.into()]).await?.iter().map(|r|r.try_get::<String>("","name")).collect::<Result<Vec<_>,_>>()?
    };
    if members.len() > 4096 {
        return Err(ApiError::Invalid("POSIX group exceeds 4096 members"));
    }
    Ok(
        json!({"uuid":id,"name":name,"gidnumber":row.try_get::<i64>("","gidnumber")?,"members":members,"private":private}),
    )
}

/// One identity by name, UUID or numeric UID.
async fn account(
    actor: Option<Operator>,
    state: web::Data<AppState>,
    request: HttpRequest,
    entry: web::Path<String>,
) -> Result<HttpResponse, ApiError> {
    system::public_access(&state, actor.as_ref(), &request).await?;
    Ok(HttpResponse::Ok().json(account_value(&state.db, &entry).await?))
}
/// One ordinary or private group by name, UUID or numeric GID.
async fn group(
    actor: Option<Operator>,
    state: web::Data<AppState>,
    request: HttpRequest,
    entry: web::Path<String>,
) -> Result<HttpResponse, ApiError> {
    system::public_access(&state, actor.as_ref(), &request).await?;
    Ok(HttpResponse::Ok().json(group_value(&state.db, &entry).await?))
}
/// Stable bounded enumeration for NSS caches.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Page {
    after: Option<Uuid>,
    limit: Option<u32>,
}
/// Select identifiers first; reuse the exact same projection as single lookups.
async fn list(state: &AppState, page: Page, accounts: bool) -> Result<HttpResponse, ApiError> {
    let limit = page.limit.unwrap_or(50);
    if !(1..=100).contains(&limit) {
        return Err(ApiError::Invalid("limit must be 1..100"));
    }
    let rows=sql::all(&state.db,"SELECT e.id FROM directory_entry e JOIN unix_identity u ON u.entry_id=e.id WHERE e.deleted_at IS NULL AND ($1::uuid IS NULL OR e.id>$1) AND (NOT $2 OR e.kind IN ('person','service')) ORDER BY e.id LIMIT $3",vec![page.after.into(),accounts.into(),(i64::from(limit)+1).into()]).await?;
    let mut items = Vec::new();
    for row in rows.iter().take(limit as usize) {
        let id: Uuid = row.try_get("", "id")?;
        let result = if accounts {
            account_value(&state.db, &id.to_string()).await
        } else {
            group_value(&state.db, &id.to_string()).await
        };
        match result {
            Ok(value) => items.push(value),
            Err(ApiError::NotFound) => {}
            Err(error) => return Err(error),
        }
    }
    let next = if rows.len() > limit as usize {
        Some(rows[limit as usize - 1].try_get::<Uuid>("", "id")?)
    } else {
        None
    };
    Ok(HttpResponse::Ok().json(json!({"items":items,"next":next})))
}
/// Enumerate account identities without any credential material.
async fn accounts(
    actor: Option<Operator>,
    state: web::Data<AppState>,
    request: HttpRequest,
    page: web::Query<Page>,
) -> Result<HttpResponse, ApiError> {
    system::public_access(&state, actor.as_ref(), &request).await?;
    list(&state, page.into_inner(), true).await
}
/// Enumerate both explicit POSIX groups and account private groups.
async fn group_list(
    actor: Option<Operator>,
    state: web::Data<AppState>,
    request: HttpRequest,
    page: web::Query<Page>,
) -> Result<HttpResponse, ApiError> {
    system::public_access(&state, actor.as_ref(), &request).await?;
    list(&state, page.into_inner(), false).await
}

/// One OpenSSH public key; the caller does not control authorized_keys options.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SshInput {
    public_key: String,
}
/// Parse and normalize an OpenSSH key for either immediate or staged enrollment.
pub fn validated_key(label: &str, value: &str) -> Result<Value, ApiError> {
    if label.is_empty()
        || label.len() > 64
        || label.chars().any(char::is_control)
        || value.len() >= 16384
        || value.trim().chars().any(|c| c == '\r' || c == '\n')
    {
        return Err(ApiError::Invalid("invalid SSH key label or key"));
    }
    let mut key = ssh_key::PublicKey::from_openssh(value.trim())
        .map_err(|_| ApiError::Invalid("expected a complete OpenSSH public key"))?;
    if !matches!(
        key.algorithm(),
        ssh_key::Algorithm::Ed25519
            | ssh_key::Algorithm::Ecdsa { .. }
            | ssh_key::Algorithm::Rsa { .. }
            | ssh_key::Algorithm::SkEd25519
            | ssh_key::Algorithm::SkEcdsaSha2NistP256
    ) {
        return Err(ApiError::Invalid("unsupported SSH key algorithm"));
    }
    key.set_comment("");
    let fingerprint = key.fingerprint(ssh_key::HashAlg::Sha256).to_string();
    let encoded = key
        .to_openssh()
        .map_err(|_| ApiError::Invalid("invalid SSH key"))?;
    Ok(json!({"public_key":encoded,"fingerprint":fingerprint}))
}

/// Reject malformed blobs, options, private material and multiple lines before storage.
async fn ssh_put(
    actor: Operator,
    state: web::Data<AppState>,
    path: web::Path<(Uuid, String)>,
    input: web::Json<SshInput>,
) -> Result<HttpResponse, ApiError> {
    let (id, label) = path.into_inner();
    let key = validated_key(&label, &input.public_key)?;
    let encoded = key["public_key"].as_str().ok_or(ApiError::Unavailable)?;
    let fingerprint = key["fingerprint"].as_str().ok_or(ApiError::Unavailable)?;
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let access = account_write(&tx, &actor, id).await?;
    let count: i64 = sql::one(
        &tx,
        "SELECT count(*) AS count FROM ssh_public_key WHERE entry_id=$1 AND label<>$2",
        vec![id.into(), label.clone().into()],
    )
    .await?
    .ok_or(ApiError::Unavailable)?
    .try_get("", "count")?;
    if count >= 64 {
        return Err(ApiError::Invalid("at most 64 SSH keys per account"));
    }
    sql::exec(&tx,"INSERT INTO ssh_public_key(entry_id,label,public_key,fingerprint) VALUES($1,$2,$3,$4) ON CONFLICT(entry_id,label) DO UPDATE SET public_key=EXCLUDED.public_key,fingerprint=EXCLUDED.fingerprint,created_at=now()",vec![id.into(),label.clone().into(),encoded.into(),fingerprint.into()]).await?;
    system::audit(&tx, &access.actor(), "ssh.key.update").await?;
    tx.commit().await?;
    Ok(HttpResponse::Ok()
        .json(json!({"label":label,"public_key":encoded,"fingerprint":fingerprint})))
}
/// Remove exactly one labeled key; it can no longer be fetched by online hosts.
async fn ssh_delete(
    actor: Operator,
    state: web::Data<AppState>,
    path: web::Path<(Uuid, String)>,
) -> Result<HttpResponse, ApiError> {
    let (id, label) = path.into_inner();
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let access = account_write(&tx, &actor, id).await?;
    if sql::exec(
        &tx,
        "DELETE FROM ssh_public_key WHERE entry_id=$1 AND label=$2",
        vec![id.into(), label.into()],
    )
    .await?
    .rows_affected()
        != 1
    {
        return Err(ApiError::NotFound);
    }
    system::audit(&tx, &access.actor(), "ssh.key.delete").await?;
    tx.commit().await?;
    Ok(HttpResponse::NoContent().finish())
}
/// Safe public-key metadata without comments copied from the original upload.
pub async fn keys<C: ConnectionTrait>(db: &C, id: Uuid) -> Result<Vec<Value>, ApiError> {
    sql::all(db,"SELECT label,public_key,fingerprint FROM ssh_public_key WHERE entry_id=$1 ORDER BY label",vec![id.into()]).await?.iter().map(|row|Ok(json!({"label":row.try_get::<String>("","label")?,"public_key":row.try_get::<String>("","public_key")?,"fingerprint":row.try_get::<String>("","fingerprint")?}))).collect()
}
/// Authenticated account inspection remains available even when the account expires.
async fn ssh_list(
    actor: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
) -> Result<HttpResponse, ApiError> {
    actor.access(&state.db).await?;
    sql::one(&state.db,"SELECT id FROM directory_entry WHERE id=$1 AND kind IN ('person','service') AND deleted_at IS NULL",vec![(*id).into()]).await?.ok_or(ApiError::NotFound)?;
    Ok(HttpResponse::Ok().json(json!({"items":keys(&state.db,*id).await?})))
}
/// Online SSH authorization honors validity even for accounts without POSIX attributes.
async fn public_ssh(
    actor: Option<Operator>,
    state: web::Data<AppState>,
    request: HttpRequest,
    entry: web::Path<String>,
) -> Result<HttpResponse, ApiError> {
    system::public_access(&state, actor.as_ref(), &request).await?;
    let (column, value) = EntrySelector::parse(&entry).bind("id", "name", None);
    let row=sql::one(&state.db,&format!("SELECT id FROM dgp_live_account WHERE {column}=$1 AND (valid_from IS NULL OR valid_from<=now()) AND (expires_at IS NULL OR expires_at>now())"),vec![value]).await?.ok_or(ApiError::NotFound)?;
    Ok(HttpResponse::Ok().json(json!({"items":keys(&state.db,row.try_get("","id")?).await?})))
}

/// Passwords never appear in status responses, logs or command-line arguments.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Password {
    password: String,
}
/// Store a separate Argon2id credential with the single-factor length floor.
async fn set_password(
    actor: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
    input: web::Json<Password>,
) -> Result<HttpResponse, ApiError> {
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let access = account_write(&tx, &actor, *id).await?;
    crate::credentials::check_password(&tx, *id, &input.password, 15).await?;
    sql::one(
        &tx,
        "SELECT entry_id FROM unix_identity WHERE entry_id=$1",
        vec![(*id).into()],
    )
    .await?
    .ok_or(ApiError::Invalid(
        "enable POSIX before setting a machine password",
    ))?;
    let hash = security::hash_password(input.password.clone()).await?;
    let material = state.secrets.seal(&format!("unix-password:{id}"), &hash)?;
    sql::exec(&tx,"INSERT INTO unix_password(entry_id,material) VALUES($1,$2) ON CONFLICT(entry_id) DO UPDATE SET material=EXCLUDED.material,changed_at=now(),failures=0,locked_until=NULL,last_failure=NULL,import_fingerprint=NULL",vec![(*id).into(),material.into()]).await?;
    system::audit(&tx, &access.actor(), "unix.password.update").await?;
    tx.commit().await?;
    Ok(HttpResponse::NoContent().finish())
}
/// A legacy hash is migration-only write-only input, never a normal password bypass.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ImportedPassword {
    hash: String,
}

/// Restrict imports to elevated Unix administrators, including current token ceilings.
async fn import_password(
    actor: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
    input: web::Json<ImportedPassword>,
) -> Result<HttpResponse, ApiError> {
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let access = actor.access(&tx).await?;
    access.write("idm_unix_admins")?;
    store_import(&tx, &state, *id, &input.hash).await?;
    system::audit(&tx, &access.actor(), "unix.password.import").await?;
    tx.commit().await?;
    Ok(HttpResponse::NoContent().finish())
}

/// Store a validated import under live source authority; repeat input preserves upgrades.
pub(crate) async fn store_import(
    tx: &DatabaseTransaction,
    state: &AppState,
    id: Uuid,
    encoded: &str,
) -> Result<(), ApiError> {
    sql::one(tx,"SELECT a.id FROM dgp_live_account a JOIN unix_identity u ON u.entry_id=a.id WHERE a.id=$1 AND a.name<>'anonymous'",vec![id.into()]).await?.ok_or(ApiError::Invalid("enable POSIX on an account before importing a machine password"))?;
    // Check even an idempotent request: matching material cannot bypass ownership.
    sql::exec(
        tx,
        "SELECT dgp_sync_check($1,'unix_password')",
        vec![id.into()],
    )
    .await?;
    let hash = security::PasswordHash::import(encoded.to_owned())?;
    let fingerprint = state
        .secrets
        .name_hash(&format!("dgp:legacy-unix:{id}:{encoded}"));
    if sql::one(
        tx,
        "SELECT entry_id FROM unix_password WHERE entry_id=$1 AND import_fingerprint=$2",
        vec![id.into(), fingerprint.clone().into()],
    )
    .await?
    .is_some()
    {
        return Ok(());
    }
    let material = state.secrets.seal(&format!("unix-password:{id}"), &hash)?;
    sql::exec(tx,"INSERT INTO unix_password(entry_id,material,import_fingerprint) VALUES($1,$2,$3) ON CONFLICT(entry_id) DO UPDATE SET material=EXCLUDED.material,import_fingerprint=EXCLUDED.import_fingerprint,changed_at=now(),failures=0,locked_until=NULL,last_failure=NULL",vec![id.into(),material.into(),fingerprint.into()]).await?;
    Ok(())
}

/// Verify a machine password outside any database lock. A legacy hash that verifies is
/// resealed as Argon2id for [`store_upgrade`]. HTTP host authentication and LDAP bind
/// share this check.
pub(crate) async fn check_password(
    state: &AppState,
    id: Uuid,
    password: String,
    hash: security::PasswordHash,
) -> Result<auth_rate::Verdict, ApiError> {
    let upgrade = hash.needs_upgrade();
    if !security::verify_password(password.clone(), hash).await? {
        return Ok(auth_rate::Verdict::Invalid);
    }
    if !upgrade {
        return Ok(auth_rate::Verdict::Valid(None));
    }
    let hash = security::hash_password(password).await?;
    Ok(auth_rate::Verdict::Valid(Some(
        state.secrets.seal(&format!("unix-password:{id}"), &hash)?,
    )))
}

/// Store a proved upgrade without changing password age or source ownership. The caller
/// has rechecked, under lock, that the verified material is still current.
pub(crate) async fn store_upgrade(
    tx: &DatabaseTransaction,
    id: Uuid,
    material: String,
) -> Result<(), ApiError> {
    sql::exec(
        tx,
        "SELECT set_config('dgp.verified_unix_password',$1,true)",
        vec![id.to_string().into()],
    )
    .await?;
    sql::exec(
        tx,
        "UPDATE unix_password SET material=$2 WHERE entry_id=$1",
        vec![id.into(), material.into()],
    )
    .await?;
    system::audit(tx, &id.to_string(), "unix.password.upgraded").await
}

/// Removing a machine credential has no effect on passkeys or interactive sessions.
async fn delete_password(
    actor: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
) -> Result<HttpResponse, ApiError> {
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let access = account_write(&tx, &actor, *id).await?;
    sql::exec(
        &tx,
        "DELETE FROM unix_password WHERE entry_id=$1",
        vec![(*id).into()],
    )
    .await?;
    system::audit(&tx, &access.actor(), "unix.password.delete").await?;
    tx.commit().await?;
    Ok(HttpResponse::NoContent().finish())
}
/// This endpoint proves a machine credential; the host separately selects login groups.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Authenticate {
    name: String,
    password: String,
}
/// Failures persist independently from interactive credential soft locks.
async fn authenticate(
    actor: Option<Operator>,
    state: web::Data<AppState>,
    request: HttpRequest,
    input: web::Json<Authenticate>,
) -> Result<HttpResponse, ApiError> {
    system::public_access(&state, actor.as_ref(), &request).await?;
    if input.password.len() > 512 || input.name.len() > 128 {
        return Err(ApiError::Unauthorized);
    }
    let peer = request.peer_addr().map(|addr| addr.ip());
    // Admission and the hold check commit before the password KDF, which runs without
    // the graph lock; the result is applied only after rechecking under that lock.
    let tx = state.db.begin().await?;
    let (column, value) = EntrySelector::parse(&input.name).bind("a.id", "a.name", None);
    let row=sql::one(&tx,&format!("SELECT p.* FROM unix_password p JOIN dgp_live_account a ON a.id=p.entry_id WHERE {column}=$1 AND (a.valid_from IS NULL OR a.valid_from<=now()) AND (a.expires_at IS NULL OR a.expires_at>now()) AND (p.locked_until IS NULL OR p.locked_until<=now())"),vec![value]).await?;
    let Some(row) = row else {
        tx.commit().await?;
        auth_rate::decoy(input.password.clone()).await?;
        return Err(ApiError::Unauthorized);
    };
    let id: Uuid = row.try_get("", "entry_id")?;
    let material: String = row.try_get("", "material")?;
    crate::observability::mark(&request, &tx, &state.origin, id).await;
    if !auth_rate::admit(&tx, &state, peer, id).await? {
        tx.commit().await?;
        return Err(ApiError::RateLimited);
    }
    let held = auth_rate::locked(&tx, &state, peer, auth_rate::Proof::Unix(id)).await?;
    tx.commit().await?;
    if held {
        return Err(ApiError::Unauthorized);
    }
    let hash = state
        .secrets
        .open(&format!("unix-password:{id}"), &material)?;
    let verdict = check_password(&state, id, input.password.clone(), hash).await?;
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    // The account must still be live and the verified machine password still current.
    sql::one(&tx,"SELECT p.entry_id FROM unix_password p JOIN dgp_live_account a ON a.id=p.entry_id WHERE p.entry_id=$1 AND p.material=$2 AND (a.valid_from IS NULL OR a.valid_from<=now()) AND (a.expires_at IS NULL OR a.expires_at>now()) FOR UPDATE OF p",vec![id.into(),material.into()]).await?.ok_or(ApiError::Unauthorized)?;
    let auth_rate::Verdict::Valid(upgrade) = verdict else {
        auth_rate::fail(&tx, &state, peer, auth_rate::Proof::Unix(id), false).await?;
        tx.commit().await?;
        return Err(ApiError::Unauthorized);
    };
    if auth_rate::locked(&tx, &state, peer, auth_rate::Proof::Unix(id)).await? {
        return Err(ApiError::Unauthorized);
    }
    if let Some(material) = upgrade {
        store_upgrade(&tx, id, material).await?;
    }
    sql::exec(
        &tx,
        "UPDATE unix_password SET failures=0,locked_until=NULL,last_failure=NULL WHERE entry_id=$1",
        vec![id.into()],
    )
    .await?;
    let value = account_value(&tx, &id.to_string()).await?;
    tx.commit().await?;
    Ok(HttpResponse::Ok().json(value))
}
