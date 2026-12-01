//! Directory-owned OIDC registrations, scope policy and per-client cryptography.
//!
//! The protocol engine is grindvakt, also used by Tunnelbana. DGP supplies live
//! authorization and PostgreSQL state; no authority is inferred from token claims.

mod protocol;
pub use protocol::configure as protocol_routes;

use crate::{api::AppState, auth::Operator, error::ApiError, groups, security, sql};
use chrono::{DateTime, Utc};
use grindvakt::{
    Client, ClientStore, Provider, ProviderMetadata, TokenCodec, TokenLifetimes, TokenUseStore,
};
use sea_orm::{ConnectionTrait, TransactionTrait};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
use tunnelbana_runtime::actix_web::{HttpResponse, web};
use uuid::Uuid;

/// Bind operator management and the user's authorized application directory.
pub fn configure(routes: &mut web::ServiceConfig) {
    routes
        .route("/system/oauth2", web::get().to(list))
        .route("/system/oauth2", web::post().to(create))
        .route("/system/oauth2/{name}", web::get().to(get))
        .route("/system/oauth2/{name}", web::put().to(update))
        .route("/system/oauth2/{name}", web::delete().to(delete))
        .route("/system/oauth2/{name}/secret", web::get().to(secret))
        .route("/system/oauth2/{name}/secret", web::post().to(reset_secret))
        .route("/system/oauth2/{name}/keys", web::post().to(rotate))
        .route(
            "/system/oauth2/{name}/service-binding",
            web::get().to(service_binding),
        )
        .route(
            "/system/oauth2/{name}/service-binding",
            web::post().to(bind_service),
        )
        .route(
            "/system/oauth2/{name}/service-binding",
            web::delete().to(unbind_service),
        )
        .service(
            web::resource("/system/oauth2/{name}/image")
                .app_data(web::PayloadConfig::new(262144))
                .route(web::put().to(set_image))
                .route(web::delete().to(remove_image)),
        )
        .route(
            "/system/oauth2/{name}/keys/{key}",
            web::delete().to(revoke_key),
        )
        .route("/applications", web::get().to(applications));
}

/// Application images use the same inert, bounded decoder as domain branding.
async fn set_image(
    actor: Operator,
    state: web::Data<AppState>,
    name: web::Path<String>,
    bytes: web::Bytes,
) -> Result<HttpResponse, ApiError> {
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    admin(&actor, &tx, true).await?;
    let app = application(&tx, &state, &name).await?;
    crate::branding::store(&tx, &format!("oauth:{}", app.id), bytes.to_vec()).await?;
    audit(&tx, &actor, app.id, "image_upload", app.revision).await?;
    tx.commit().await?;
    Ok(HttpResponse::NoContent().finish())
}
/// Removing an application icon cannot modify domain or another client's artwork.
async fn remove_image(
    actor: Operator,
    state: web::Data<AppState>,
    name: web::Path<String>,
) -> Result<HttpResponse, ApiError> {
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    admin(&actor, &tx, true).await?;
    let app = application(&tx, &state, &name).await?;
    sql::exec(
        &tx,
        "DELETE FROM branding_image WHERE owner=$1",
        vec![format!("oauth:{}", app.id).into()],
    )
    .await?;
    audit(&tx, &actor, app.id, "image_remove", app.revision).await?;
    tx.commit().await?;
    Ok(HttpResponse::NoContent().finish())
}

/// Group-derived custom claims cannot replace protocol or standard identity claims.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ClaimMap {
    #[serde(default = "array_join")]
    join: String,
    groups: BTreeMap<Uuid, BTreeSet<String>>,
}
fn array_join() -> String {
    "array".into()
}
fn yes() -> bool {
    true
}
fn refresh_default() -> u64 {
    43200
}

/// The stored configuration is also the revision-checked administrative contract.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    display_name: String,
    #[serde(default)]
    landing_url: Option<String>,
    #[serde(default)]
    public: bool,
    #[serde(default)]
    redirect_uris: Vec<String>,
    #[serde(default)]
    scope_map: BTreeMap<Uuid, BTreeSet<String>>,
    #[serde(default)]
    supplemental_scope_map: BTreeMap<Uuid, BTreeSet<String>>,
    #[serde(default)]
    claim_map: BTreeMap<String, ClaimMap>,
    #[serde(default = "yes")]
    consent_required: bool,
    #[serde(default = "yes")]
    pkce_required: bool,
    #[serde(default)]
    localhost_redirects: bool,
    #[serde(default)]
    short_username: bool,
    #[serde(default)]
    device_flow: bool,
    #[serde(default)]
    legacy_crypto: bool,
    #[serde(default = "refresh_default")]
    refresh_expiry: u64,
}

/// Load encrypted secrets only inside an authorized management/protocol path.
struct Application {
    id: Uuid,
    name: String,
    config: Config,
    secret: Option<String>,
    service_hash: Option<String>,
    revision: i64,
}
async fn application<C: ConnectionTrait>(
    db: &C,
    state: &AppState,
    name: &str,
) -> Result<Application, ApiError> {
    let row = sql::one(
        db,
        "SELECT * FROM oauth_client WHERE name=$1 AND deleted_at IS NULL",
        vec![name.into()],
    )
    .await?
    .ok_or(ApiError::NotFound)?;
    let id: Uuid = row.try_get("", "id")?;
    let encrypted: Option<String> = row.try_get("", "secret")?;
    Ok(Application {
        id,
        name: row.try_get("", "name")?,
        config: serde_json::from_value(row.try_get("", "config")?)
            .map_err(|_| ApiError::Unavailable)?,
        secret: encrypted
            .map(|s| state.secrets.open(&format!("oauth-secret:{id}"), &s))
            .transpose()?,
        revision: row.try_get("", "revision")?,
        service_hash: row.try_get("", "service_hash")?,
    })
}
fn scope_valid(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|c| matches!(c,0x21|0x23..=0x5b|0x5d..=0x7e))
}
/// Exact redirects are mandatory; explicit public loopbacks and native schemes are supported.
fn redirect_valid(value: &str, config: &Config) -> bool {
    let Ok(url) = url::Url::parse(value) else {
        return false;
    };
    if value.len() > 2048
        || url.fragment().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return false;
    }
    match url.scheme() {
        "https" => url.host_str().is_some(),
        "http" => {
            config.public
                && config.localhost_redirects
                && matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"))
        }
        "javascript" | "data" | "file" | "blob" | "ftp" => false,
        _ => config.public && value.contains("://") && url.host_str().is_some(),
    }
}
async fn validate<C: ConnectionTrait>(db: &C, config: &Config) -> Result<(), ApiError> {
    if config.display_name.trim().is_empty()
        || config.display_name.len() > 256
        || config.display_name.chars().any(char::is_control)
        || config.redirect_uris.len() > 32
        || config.refresh_expiry < 300
        || config.refresh_expiry > 2592000
        || (config.public && (!config.pkce_required || !config.consent_required))
        || config
            .redirect_uris
            .iter()
            .any(|u| !redirect_valid(u, config))
    {
        return Err(ApiError::Invalid("invalid application configuration"));
    }
    if let Some(value) = &config.landing_url {
        let u = url::Url::parse(value).map_err(|_| ApiError::Invalid("invalid landing URL"))?;
        if u.scheme() != "https"
            || u.host_str().is_none()
            || !u.username().is_empty()
            || u.password().is_some()
        {
            return Err(ApiError::Invalid("landing URL must use HTTPS"));
        }
    }
    if config.scope_map.len() + config.supplemental_scope_map.len() > 128
        || config.claim_map.len() > 32
    {
        return Err(ApiError::Invalid("too many scope or claim maps"));
    }
    let mut group_ids = BTreeSet::new();
    for (group, scopes) in config
        .scope_map
        .iter()
        .chain(&config.supplemental_scope_map)
    {
        if scopes.len() > 64 || scopes.iter().any(|s| !scope_valid(s)) {
            return Err(ApiError::Invalid("invalid scope map"));
        }
        group_ids.insert(*group);
    }
    for (name, claim) in &config.claim_map {
        if !scope_valid(name)
            || matches!(
                name.as_str(),
                "iss"
                    | "sub"
                    | "aud"
                    | "exp"
                    | "iat"
                    | "nbf"
                    | "jti"
                    | "nonce"
                    | "auth_time"
                    | "acr"
                    | "amr"
                    | "azp"
                    | "cnf"
                    | "at_hash"
                    | "c_hash"
                    | "s_hash"
                    | "name"
                    | "preferred_username"
                    | "email"
                    | "email_verified"
                    | "groups"
                    | "ssh_publickeys"
                    | "scope"
            )
            || !matches!(claim.join.as_str(), "array" | "csv" | "ssv")
            || claim.groups.len() > 128
        {
            return Err(ApiError::Invalid("invalid or reserved custom claim"));
        }
        for (group, values) in &claim.groups {
            if values.len() > 64
                || values.iter().any(|v| {
                    v.is_empty()
                        || v.len() > 256
                        || v.chars().any(char::is_control)
                        || (claim.join == "csv" && v.contains(','))
                        || (claim.join == "ssv" && v.contains(' '))
                })
            {
                return Err(ApiError::Invalid("invalid claim values"));
            }
            group_ids.insert(*group);
        }
    }
    for id in group_ids {
        if sql::one(
            db,
            "SELECT id FROM directory_group WHERE id=$1 AND deleted_at IS NULL",
            vec![id.into()],
        )
        .await?
        .is_none()
        {
            return Err(ApiError::Invalid("map refers to an absent group"));
        }
    }
    Ok(())
}

/// Encrypt the private JWK and sealing secret together, retaining only public metadata.
#[derive(Serialize, Deserialize)]
struct KeyMaterial {
    jwk: Value,
    secret: String,
}
async fn new_key<C: ConnectionTrait>(
    db: &C,
    state: &AppState,
    app: &Application,
    at: DateTime<Utc>,
) -> Result<(), ApiError> {
    let legacy = app.config.legacy_crypto;
    let mut jwk = tokio::task::spawn_blocking(move || {
        if legacy {
            grindvakt::jose_rs::jwk::generate_rsa(2048)
        } else {
            grindvakt::jose_rs::jwk::generate_ec("P-256")
        }
    })
    .await
    .map_err(|_| ApiError::Unavailable)?
    .map_err(|_| ApiError::Unavailable)?;
    let id = Uuid::new_v4();
    jwk.kid = Some(format!("{id}:sig"));
    jwk.alg = Some(if legacy { "RS256" } else { "ES256" }.into());
    let key = grindvakt::signing_key_from_jwk_json(
        &serde_json::to_string(&jwk).map_err(|_| ApiError::Unavailable)?,
        None,
        None,
    )
    .map_err(|_| ApiError::Unavailable)?;
    let material = state.secrets.seal(
        &format!("oauth-key:{id}"),
        &KeyMaterial {
            jwk: json!(jwk),
            secret: security::token()?,
        },
    )?;
    sql::exec(db,"INSERT INTO oauth_key(id,client_id,material,public_jwk,activate_at) VALUES($1,$2,$3,$4,$5)",vec![id.into(),app.id.into(),material.into(),json!(key.public_jwk()).into(),at.into()]).await?;
    Ok(())
}
async fn representation<C: ConnectionTrait>(db: &C, app: &Application) -> Result<Value, ApiError> {
    let mut value =
        json!({"uuid":app.id,"name":app.name,"revision":app.revision,"config":app.config});
    let rows=sql::all(db,"SELECT id,activate_at,signing_revoked,encryption_revoked,public_jwk->>'alg' AS algorithm FROM oauth_key WHERE client_id=$1 ORDER BY activate_at DESC LIMIT 128",vec![app.id.into()]).await?;
    let mut current = false;
    let mut keys = Vec::new();
    for row in rows {
        let id: Uuid = row.try_get("", "id")?;
        let at: DateTime<Utc> = row.try_get("", "activate_at")?;
        let sig: bool = row.try_get("", "signing_revoked")?;
        let enc: bool = row.try_get("", "encryption_revoked")?;
        let status = if at > Utc::now() {
            "scheduled"
        } else if !current && !sig && !enc {
            current = true;
            "valid"
        } else {
            "retained"
        };
        keys.push(json!({"id":format!("{id}:sig"),"algorithm":row.try_get::<String>("","algorithm")?,"activate_at":at,"status":if sig {"revoked"}else{status}}));
        keys.push(json!({"id":format!("{id}:enc"),"algorithm":"dir+A256GCM","activate_at":at,"status":if enc {"revoked"}else{status}}));
    }
    value["keys"] = json!(keys);
    Ok(value)
}
async fn admin<C: ConnectionTrait>(actor: &Operator, db: &C, write: bool) -> Result<(), ApiError> {
    let access = actor.access(db).await?;
    if write {
        access.write("idm_oauth2_admins")
    } else if access.has("idm_oauth2_admins") {
        Ok(())
    } else {
        Err(ApiError::Forbidden)
    }
}
async fn audit<C: ConnectionTrait>(
    db: &C,
    actor: &Operator,
    id: Uuid,
    action: &str,
    revision: i64,
) -> Result<(), ApiError> {
    sql::exec(
        db,
        "INSERT INTO directory_audit(id,entry_id,actor,action,revision) VALUES($1,$2,$3,$4,$5)",
        vec![
            Uuid::new_v4().into(),
            id.into(),
            actor.access(db).await?.actor().into(),
            action.into(),
            revision.into(),
        ],
    )
    .await?;
    Ok(())
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Create {
    name: String,
    config: Config,
}
async fn create(
    actor: Operator,
    state: web::Data<AppState>,
    input: web::Json<Create>,
) -> Result<HttpResponse, ApiError> {
    // Reuse directory name syntax without accepting arbitrary issuer path segments.
    let name = &input.name;
    if name.is_empty()
        || name.len() > 64
        || !name.as_bytes()[0].is_ascii_lowercase()
        || !name
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"_.-".contains(&c))
    {
        return Err(ApiError::Invalid("invalid client name"));
    }
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    admin(&actor, &tx, true).await?;
    validate(&tx, &input.config).await?;
    let id = Uuid::new_v4();
    let raw = if input.config.public {
        None
    } else {
        Some(security::token()?)
    };
    let secret = raw
        .as_ref()
        .map(|s| state.secrets.seal(&format!("oauth-secret:{id}"), s))
        .transpose()?;
    sql::exec(
        &tx,
        "INSERT INTO oauth_client(id,name,config,secret) VALUES($1,$2,$3,$4)",
        vec![
            id.into(),
            name.clone().into(),
            json!(input.config).into(),
            secret.into(),
        ],
    )
    .await?;
    let app = application(&tx, &state, name).await?;
    new_key(&tx, &state, &app, Utc::now()).await?;
    audit(&tx, &actor, id, "create", 1).await?;
    let result = representation(&tx, &app).await?;
    tx.commit().await?;
    Ok(HttpResponse::Created().json(result))
}
async fn list(actor: Operator, state: web::Data<AppState>) -> Result<HttpResponse, ApiError> {
    admin(&actor, &state.db, false).await?;
    let rows=sql::all(&state.db,"SELECT id,name,config,revision FROM oauth_client WHERE deleted_at IS NULL ORDER BY name LIMIT 1025",vec![]).await?;
    if rows.len() > 1024 {
        return Err(ApiError::Invalid("application listing exceeds limit"));
    }
    let mut result = Vec::new();
    for row in rows {
        result.push(json!({"uuid":row.try_get::<Uuid>("","id")?,"name":row.try_get::<String>("","name")?,"config":row.try_get::<Value>("","config")?,"revision":row.try_get::<i64>("","revision")?}));
    }
    Ok(HttpResponse::Ok().json(result))
}
async fn get(
    actor: Operator,
    state: web::Data<AppState>,
    name: web::Path<String>,
) -> Result<HttpResponse, ApiError> {
    admin(&actor, &state.db, false).await?;
    let app = application(&state.db, &state, &name).await?;
    Ok(HttpResponse::Ok().json(representation(&state.db, &app).await?))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Update {
    revision: i64,
    config: Config,
}
async fn update(
    actor: Operator,
    state: web::Data<AppState>,
    name: web::Path<String>,
    input: web::Json<Update>,
) -> Result<HttpResponse, ApiError> {
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    admin(&actor, &tx, true).await?;
    let app = application(&tx, &state, &name).await?;
    if app.revision != input.revision {
        return Err(ApiError::Conflict);
    }
    if app.config.public != input.config.public {
        return Err(ApiError::Invalid("client type is immutable"));
    }
    validate(&tx, &input.config).await?;
    sql::exec(
        &tx,
        "UPDATE oauth_client SET config=$2,revision=revision+1 WHERE id=$1",
        vec![app.id.into(), json!(input.config).into()],
    )
    .await?;
    let updated = application(&tx, &state, &name).await?;
    if app.config.legacy_crypto != updated.config.legacy_crypto {
        new_key(&tx, &state, &updated, Utc::now()).await?;
    }
    audit(&tx, &actor, app.id, "update", updated.revision).await?;
    let result = representation(&tx, &updated).await?;
    tx.commit().await?;
    Ok(HttpResponse::Ok().json(result))
}
#[derive(Deserialize)]
struct Revision {
    revision: i64,
}
async fn delete(
    actor: Operator,
    state: web::Data<AppState>,
    name: web::Path<String>,
    query: web::Query<Revision>,
) -> Result<HttpResponse, ApiError> {
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    admin(&actor, &tx, true).await?;
    let app = application(&tx, &state, &name).await?;
    if app.revision != query.revision {
        return Err(ApiError::Conflict);
    }
    sql::exec(
        &tx,
        "UPDATE oauth_client SET deleted_at=now(),revision=revision+1 WHERE id=$1",
        vec![app.id.into()],
    )
    .await?;
    audit(&tx, &actor, app.id, "delete", app.revision + 1).await?;
    tx.commit().await?;
    Ok(HttpResponse::NoContent().finish())
}
async fn secret(
    actor: Operator,
    state: web::Data<AppState>,
    name: web::Path<String>,
) -> Result<HttpResponse, ApiError> {
    admin(&actor, &state.db, true).await?;
    let app = application(&state.db, &state, &name).await?;
    Ok(HttpResponse::Ok().json(json!({"secret":app.secret})))
}
async fn reset_secret(
    actor: Operator,
    state: web::Data<AppState>,
    name: web::Path<String>,
) -> Result<HttpResponse, ApiError> {
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    admin(&actor, &tx, true).await?;
    let app = application(&tx, &state, &name).await?;
    if app.config.public {
        return Err(ApiError::Invalid("public clients have no secret"));
    }
    let raw = security::token()?;
    sql::exec(
        &tx,
        "UPDATE oauth_client SET secret=$2,revision=revision+1 WHERE id=$1",
        vec![
            app.id.into(),
            state
                .secrets
                .seal(&format!("oauth-secret:{}", app.id), &raw)?
                .into(),
        ],
    )
    .await?;
    audit(&tx, &actor, app.id, "reset_secret", app.revision + 1).await?;
    tx.commit().await?;
    Ok(HttpResponse::Ok().json(json!({"secret":raw})))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rotate {
    activate_at: Option<DateTime<Utc>>,
}
async fn rotate(
    actor: Operator,
    state: web::Data<AppState>,
    name: web::Path<String>,
    input: web::Json<Rotate>,
) -> Result<HttpResponse, ApiError> {
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    admin(&actor, &tx, true).await?;
    let app = application(&tx, &state, &name).await?;
    new_key(
        &tx,
        &state,
        &app,
        input.activate_at.unwrap_or_else(Utc::now),
    )
    .await?;
    audit(&tx, &actor, app.id, "rotate_keys", app.revision).await?;
    let result = representation(&tx, &app).await?;
    tx.commit().await?;
    Ok(HttpResponse::Ok().json(result))
}
async fn revoke_key(
    actor: Operator,
    state: web::Data<AppState>,
    path: web::Path<(String, String)>,
) -> Result<HttpResponse, ApiError> {
    let (name, key) = path.into_inner();
    let (id, kind) = key
        .split_once(':')
        .ok_or(ApiError::Invalid("invalid key ID"))?;
    let id = Uuid::parse_str(id).map_err(|_| ApiError::Invalid("invalid key ID"))?;
    let statement = match kind {
        "sig" => "UPDATE oauth_key SET signing_revoked=true WHERE id=$1 AND client_id=$2",
        "enc" => "UPDATE oauth_key SET encryption_revoked=true WHERE id=$1 AND client_id=$2",
        _ => return Err(ApiError::Invalid("invalid key type")),
    };
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    admin(&actor, &tx, true).await?;
    let app = application(&tx, &state, &name).await?;
    if sql::exec(&tx, statement, vec![id.into(), app.id.into()])
        .await?
        .rows_affected()
        == 0
    {
        return Err(ApiError::NotFound);
    }
    audit(&tx, &actor, app.id, "revoke_key", app.revision).await?;
    tx.commit().await?;
    Ok(HttpResponse::NoContent().finish())
}

/// Client snapshots are created while holding the same graph lock as registration changes.
struct Snapshot(Client);
#[async_trait::async_trait]
impl ClientStore for Snapshot {
    async fn get(&self, id: &str) -> Option<Client> {
        (self.0.client_id == id).then(|| self.0.clone())
    }
    async fn put(&self, _: Client) {} // Dynamic registration is deliberately not exposed.
}
/// Read-only providers fail closed if accidentally used to consume a token.
/// The token boundary installs a replay store sharing its issuance transaction.
struct Replay;
#[async_trait::async_trait]
impl TokenUseStore for Replay {
    async fn consume(&self, _: &str, _: u64) -> Result<bool, String> {
        Err("token issuance requires a directory transaction".into())
    }
}
/// Build with the current signing/sealing key and retained decryption-only keys.
async fn provider<C: ConnectionTrait>(
    db: &C,
    state: &AppState,
    app: &Application,
) -> Result<(Provider, Uuid), ApiError> {
    let rows=sql::all(db,"SELECT * FROM oauth_key WHERE client_id=$1 AND activate_at<=now() ORDER BY activate_at DESC LIMIT 128",vec![app.id.into()]).await?;
    // A revoked newest key does not silently reactivate an older signing key.
    let current = rows.first().ok_or(ApiError::Unavailable)?;
    if current.try_get::<bool>("", "signing_revoked")?
        || current.try_get::<bool>("", "encryption_revoked")?
    {
        return Err(ApiError::Unavailable);
    }
    let id: Uuid = current.try_get("", "id")?;
    let material: KeyMaterial = state.secrets.open(
        &format!("oauth-key:{id}"),
        &current.try_get::<String>("", "material")?,
    )?;
    let signing = grindvakt::signing_key_from_jwk_json(&material.jwk.to_string(), None, None)
        .map_err(|_| ApiError::Unavailable)?;
    let mut previous = Vec::new();
    for row in rows.iter().skip(1) {
        if !row.try_get::<bool>("", "encryption_revoked")? {
            let key: Uuid = row.try_get("", "id")?;
            let old: KeyMaterial = state.secrets.open(
                &format!("oauth-key:{key}"),
                &row.try_get::<String>("", "material")?,
            )?;
            previous.push(old.secret);
        }
    }
    let codec = TokenCodec::new(&material.secret).with_previous_secrets(&previous);
    let scopes: BTreeSet<_> = app
        .config
        .scope_map
        .values()
        .chain(app.config.supplemental_scope_map.values())
        .flatten()
        .cloned()
        .collect();
    let client = Client {
        client_id: app.name.clone(),
        client_secret: app.secret.clone(),
        redirect_uris: app.config.redirect_uris.clone(),
        response_types: vec!["code".into()],
        grant_types: vec!["authorization_code".into(), "refresh_token".into()],
        token_endpoint_auth_method: if app.config.public {
            "none"
        } else {
            "client_secret_basic"
        }
        .into(),
        jwks: None,
        scope: Some(scopes.iter().cloned().collect::<Vec<_>>().join(" ")),
        subject_type: "public".into(),
        client_name: Some(app.config.display_name.clone()),
        response_policy: Default::default(),
    };
    let issuer = format!("{}/oauth2/openid/{}", state.origin, app.name);
    let mut metadata = ProviderMetadata::new(&issuer, &issuer);
    metadata.authorization_endpoint = format!("{}/ui/oauth2", state.origin);
    metadata.token_endpoint = format!("{}/oauth2/token", state.origin);
    metadata.jwks_uri = format!("{issuer}/public_key.jwk");
    metadata.scopes_supported = scopes.into_iter().collect();
    metadata.extra.insert(
        "introspection_endpoint".into(),
        json!(format!("{}/oauth2/token/introspect", state.origin)),
    );
    metadata.extra.insert(
        "revocation_endpoint".into(),
        json!(format!("{}/oauth2/token/revoke", state.origin)),
    );
    let mut provider = Provider::new(
        metadata,
        signing,
        Arc::new(Snapshot(client)),
        codec,
        TokenLifetimes {
            code_ttl: 300,
            access_token_ttl: 300,
            id_token_ttl: 300,
            refresh_token_ttl: app.config.refresh_expiry,
        },
        Arc::new(Replay),
    )
    .map_err(|_| ApiError::Unavailable)?
    .with_authorization_response_iss();
    provider.metadata.response_types_supported = vec!["code".into()];
    provider.metadata.response_modes_supported = vec!["query".into()];
    provider.metadata.grant_types_supported = vec![
        "authorization_code".into(),
        "refresh_token".into(),
        "urn:ietf:params:oauth:grant-type:token-exchange".into(),
    ];
    if !app.config.public && app.service_hash.is_some() {
        provider
            .metadata
            .grant_types_supported
            .push("client_credentials".into());
    }
    if app.config.device_flow {
        provider
            .metadata
            .grant_types_supported
            .push(protocol::device::GRANT.into());
        provider.metadata.extra.insert(
            "device_authorization_endpoint".into(),
            json!(format!("{}/oauth2/device_authorization", state.origin)),
        );
    }
    provider.metadata.token_endpoint_auth_methods_supported = vec![
        if app.config.public {
            "none"
        } else {
            "client_secret_basic"
        }
        .into(),
    ];
    Ok((provider, id))
}

/// The same group predicate drives launch listings and actual authorization.
async fn allowed<C: ConnectionTrait>(
    db: &C,
    actor: &Operator,
    app: &Application,
) -> Result<
    (
        crate::auth::Access,
        BTreeSet<Uuid>,
        BTreeSet<String>,
        BTreeSet<String>,
    ),
    ApiError,
> {
    let access = actor.access(db).await?;
    let subject = access.person.ok_or(ApiError::Forbidden)?;
    let groups: BTreeSet<_> = groups::memberships(db, subject)
        .await?
        .into_iter()
        .filter(|g| access.roles.contains(&g.name))
        .map(|g| g.uuid)
        .collect();
    let granted = app
        .config
        .scope_map
        .iter()
        .filter(|(g, _)| groups.contains(g))
        .flat_map(|(_, s)| s.iter().cloned())
        .collect();
    let supplemental = app
        .config
        .supplemental_scope_map
        .iter()
        .filter(|(g, _)| groups.contains(g))
        .flat_map(|(_, s)| s.iter().cloned())
        .collect();
    Ok((access, groups, granted, supplemental))
}
async fn applications(
    actor: Operator,
    state: web::Data<AppState>,
) -> Result<HttpResponse, ApiError> {
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let rows = sql::all(
        &tx,
        "SELECT name FROM oauth_client WHERE deleted_at IS NULL ORDER BY name LIMIT 1024",
        vec![],
    )
    .await?;
    let mut items = Vec::new();
    for row in rows {
        let app = application(&tx, &state, &row.try_get::<String>("", "name")?).await?;
        let (_, _, scopes, _) = allowed(&tx, &actor, &app).await?;
        if scopes.contains("openid") && app.config.landing_url.is_some() {
            items.push(json!({"name":app.name,"display_name":app.config.display_name,"url":app.config.landing_url}));
        }
    }
    tx.commit().await?;
    Ok(HttpResponse::Ok().json(items))
}

/// Inspect the bound identity without disclosing the source bearer or its digest.
async fn service_binding(
    actor: Operator,
    state: web::Data<AppState>,
    name: web::Path<String>,
) -> Result<HttpResponse, ApiError> {
    admin(&actor, &state.db, false).await?;
    let app = application(&state.db, &state, &name).await?;
    let row = sql::one(
        &state.db,
        "SELECT id,service_id FROM service_token WHERE token_hash=$1",
        vec![app.service_hash.into()],
    )
    .await?;
    Ok(HttpResponse::Ok().json(match row {Some(row)=>json!({"service_account":row.try_get::<Uuid>("","service_id")?,"token_id":row.try_get::<Uuid>("","id")?}),None=>json!({"service_account":null,"token_id":null})}))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ServiceBinding {
    service_token: String,
}
/// Mapping requires both OAuth administration and proof of a live service credential.
async fn bind_service(
    actor: Operator,
    state: web::Data<AppState>,
    name: web::Path<String>,
    input: web::Json<ServiceBinding>,
) -> Result<HttpResponse, ApiError> {
    if input.service_token.len() > 256
        || !input
            .service_token
            .strip_prefix("svc_")
            .is_some_and(|s| state.secrets.verify_session(s))
    {
        return Err(ApiError::Invalid("valid service API token required"));
    }
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    admin(&actor, &tx, true).await?;
    let app = application(&tx, &state, &name).await?;
    if app.config.public {
        return Err(ApiError::Invalid(
            "client credentials require a confidential client",
        ));
    }
    let hash = security::token_hash(&input.service_token);
    Operator::Service(hash.clone()).access(&tx).await?;
    sql::exec(
        &tx,
        "UPDATE oauth_client SET service_hash=$2,revision=revision+1 WHERE id=$1",
        vec![app.id.into(), hash.into()],
    )
    .await?;
    sql::exec(&tx,"UPDATE oauth_grant SET revoked=true WHERE client_id=$1 AND client_credentials AND NOT revoked",vec![app.id.into()]).await?;
    audit(&tx, &actor, app.id, "service_binding", app.revision + 1).await?;
    tx.commit().await?;
    Ok(HttpResponse::NoContent().finish())
}
/// Detaching the service retires grants that require this mapping.
async fn unbind_service(
    actor: Operator,
    state: web::Data<AppState>,
    name: web::Path<String>,
) -> Result<HttpResponse, ApiError> {
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    admin(&actor, &tx, true).await?;
    let app = application(&tx, &state, &name).await?;
    sql::exec(
        &tx,
        "UPDATE oauth_client SET service_hash=NULL,revision=revision+1 WHERE id=$1",
        vec![app.id.into()],
    )
    .await?;
    sql::exec(&tx,"UPDATE oauth_grant SET revoked=true WHERE client_id=$1 AND client_credentials AND NOT revoked",vec![app.id.into()]).await?;
    audit(&tx, &actor, app.id, "service_unbinding", app.revision + 1).await?;
    tx.commit().await?;
    Ok(HttpResponse::NoContent().finish())
}

/// Reconcile public registration attributes from a trusted local assertion file.
/// Credentials and signing material are always generated internally, never asserted.
pub(crate) async fn assert_entry(
    tx: &sea_orm::DatabaseTransaction,
    state: &AppState,
    id: Uuid,
    attributes: &BTreeMap<String, Value>,
) -> Result<(), ApiError> {
    if attributes
        .keys()
        .any(|key| !["name", "config"].contains(&key.as_str()))
    {
        return Err(ApiError::Invalid("unsupported OAuth assertion attribute"));
    }
    let existing = sql::one(
        tx,
        "SELECT name,config,deleted_at FROM oauth_client WHERE id=$1",
        vec![id.into()],
    )
    .await?;
    if existing.as_ref().is_some_and(|r| {
        r.try_get::<Option<DateTime<Utc>>>("", "deleted_at")
            .is_ok_and(|v| v.is_some())
    }) {
        return Err(ApiError::Conflict);
    }
    let old_name = existing
        .as_ref()
        .map(|r| r.try_get::<String>("", "name"))
        .transpose()?;
    let name = attributes
        .get("name")
        .map(|v| {
            v.as_str()
                .ok_or(ApiError::Invalid("OAuth client name must be text"))
        })
        .transpose()?
        .or(old_name.as_deref())
        .ok_or(ApiError::Invalid("OAuth client name required"))?;
    if name.is_empty()
        || name.len() > 64
        || !name.as_bytes()[0].is_ascii_lowercase()
        || !name
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"_.-".contains(&c))
        || old_name.as_ref().is_some_and(|old| old != name)
    {
        return Err(ApiError::Invalid("invalid or changed OAuth client name"));
    }
    let old_config = existing
        .as_ref()
        .map(|r| r.try_get::<Value>("", "config"))
        .transpose()?;
    let mut value = old_config.clone().unwrap_or_else(|| json!({}));
    if let Some(config) = attributes.get("config") {
        for (key, attribute) in config
            .as_object()
            .ok_or(ApiError::Invalid("OAuth config must be an object"))?
        {
            if ![
                "display_name",
                "landing_url",
                "public",
                "redirect_uris",
                "scope_map",
                "supplemental_scope_map",
                "claim_map",
                "consent_required",
                "pkce_required",
                "localhost_redirects",
                "short_username",
                "device_flow",
                "legacy_crypto",
                "refresh_expiry",
            ]
            .contains(&key.as_str())
            {
                return Err(ApiError::Invalid(
                    "unsupported OAuth configuration attribute",
                ));
            }
            if attribute.is_null() && key != "landing_url" {
                value
                    .as_object_mut()
                    .ok_or(ApiError::Unavailable)?
                    .remove(key);
            } else {
                value[key] = attribute.clone();
            }
        }
    }
    // Resolve group names in both scope maps and custom claim maps, then use the
    // same validation as the administrative API before generating any key material.
    for key in ["scope_map", "supplemental_scope_map"] {
        if let Some(mapping) = value.get_mut(key) {
            resolve_asserted_groups(tx, mapping).await?;
        }
    }
    if let Some(mapping) = value.get_mut("claim_map") {
        for claim in mapping
            .as_object_mut()
            .ok_or(ApiError::Invalid("invalid claim map"))?
            .values_mut()
        {
            if let Some(groups) = claim.get_mut("groups") {
                resolve_asserted_groups(tx, groups).await?;
            }
        }
    }
    let config: Config = serde_json::from_value(value)
        .map_err(|_| ApiError::Invalid("invalid or credential-bearing OAuth configuration"))?;
    if old_config
        .as_ref()
        .is_some_and(|old| old["public"] != config.public)
    {
        return Err(ApiError::Invalid("client type is immutable"));
    }
    validate(tx, &config).await?;
    if existing.is_some() {
        sql::exec(
            tx,
            "UPDATE oauth_client SET config=$2,revision=revision+1 WHERE id=$1",
            vec![id.into(), json!(config).into()],
        )
        .await?;
    } else {
        let secret = if config.public {
            None
        } else {
            Some(
                state
                    .secrets
                    .seal(&format!("oauth-secret:{id}"), &security::token()?)?,
            )
        };
        sql::exec(
            tx,
            "INSERT INTO oauth_client(id,name,config,secret) VALUES($1,$2,$3,$4)",
            vec![id.into(), name.into(), json!(config).into(), secret.into()],
        )
        .await?;
    }
    let app = application(tx, state, name).await?;
    if old_config.is_none()
        || old_config
            .as_ref()
            .is_some_and(|old| old["legacy_crypto"] != config.legacy_crypto)
    {
        new_key(tx, state, &app, Utc::now()).await?;
    }
    sql::exec(tx,"INSERT INTO directory_audit(id,entry_id,actor,action,revision) VALUES($1,$2,'declarative','oauth.assert',$3)",vec![Uuid::new_v4().into(),id.into(),app.revision.into()]).await?;
    Ok(())
}
/// Normalize map keys without allowing duplicate aliases for the same group.
async fn resolve_asserted_groups(
    tx: &sea_orm::DatabaseTransaction,
    value: &mut Value,
) -> Result<(), ApiError> {
    let mut mapping = serde_json::Map::new();
    for (reference, attributes) in value
        .as_object()
        .ok_or(ApiError::Invalid("group map must be an object"))?
    {
        let id = crate::declarative::resolve(tx, reference).await?;
        if mapping.insert(id.to_string(), attributes.clone()).is_some() {
            return Err(ApiError::Invalid("duplicate group reference"));
        }
    }
    *value = Value::Object(mapping);
    Ok(())
}
