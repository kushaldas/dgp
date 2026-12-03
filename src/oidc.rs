//! Directory-owned OIDC registrations, scope policy and per-client cryptography.
//!
//! The protocol engine is grindvakt, also used by Tunnelbana. DGP supplies live
//! authorization and PostgreSQL state; no authority is inferred from token claims.

mod admission;
mod protocol;
pub use protocol::configure as protocol_routes;

use crate::{api::AppState, auth::Operator, error::ApiError, groups, security, sql};
use chrono::{DateTime, Utc};
use grindvakt::{
    Client, ClientStore, Provider, ProviderMetadata, TokenCodec, TokenLifetimes, TokenUseStore,
    federation::{self, TrustAnchors},
    jose_rs::jwk::JwkSet,
};
use sea_orm::{ConnectionTrait, TransactionTrait};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    sync::{
        Arc, LazyLock,
        atomic::{AtomicI64, Ordering},
    },
    time::Duration,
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
    // Authorize cheaply, then decode outside the graph lock; both the
    // authorization and the application are re-checked under the lock.
    admin(&actor, &state.db, true).await?;
    let image = crate::branding::Image::new(bytes.to_vec())?;
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    admin(&actor, &tx, true).await?;
    let app = application(&tx, &state, &name).await?;
    image.store(&tx, &format!("oauth:{}", app.id)).await?;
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
fn entity_configuration_lifetime() -> u64 {
    86400
}
fn federation_cache_ttl() -> u64 {
    3600
}
const REQUEST_OBJECT_MAX_AGE_LIMIT: u64 = 3600;
fn request_object_max_age() -> u64 {
    300
}

/// A pinned federation authority. Keys are public JWK objects, never local filenames.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TrustAnchorConfig {
    /// Exact HTTPS entity identifier of the pinned authority.
    entity_id: String,
    /// Pre-distributed public keys accepted for the authority.
    keys: Vec<Value>,
}

/// Optional OpenID Federation OP behavior for one isolated application issuer.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FederationConfig {
    /// Resolve unknown RP entity IDs through the pinned anchors. Explicit registration is default.
    #[serde(default)]
    automatic_registration: bool,
    /// Superior entity identifiers published in this OP's entity statement.
    #[serde(default)]
    authority_hints: Vec<String>,
    /// Authorities permitted to vouch for automatically registered RPs.
    #[serde(default)]
    trust_anchors: Vec<TrustAnchorConfig>,
    /// Lifetime of each freshly generated OP entity statement.
    #[serde(default = "entity_configuration_lifetime")]
    entity_configuration_lifetime: u64,
    /// Maximum local reuse of a trust-chain-resolved registration.
    #[serde(default = "federation_cache_ttl")]
    rp_cache_ttl: u64,
    /// Maximum age accepted for a signed authorization request object.
    #[serde(default = "request_object_max_age")]
    request_object_max_age: u64,
    /// Optional organization name published under `federation_entity`.
    #[serde(default)]
    organization_name: Option<String>,
    /// Optional HTTPS organization homepage published in the entity statement.
    #[serde(default)]
    organization_uri: Option<String>,
    /// Trust mark objects copied to the root of the signed entity statement.
    #[serde(default)]
    trust_marks: Vec<Value>,
    /// Optional bounded PEM roots for private federation test/deployment PKI.
    #[serde(default)]
    ca_pem: Option<String>,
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
    #[serde(default)]
    /// Enable OpenID Federation metadata while retaining explicit registration by default.
    federation: Option<FederationConfig>,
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
impl Application {
    fn issuer(&self, state: &AppState) -> String {
        format!("{}/oauth2/openid/{}", state.origin, self.name)
    }

    fn is_federation_op(&self) -> bool {
        self.config.federation.is_some()
    }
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

/// Load an application by its internal key when a protected flow already chose it.
async fn application_id<C: ConnectionTrait>(
    db: &C,
    state: &AppState,
    id: Uuid,
) -> Result<Application, ApiError> {
    let name = sql::one(
        db,
        "SELECT name FROM oauth_client WHERE id=$1 AND deleted_at IS NULL",
        vec![id.into()],
    )
    .await?
    .ok_or(ApiError::NotFound)?
    .try_get::<String>("", "name")?;
    application(db, state, &name).await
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
    if let Some(federation) = &config.federation {
        validate_federation(federation)?;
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

/// Bound every operator-controlled federation input before it reaches JOSE or HTTP code.
fn validate_federation(config: &FederationConfig) -> Result<(), ApiError> {
    let valid_entity = |value: &str| {
        url::Url::parse(value).is_ok_and(|url| {
            value.len() <= 2048
                && url.scheme() == "https"
                && url.host_str().is_some()
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none()
        })
    };
    if (config.automatic_registration && config.trust_anchors.is_empty())
        || config.trust_anchors.len() > 16
        || config.authority_hints.len() > 16
        || config
            .authority_hints
            .iter()
            .any(|value| !valid_entity(value))
        || !(60..=604800).contains(&config.entity_configuration_lifetime)
        || !(60..=86400).contains(&config.rp_cache_ttl)
        || !(30..=REQUEST_OBJECT_MAX_AGE_LIMIT).contains(&config.request_object_max_age)
        || config.trust_marks.len() > 32
        || config.ca_pem.as_ref().is_some_and(|pem| pem.len() > 65536)
        || config.organization_name.as_ref().is_some_and(|value| {
            value.is_empty() || value.len() > 256 || value.chars().any(char::is_control)
        })
        || config
            .organization_uri
            .as_ref()
            .is_some_and(|value| !valid_entity(value))
    {
        return Err(ApiError::Invalid("invalid OpenID Federation configuration"));
    }
    let mut ids = BTreeSet::new();
    for anchor in &config.trust_anchors {
        if !valid_entity(&anchor.entity_id)
            || !ids.insert(&anchor.entity_id)
            || anchor.keys.is_empty()
            || anchor.keys.len() > 16
            || anchor.keys.iter().any(|key| {
                serde_json::from_value::<grindvakt::jose_rs::jwk::Jwk>(key.clone()).map_or(
                    true,
                    |key| {
                        key.kty == "oct"
                            || key.d.is_some()
                            || key.p.is_some()
                            || key.q.is_some()
                            || key.dp.is_some()
                            || key.dq.is_some()
                            || key.qi.is_some()
                            || key.k.is_some()
                            || key.priv_.is_some()
                    },
                )
            })
        {
            return Err(ApiError::Invalid("invalid OpenID Federation trust anchor"));
        }
    }
    crate::outbound::client_with_ca_pem(config.ca_pem.as_deref().map(str::as_bytes))
        .map_err(|_| ApiError::Invalid("invalid OpenID Federation CA trust"))?;
    Ok(())
}

/// Encrypt the private JWK and sealing secret together, retaining only public metadata.
#[derive(Serialize, Deserialize)]
struct KeyMaterial {
    jwk: Value,
    secret: String,
}

/// Return the only signing algorithm that newly issued tokens may use.
fn signing_algorithm(config: &Config) -> &'static str {
    if config.legacy_crypto {
        "RS256"
    } else {
        "ES256"
    }
}

/// Refuse a selected signer whose stored representations disagree with policy.
fn validate_signing_material(
    config: &Config,
    public_jwk: &Value,
    material: &KeyMaterial,
) -> Result<(), ApiError> {
    let expected = signing_algorithm(config);
    if public_jwk.get("alg").and_then(Value::as_str) != Some(expected)
        || material.jwk.get("alg").and_then(Value::as_str) != Some(expected)
    {
        return Err(ApiError::Unavailable);
    }
    Ok(())
}

/// Cancel future rotations that would violate an updated signing configuration.
async fn cancel_incompatible_scheduled_keys<C: ConnectionTrait>(
    db: &C,
    app: &Application,
) -> Result<(), ApiError> {
    sql::exec(
        db,
        "DELETE FROM oauth_key WHERE client_id=$1 AND activate_at>now() AND public_jwk->>'alg'<>$2",
        vec![
            app.id.into(),
            signing_algorithm(&app.config).to_owned().into(),
        ],
    )
    .await?;
    Ok(())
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
    jwk.alg = Some(signing_algorithm(&app.config).into());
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
    // Cached RP metadata is authorized by both the trust chain and this exact
    // administrator-controlled template revision. Never carry it across edits.
    sql::exec(
        &tx,
        "DELETE FROM oauth_federation_client WHERE oauth_client_id=$1",
        vec![app.id.into()],
    )
    .await?;
    let updated = application(&tx, &state, &name).await?;
    if app.config.legacy_crypto != updated.config.legacy_crypto {
        cancel_incompatible_scheduled_keys(&tx, &updated).await?;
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

/// Convert already validated public anchor JSON into Grindvakt's key sets.
fn federation_anchors(config: &FederationConfig) -> Result<TrustAnchors, ApiError> {
    let mut anchors = TrustAnchors::new();
    for anchor in &config.trust_anchors {
        let keys = anchor
            .keys
            .iter()
            .map(|key| serde_json::from_value(key.clone()))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| ApiError::Unavailable)?;
        anchors.insert(anchor.entity_id.clone(), JwkSet { keys });
    }
    Ok(anchors)
}

/// Accept only bounded HTTPS RP endpoints without credentials or fragments.
fn federation_redirect(value: &str) -> bool {
    url::Url::parse(value).is_ok_and(|url| {
        value.len() <= 2048
            && url.scheme() == "https"
            && url.host_str().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none()
    })
}

/// Federation entity identifiers are endpoint bases, never query-bearing redirects.
fn federation_entity(value: &str) -> bool {
    federation_redirect(value) && url::Url::parse(value).is_ok_and(|url| url.query().is_none())
}

/// Read a string array without allowing non-string values to become registrations.
fn metadata_strings(metadata: &Value, name: &str) -> Option<Vec<String>> {
    metadata
        .get(name)?
        .as_array()?
        .iter()
        .map(|value| value.as_str().map(str::to_owned))
        .collect()
}

/// Refuse policies that the plaintext UserInfo endpoint cannot honor.
fn validate_federation_response_policy(
    policy: &grindvakt::client::ResponsePolicy,
) -> Result<(), ApiError> {
    if policy.userinfo_encrypted_response_alg.is_some()
        || policy.userinfo_encrypted_response_enc.is_some()
    {
        return Err(ApiError::Invalid("UserInfo encryption is not supported"));
    }
    Ok(())
}

/// Check raw signing requirements that Grindvakt's ResponsePolicy does not retain.
fn validate_federation_signing_policy(metadata: &Value, app: &Application) -> Result<(), ApiError> {
    if metadata
        .get("id_token_signed_response_alg")
        .is_some_and(|value| value.as_str() != Some(signing_algorithm(&app.config)))
    {
        return Err(ApiError::Invalid("unsupported ID token signing algorithm"));
    }
    if metadata.get("userinfo_signed_response_alg").is_some() {
        return Err(ApiError::Invalid("signed UserInfo is not supported"));
    }
    Ok(())
}

/// Revalidate retained policy requirements on every cached registration read.
fn decode_federation_client(value: Value, app: &Application) -> Result<Client, ApiError> {
    validate_federation_signing_policy(&value, app)?;
    let client: Client = serde_json::from_value(value).map_err(|_| ApiError::Unavailable)?;
    validate_federation_response_policy(&client.response_policy)?;
    Ok(client)
}

/// Admission bounds for trust-chain resolution, which happens before any client
/// authentication and fans out to remote trust anchors and RP endpoints.
struct FederationAdmission {
    /// Uncached resolutions per peer (IPv6 by /64) per minute.
    peers: admission::Window,
    /// Uncached resolutions per process per minute, protecting the anchors too.
    global: admission::Window,
    /// Recently failed (template, revision, entity) resolutions.
    failures: admission::Expiring,
    /// Resolutions in flight; callers over the cap are refused, not queued.
    active: admission::Gate,
}
const FEDERATION_PEER_LIMIT: u32 = 120;
const FEDERATION_GLOBAL_LIMIT: u32 = 600;
const FEDERATION_CONCURRENCY: usize = 8;
const FEDERATION_NEGATIVE_TTL: Duration = Duration::from_secs(60);
/// Wall-clock cap on all remote fetches for one resolution.
const FEDERATION_DEADLINE: Duration = Duration::from_secs(20);
static FEDERATION: LazyLock<FederationAdmission> = LazyLock::new(|| FederationAdmission {
    peers: admission::Window::new(FEDERATION_PEER_LIMIT, Duration::from_secs(60), 65536),
    global: admission::Window::new(FEDERATION_GLOBAL_LIMIT, Duration::from_secs(60), 1),
    failures: admission::Expiring::new(FEDERATION_NEGATIVE_TTL, 65536),
    active: admission::Gate::new(FEDERATION_CONCURRENCY),
});

impl FederationAdmission {
    /// Apply the negative cache, rate limits and concurrency cap, then run `resolve`
    /// under the total deadline. Only resolution failures are remembered.
    async fn run<T>(
        &self,
        failure_key: &str,
        peer: Option<IpAddr>,
        resolve: impl Future<Output = Result<T, ApiError>>,
    ) -> Result<T, ApiError> {
        if self.failures.contains(failure_key) {
            return Err(ApiError::Invalid("federation client could not be resolved"));
        }
        if !self.peers.admit(&admission::peer_key(peer)) || !self.global.admit("global") {
            return Err(ApiError::RateLimited);
        }
        let _permit = self.active.try_acquire().ok_or(ApiError::RateLimited)?;
        let result = tokio::time::timeout(FEDERATION_DEADLINE, resolve)
            .await
            .unwrap_or(Err(ApiError::Invalid(
                "federation client resolution timed out",
            )));
        if matches!(result, Err(ApiError::Invalid(_))) {
            self.failures.insert(failure_key);
        }
        result
    }
}

/// Resolve one RP only through pinned anchors, then cache no longer than signed trust permits.
async fn resolve_federation_client(
    state: &AppState,
    app: &Application,
    entity_id: &str,
    peer: Option<IpAddr>,
) -> Result<Client, ApiError> {
    let config = app.config.federation.as_ref().ok_or(ApiError::NotFound)?;
    if !config.automatic_registration {
        return Err(ApiError::NotFound);
    }
    if entity_id.len() > 2048 || !federation_entity(entity_id) {
        return Err(ApiError::Invalid("invalid federation client entity ID"));
    }
    if let Some(row) = sql::one(
        &state.db,
        "SELECT client FROM oauth_federation_client WHERE oauth_client_id=$1 AND entity_id=$2 AND template_revision=$3 AND expires_at>clock_timestamp()",
        vec![app.id.into(), entity_id.into(), app.revision.into()],
    )
    .await?
    {
        return decode_federation_client(row.try_get("", "client")?, app);
    }

    let failure_key = format!("{}:{}:{entity_id}", app.id, app.revision);
    let (client, snapshot, expiry) = FEDERATION
        .run(
            &failure_key,
            peer,
            fetch_federation_client(app, config, entity_id),
        )
        .await?;
    sql::exec(
        &state.db,
        "INSERT INTO oauth_federation_client(oauth_client_id,entity_id,client,template_revision,expires_at) VALUES($1,$2,$3,$4,to_timestamp($5)) ON CONFLICT(oauth_client_id,entity_id) DO UPDATE SET client=EXCLUDED.client,template_revision=EXCLUDED.template_revision,expires_at=EXCLUDED.expires_at",
        vec![app.id.into(), entity_id.into(), snapshot.into(), app.revision.into(), (expiry as i64).into()],
    )
    .await?;
    Ok(client)
}

/// Perform the remote part of a resolution: trust chain, keys and sector document.
/// Returns the client, its cache snapshot and the cache expiry.
async fn fetch_federation_client(
    app: &Application,
    config: &FederationConfig,
    entity_id: &str,
) -> Result<(Client, Value, u64), ApiError> {
    let http = crate::outbound::client_with_ca_pem(config.ca_pem.as_deref().map(str::as_bytes))
        .map_err(|_| ApiError::Unavailable)?;
    let resolved =
        federation::resolve_via_trust_anchors(&http, entity_id, &federation_anchors(config)?)
            .await
            .map_err(|_| ApiError::Invalid("federation client could not be resolved"))?;
    let metadata = resolved
        .metadata
        .get("openid_relying_party")
        .ok_or(ApiError::Invalid(
            "resolved entity is not an OpenID relying party",
        ))?;
    let redirects = metadata_strings(metadata, "redirect_uris").unwrap_or_default();
    let automatic = metadata_strings(metadata, "client_registration_types")
        .is_some_and(|values| values.iter().any(|value| value == "automatic"));
    if !automatic
        || redirects.is_empty()
        || redirects.len() > 32
        || redirects.iter().any(|value| !federation_redirect(value))
        || ["response_types", "grant_types"]
            .iter()
            .any(|name| metadata.get(*name).is_some() && metadata_strings(metadata, name).is_none())
        || metadata
            .get("token_endpoint_auth_method")
            .and_then(Value::as_str)
            != Some(grindvakt::client::AUTH_PRIVATE_KEY_JWT)
        || metadata_strings(metadata, "response_types")
            .is_some_and(|values| !values.iter().any(|value| value == "code"))
        || metadata_strings(metadata, "grant_types")
            .is_some_and(|values| !values.iter().any(|value| value == "authorization_code"))
    {
        return Err(ApiError::Invalid("incompatible federation client metadata"));
    }
    let subject_type = metadata
        .get("subject_type")
        .and_then(Value::as_str)
        .unwrap_or("public");
    if !matches!(subject_type, "public" | "pairwise") {
        return Err(ApiError::Invalid("unsupported federation subject type"));
    }
    let jwks = federation::entity_metadata_jwks(&http, metadata, entity_id, &resolved.subject_jwks)
        .await
        .map_err(|_| ApiError::Invalid("federation client keys could not be resolved"))?;
    if jwks.keys.is_empty() || jwks.keys.len() > 32 {
        return Err(ApiError::Invalid("invalid federation client keys"));
    }
    let allowed: BTreeSet<_> = app
        .config
        .scope_map
        .values()
        .chain(app.config.supplemental_scope_map.values())
        .flatten()
        .cloned()
        .collect();
    let registered = metadata
        .get("scope")
        .and_then(Value::as_str)
        .map(|scope| scope.split_whitespace().collect::<BTreeSet<_>>());
    let scopes = allowed
        .iter()
        .filter(|scope| {
            registered
                .as_ref()
                .is_none_or(|values| values.contains(scope.as_str()))
        })
        .cloned()
        .collect::<Vec<_>>()
        .join(" ");
    validate_federation_signing_policy(metadata, app)?;
    let response_policy: grindvakt::client::ResponsePolicy =
        serde_json::from_value(metadata.clone())
            .map_err(|_| ApiError::Invalid("invalid relying party response policy"))?;
    validate_federation_response_policy(&response_policy)?;
    if subject_type == "pairwise" {
        if let Some(sector_uri) = response_policy.sector_identifier_uri.as_deref() {
            if !federation_redirect(sector_uri) {
                return Err(ApiError::Invalid("invalid pairwise sector URI"));
            }
            let response = http
                .get(sector_uri)
                .await
                .map_err(|_| ApiError::Invalid("pairwise sector could not be fetched"))?;
            if response.status != 200 || response.body.len() > 65536 {
                return Err(ApiError::Invalid("invalid pairwise sector response"));
            }
            let registered: Vec<String> = serde_json::from_slice(&response.body)
                .map_err(|_| ApiError::Invalid("invalid pairwise sector response"))?;
            if redirects
                .iter()
                .any(|redirect| !registered.contains(redirect))
            {
                return Err(ApiError::Invalid(
                    "pairwise sector does not contain every redirect URI",
                ));
            }
        } else {
            let sectors: BTreeSet<_> = redirects
                .iter()
                .filter_map(|redirect| {
                    url::Url::parse(redirect)
                        .ok()
                        .and_then(|url| url.host_str().map(str::to_owned))
                })
                .collect();
            if sectors.len() != 1 {
                return Err(ApiError::Invalid(
                    "pairwise clients require one redirect sector",
                ));
            }
        }
    }
    let client = Client {
        client_id: entity_id.to_owned(),
        client_secret: None,
        redirect_uris: redirects,
        response_types: vec!["code".into()],
        // Never widen the grants authorized by the signed registration.
        grant_types: metadata_strings(metadata, "grant_types")
            .unwrap_or_else(|| vec!["authorization_code".into()])
            .into_iter()
            .filter(|grant| matches!(grant.as_str(), "authorization_code" | "refresh_token"))
            .collect(),
        token_endpoint_auth_method: grindvakt::client::AUTH_PRIVATE_KEY_JWT.into(),
        jwks: Some(jwks),
        scope: Some(scopes),
        subject_type: subject_type.into(),
        client_name: metadata
            .get("client_name")
            .and_then(Value::as_str)
            .filter(|value| value.len() <= 256 && !value.chars().any(char::is_control))
            .map(str::to_owned),
        response_policy,
    };
    let now = Utc::now().timestamp().max(0) as u64;
    let trust_expiry = resolved
        .exp
        .filter(|expiry| *expiry > now)
        .ok_or(ApiError::Invalid("federation trust has expired"))?;
    let expiry = now.saturating_add(config.rp_cache_ttl).min(trust_expiry);
    // Keep the supported raw requirement alongside the Client projection so
    // cache reads can enforce it too. Migration 0003 clears older lossy records.
    let mut snapshot = json!(client);
    if let Some(algorithm) = metadata.get("id_token_signed_response_alg") {
        snapshot["id_token_signed_response_alg"] = algorithm.clone();
    }
    Ok((client, snapshot, expiry))
}

/// Delete expired OAuth protocol rows in bounded batches and return how many went.
///
/// Every protocol read already treats these rows as absent: pending flows and
/// artifacts are filtered by `expires_at`, and a grant past its expiry can mint
/// nothing. An hour of slack keeps recent rows for diagnosis. Consumed refresh
/// tokens stay until their grant expires so replay detection still sees them.
/// No graph lock is needed.
pub(crate) async fn prune<C: ConnectionTrait>(db: &C) -> Result<u64, ApiError> {
    let mut removed = 0;
    for statement in [
        "DELETE FROM oauth_pending WHERE token_hash IN (SELECT token_hash FROM oauth_pending WHERE expires_at<clock_timestamp()-interval '1 hour' LIMIT 5000)",
        "DELETE FROM oauth_artifact WHERE token_hash IN (SELECT token_hash FROM oauth_artifact WHERE expires_at<clock_timestamp()-interval '1 hour' LIMIT 5000)",
        "DELETE FROM oauth_grant WHERE id IN (SELECT g.id FROM oauth_grant g WHERE g.expires_at<clock_timestamp()-interval '1 hour' AND NOT EXISTS(SELECT 1 FROM oauth_artifact a WHERE a.grant_id=g.id) LIMIT 5000)",
    ] {
        removed += sql::exec(db, statement, vec![]).await?.rows_affected();
    }
    Ok(removed)
}

/// Prune at most once a minute per process from the protocol hot paths.
///
/// This runs outside the graph lock in its own statements. A failure is logged
/// and never fails the protocol request that happened to trigger it.
async fn prune_expired(db: &sea_orm::DatabaseConnection) {
    static LAST: AtomicI64 = AtomicI64::new(0);
    let now = Utc::now().timestamp();
    let last = LAST.load(Ordering::Relaxed);
    if now - last < 60
        || LAST
            .compare_exchange(last, now, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
    {
        return;
    }
    if prune(db).await.is_err() {
        tracing::warn!(event = "oauth_prune_failed");
    }
}

/// Re-read a cached registration in the transaction consuming protected flow state.
async fn cached_federation_client<C: ConnectionTrait>(
    db: &C,
    app: &Application,
    entity_id: &str,
) -> Result<Client, ApiError> {
    let row = sql::one(
        db,
        "SELECT client FROM oauth_federation_client WHERE oauth_client_id=$1 AND entity_id=$2 AND template_revision=$3 AND expires_at>clock_timestamp()",
        vec![app.id.into(), entity_id.into(), app.revision.into()],
    )
    .await?
    .ok_or(ApiError::Unauthorized)?;
    decode_federation_client(row.try_get("", "client")?, app)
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
/// Project one administrator-managed registration into Grindvakt's client model.
fn registered_client(app: &Application) -> Client {
    let scopes: BTreeSet<_> = app
        .config
        .scope_map
        .values()
        .chain(app.config.supplemental_scope_map.values())
        .flatten()
        .cloned()
        .collect();
    Client {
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
        scope: Some(scopes.into_iter().collect::<Vec<_>>().join(" ")),
        subject_type: "public".into(),
        client_name: Some(app.config.display_name.clone()),
        response_policy: Default::default(),
    }
}

/// Build an ordinary manually registered client provider.
async fn provider<C: ConnectionTrait>(
    db: &C,
    state: &AppState,
    app: &Application,
) -> Result<(Provider, Uuid), ApiError> {
    provider_with_client(db, state, app, registered_client(app), false).await
}

/// Build the same isolated issuer with a trust-chain-resolved registration snapshot.
async fn federation_provider<C: ConnectionTrait>(
    db: &C,
    state: &AppState,
    app: &Application,
    client: Client,
) -> Result<(Provider, Uuid), ApiError> {
    provider_with_client(db, state, app, client, true).await
}

async fn provider_with_client<C: ConnectionTrait>(
    db: &C,
    state: &AppState,
    app: &Application,
    client: Client,
    federation: bool,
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
    validate_signing_material(
        &app.config,
        &current.try_get::<Value>("", "public_jwk")?,
        &material,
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
    let issuer = app.issuer(state);
    let mut metadata = ProviderMetadata::new(&issuer, &issuer);
    metadata.authorization_endpoint = if federation {
        format!("{}/ui/oauth2?op={}", state.origin, app.name)
    } else {
        format!("{}/ui/oauth2", state.origin)
    };
    metadata.token_endpoint = if federation {
        format!("{issuer}/token")
    } else {
        format!("{}/oauth2/token", state.origin)
    };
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
    if federation {
        provider = provider.with_caller_managed_pairwise_subjects();
        provider.metadata.request_parameter_supported = true;
        provider.metadata.extra.insert(
            "client_registration_types_supported".into(),
            json!(["automatic"]),
        );
    }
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
        if federation {
            grindvakt::client::AUTH_PRIVATE_KEY_JWT
        } else if app.config.public {
            "none"
        } else {
            "client_secret_basic"
        }
        .into(),
    ];
    Ok((provider, id))
}

/// Publish the OP leaf with the same active key and endpoints used for protocol issuance.
async fn entity_configuration<C: ConnectionTrait>(
    db: &C,
    state: &AppState,
    app: &Application,
) -> Result<String, ApiError> {
    let federation = app.config.federation.as_ref().ok_or(ApiError::NotFound)?;
    let rows = sql::all(
        db,
        "SELECT * FROM oauth_key WHERE client_id=$1 AND activate_at<=now() ORDER BY activate_at DESC LIMIT 128",
        vec![app.id.into()],
    )
    .await?;
    let current = rows.first().ok_or(ApiError::Unavailable)?;
    if current.try_get::<bool>("", "signing_revoked")? {
        return Err(ApiError::Unavailable);
    }
    let id: Uuid = current.try_get("", "id")?;
    let material: KeyMaterial = state.secrets.open(
        &format!("oauth-key:{id}"),
        &current.try_get::<String>("", "material")?,
    )?;
    validate_signing_material(
        &app.config,
        &current.try_get::<Value>("", "public_jwk")?,
        &material,
    )?;
    let signing = grindvakt::signing_key_from_jwk_json(&material.jwk.to_string(), None, None)
        .map_err(|_| ApiError::Unavailable)?;
    let keys = rows
        .iter()
        .filter_map(|row| {
            (!row.try_get::<bool>("", "signing_revoked").ok()?).then(|| {
                row.try_get::<Value>("", "public_jwk")
                    .ok()
                    .and_then(|value| serde_json::from_value(value).ok())
            })?
        })
        .collect();
    let public = JwkSet { keys };
    let (mut provider, _) = provider(db, state, app).await?;
    provider.metadata.authorization_endpoint =
        format!("{}/ui/oauth2?op={}", state.origin, app.name);
    provider.metadata.token_endpoint = format!("{}/token", app.issuer(state));
    if federation.automatic_registration {
        provider
            .metadata
            .token_endpoint_auth_methods_supported
            .push(grindvakt::client::AUTH_PRIVATE_KEY_JWT.into());
        // The global handlers only authenticate explicit registrations.
        provider.metadata.extra.remove("introspection_endpoint");
        provider.metadata.extra.remove("revocation_endpoint");
    }
    provider.metadata.subject_types_supported = if federation.automatic_registration {
        vec!["public".into(), "pairwise".into()]
    } else {
        vec!["public".into()]
    };
    provider.metadata.request_parameter_supported = federation.automatic_registration;
    let registration_types = if federation.automatic_registration {
        json!(["explicit", "automatic"])
    } else {
        json!(["explicit"])
    };
    provider.metadata.extra.insert(
        "client_registration_types_supported".into(),
        registration_types,
    );
    let mut metadata = json!({"openid_provider": provider.discovery_document()});
    if federation.organization_name.is_some() || federation.organization_uri.is_some() {
        metadata["federation_entity"] = json!({});
        if let Some(value) = &federation.organization_name {
            metadata["federation_entity"]["organization_name"] = value.clone().into();
        }
        if let Some(value) = &federation.organization_uri {
            metadata["federation_entity"]["homepage_uri"] = value.clone().into();
        }
    }
    federation::build_entity_configuration(
        &signing,
        &app.issuer(state),
        &public,
        &federation.authority_hints,
        metadata,
        &federation.trust_marks,
        federation.entity_configuration_lifetime,
    )
    .map_err(|_| ApiError::Unavailable)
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
                "federation",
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
        sql::exec(
            tx,
            "DELETE FROM oauth_federation_client WHERE oauth_client_id=$1",
            vec![id.into()],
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
        cancel_incompatible_scheduled_keys(tx, &app).await?;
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

#[cfg(test)]
mod tests {
    use super::*;

    fn public_jwk() -> Value {
        let mut key = grindvakt::jose_rs::jwk::generate_ec("P-256").unwrap();
        key.d = None;
        json!(key)
    }

    fn federation_admission(peer_limit: u32, concurrency: usize) -> FederationAdmission {
        FederationAdmission {
            peers: admission::Window::new(peer_limit, Duration::from_secs(60), 16),
            global: admission::Window::new(100, Duration::from_secs(60), 1),
            failures: admission::Expiring::new(Duration::from_secs(60), 16),
            active: admission::Gate::new(concurrency),
        }
    }

    #[tokio::test]
    async fn federation_resolution_caches_failures_and_limits_peers() {
        let admission = federation_admission(3, 8);
        let peer = Some("192.0.2.1".parse().unwrap());
        let other = Some("198.51.100.1".parse().unwrap());
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let resolve = || async {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        };
        let failed = admission
            .run("a", peer, async {
                Err::<(), _>(ApiError::Invalid("bad metadata"))
            })
            .await;
        assert!(matches!(failed, Err(ApiError::Invalid(_))));
        // A remembered failure answers without fetching or spending the budget.
        let cached = admission.run("a", peer, resolve()).await;
        assert!(matches!(cached, Err(ApiError::Invalid(_))));
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        // Local outages are not remembered as remote failures.
        let outage = admission
            .run("b", peer, async { Err::<(), _>(ApiError::Unavailable) })
            .await;
        assert!(matches!(outage, Err(ApiError::Unavailable)));
        assert!(admission.run("b", peer, resolve()).await.is_ok());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        // The peer has used its three uncached resolutions; another peer has not.
        assert!(matches!(
            admission.run("c", peer, resolve()).await,
            Err(ApiError::RateLimited)
        ));
        assert!(admission.run("c", other, resolve()).await.is_ok());
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn federation_resolution_refuses_over_concurrency_cap() {
        let admission = federation_admission(10, 1);
        let held = admission.active.try_acquire().unwrap();
        let refused = admission
            .run("a", None, async { Ok::<(), ApiError>(()) })
            .await;
        assert!(matches!(refused, Err(ApiError::RateLimited)));
        drop(held);
        assert!(
            admission
                .run("a", None, async { Ok::<(), ApiError>(()) })
                .await
                .is_ok()
        );
    }

    #[test]
    fn federation_defaults_to_explicit_registration() {
        let config: FederationConfig = serde_json::from_value(json!({})).unwrap();
        assert!(!config.automatic_registration);
        assert!(config.trust_anchors.is_empty());
        assert_eq!(config.entity_configuration_lifetime, 86400);
        assert_eq!(config.rp_cache_ttl, 3600);
        assert_eq!(config.request_object_max_age, 300);
        validate_federation(&config).unwrap();
    }

    #[test]
    fn automatic_registration_requires_a_valid_pinned_anchor() {
        let missing: FederationConfig =
            serde_json::from_value(json!({"automatic_registration":true})).unwrap();
        assert!(validate_federation(&missing).is_err());

        let valid: FederationConfig = serde_json::from_value(json!({
            "automatic_registration": true,
            "authority_hints": ["https://ta.example"],
            "trust_anchors": [{"entity_id":"https://ta.example","keys":[public_jwk()]}]
        }))
        .unwrap();
        validate_federation(&valid).unwrap();
    }

    #[test]
    fn federation_configuration_rejects_unsafe_urls_and_unbounded_ttls() {
        for value in [
            json!({"organization_uri":"http://example.test"}),
            json!({"authority_hints":["https://user@example.test"]}),
            json!({"entity_configuration_lifetime":59}),
            json!({"rp_cache_ttl":86401}),
            json!({"request_object_max_age":3601}),
        ] {
            let config: FederationConfig = serde_json::from_value(value).unwrap();
            assert!(validate_federation(&config).is_err());
        }
    }
}
