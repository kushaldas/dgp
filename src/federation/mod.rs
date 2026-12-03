//! Explicit inbound OpenID trust and issuer/subject-bound account credentials.
//!
//! Remote claims never grant directory roles or local MFA assurance. Provider
//! configuration and account enrollment have separate, live administrator roles.
mod protocol;
use crate::{
    api::AppState,
    auth::{Access, Operator},
    credentials,
    error::ApiError,
    groups, security, sql,
};
use grindvakt::{
    HttpClient,
    metadata::ProviderMetadata,
    rp::{self, ClientAuth, ProviderInfo, RpClient},
};
pub(crate) use protocol::{Continuation, begin};
use sea_orm::{ConnectionTrait, DatabaseTransaction, TransactionTrait};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::sync::Arc;
use tunnelbana_runtime::actix_web::{HttpResponse, web};
use uuid::Uuid;

/// Bind operator trust and enrollment operations under the versioned API.
pub fn configure(routes: &mut web::ServiceConfig) {
    routes
        .route("/system/federation", web::get().to(list))
        .route("/system/federation", web::post().to(create))
        .route("/system/federation/{name}", web::get().to(get))
        .route("/system/federation/{name}", web::put().to(replace))
        .route("/system/federation/{name}", web::delete().to(remove))
        .route("/federation/providers", web::get().to(enrollment_providers))
        .route(
            "/persons/{id}/credentials/federated",
            web::post().to(enroll),
        );
}
/// The provider redirects only to this fixed callback at the configured origin.
pub fn protocol_routes(routes: &mut web::ServiceConfig) {
    routes.route("/federation/callback", web::get().to(protocol::callback));
}
fn yes() -> bool {
    true
}
/// Public configuration contains no secret and no caller-selected filesystem paths.
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Config {
    display_name: String,
    issuer: String,
    client_id: String,
    #[serde(default)]
    public: bool,
    #[serde(default = "yes")]
    enabled: bool,
    #[serde(default)]
    legacy_crypto: bool,
    #[serde(default)]
    ca_pem: Option<String>,
}
impl Config {
    /// Reject ambiguous identities and bound administrator-supplied certificate material.
    fn validate(&self) -> Result<(), ApiError> {
        if self.display_name.is_empty()
            || self.display_name.len() > 256
            || self.display_name.chars().any(char::is_control)
            || self.client_id.is_empty()
            || self.client_id.len() > 256
            || self.client_id.chars().any(char::is_control)
            || self.issuer.len() > 2048
            || self.ca_pem.as_ref().is_some_and(|pem| pem.len() > 8192)
        {
            return Err(ApiError::Invalid("invalid inbound provider configuration"));
        }
        let issuer = url::Url::parse(&self.issuer)
            .map_err(|_| ApiError::Invalid("invalid provider issuer"))?;
        if issuer.scheme() != "https"
            || issuer.host_str().is_none()
            || !issuer.username().is_empty()
            || issuer.password().is_some()
            || issuer.query().is_some()
            || issuer.fragment().is_some()
        {
            return Err(ApiError::Invalid(
                "provider issuer must be an HTTPS URL without credentials, query or fragment",
            ));
        }
        self.http()?;
        Ok(())
    }
    /// Certificate verification and bounds are shared with the standalone tester.
    fn http(&self) -> Result<Arc<dyn HttpClient>, ApiError> {
        crate::outbound::client_with_ca_pem(self.ca_pem.as_deref().map(str::as_bytes))
            .map_err(|_| ApiError::Invalid("invalid provider CA trust"))
    }
}
/// Load encrypted material only on a trusted protocol path, never in an API projection.
struct Provider {
    id: Uuid,
    name: String,
    revision: i64,
    config: Config,
    metadata: ProviderMetadata,
    secret: Option<String>,
}
impl Provider {
    fn info(&self) -> ProviderInfo {
        ProviderInfo::from(self.metadata.clone())
    }
    fn client(&self, state: &AppState) -> Result<RpClient, ApiError> {
        let auth = if self.config.public {
            ClientAuth::None
        } else {
            ClientAuth::ClientSecretBasic(state.secrets.open(
                &format!("federation-provider:{}", self.id),
                self.secret.as_deref().ok_or(ApiError::Unavailable)?,
            )?)
        };
        Ok(RpClient {
            client_id: self.config.client_id.clone(),
            redirect_uri: format!("{}/federation/callback", state.origin),
            auth,
            scope: "openid".into(),
        })
    }
    fn view(&self, state: &AppState) -> Value {
        json!({"uuid":self.id,"name":self.name,"revision":self.revision,"config":self.config,"has_secret":self.secret.is_some(),"redirect_uri":format!("{}/federation/callback",state.origin)})
    }
}
fn decode(row: sea_orm::QueryResult) -> Result<Provider, ApiError> {
    Ok(Provider {
        id: row.try_get("", "id")?,
        name: row.try_get("", "name")?,
        revision: row.try_get("", "revision")?,
        config: serde_json::from_value(row.try_get("", "config")?)
            .map_err(|_| ApiError::Unavailable)?,
        metadata: serde_json::from_value(row.try_get("", "metadata")?)
            .map_err(|_| ApiError::Unavailable)?,
        secret: row.try_get("", "secret")?,
    })
}
async fn provider<C: ConnectionTrait>(db: &C, id: Uuid) -> Result<Provider, ApiError> {
    decode(
        sql::one(
            db,
            "SELECT * FROM federation_provider WHERE id=$1 AND deleted_at IS NULL",
            vec![id.into()],
        )
        .await?
        .ok_or(ApiError::Unauthorized)?,
    )
}
async fn named<C: ConnectionTrait>(db: &C, name: &str) -> Result<Provider, ApiError> {
    decode(
        sql::one(
            db,
            "SELECT * FROM federation_provider WHERE name=$1 AND deleted_at IS NULL",
            vec![name.into()],
        )
        .await?
        .ok_or(ApiError::NotFound)?,
    )
}
async fn admin<C: ConnectionTrait>(
    actor: &Operator,
    db: &C,
    write: bool,
) -> Result<Access, ApiError> {
    let access = actor.access(db).await?;
    if write {
        access.write("idm_oauth2_client_admins")?;
    } else if !access.has("idm_oauth2_client_admins") {
        return Err(ApiError::Forbidden);
    }
    Ok(access)
}
async fn audit<C: ConnectionTrait>(
    db: &C,
    id: Uuid,
    actor: &str,
    action: &str,
    revision: i64,
) -> Result<(), ApiError> {
    sql::exec(
        db,
        "INSERT INTO directory_audit(id,entry_id,actor,action,revision) VALUES($1,$2,$3,$4,$5)",
        vec![
            Uuid::new_v4().into(),
            id.into(),
            actor.into(),
            format!("federation.{action}").into(),
            revision.into(),
        ],
    )
    .await?;
    Ok(())
}
async fn list(actor: Operator, state: web::Data<AppState>) -> Result<HttpResponse, ApiError> {
    admin(&actor, &state.db, false).await?;
    let mut items = Vec::new();
    for row in sql::all(
        &state.db,
        "SELECT * FROM federation_provider WHERE deleted_at IS NULL ORDER BY name LIMIT 32",
        vec![],
    )
    .await?
    {
        items.push(decode(row)?.view(&state));
    }
    Ok(HttpResponse::Ok().json(items))
}
async fn get(
    actor: Operator,
    state: web::Data<AppState>,
    name: web::Path<String>,
) -> Result<HttpResponse, ApiError> {
    admin(&actor, &state.db, false).await?;
    Ok(HttpResponse::Ok().json(named(&state.db, &name).await?.view(&state)))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Create {
    name: String,
    config: Config,
    secret: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Replace {
    revision: i64,
    config: Config,
    secret: Option<String>,
    #[serde(default)]
    rediscover: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Revision {
    revision: i64,
}
fn secret(config: &Config, supplied: Option<&str>) -> Result<(), ApiError> {
    if (config.public && supplied.is_some())
        || (!config.public
            && supplied.is_none_or(|value| {
                value.is_empty() || value.len() > 4096 || value.chars().any(char::is_control)
            }))
    {
        return Err(ApiError::Invalid(
            "confidential providers require a bounded client secret; public providers cannot have one",
        ));
    }
    Ok(())
}
/// Require the advertised protocol protections selected by this registration.
fn compatible(config: &Config, metadata: &ProviderMetadata) -> Result<(), ApiError> {
    let metadata = json!(metadata);
    let includes = |key: &str, value: &str| {
        metadata[key]
            .as_array()
            .is_some_and(|items| items.iter().any(|item| item.as_str() == Some(value)))
    };
    if metadata["issuer"].as_str() != Some(config.issuer.as_str())
        || !includes("response_types_supported", "code")
        || !includes("code_challenge_methods_supported", "S256")
        || !includes(
            "id_token_signing_alg_values_supported",
            if config.legacy_crypto {
                "RS256"
            } else {
                "ES256"
            },
        )
    {
        return Err(ApiError::Invalid(
            "provider metadata does not support the configured code, S256 and signing algorithm requirements",
        ));
    }
    Ok(())
}
async fn create(
    actor: Operator,
    state: web::Data<AppState>,
    input: web::Json<Create>,
) -> Result<HttpResponse, ApiError> {
    admin(&actor, &state.db, true).await?;
    if input.name.is_empty()
        || input.name.len() > 64
        || !input
            .name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_.-".contains(&b))
    {
        return Err(ApiError::Invalid("invalid provider name"));
    }
    input.config.validate()?;
    secret(&input.config, input.secret.as_deref())?;
    // Never hold the directory lock across a remote provider request.
    let metadata = rp::discover(&input.config.http()?, &input.config.issuer)
        .await
        .map_err(|_| ApiError::Invalid("provider discovery failed"))?;
    compatible(&input.config, &metadata)?;
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let access = admin(&actor, &tx, true).await?;
    let count: i64 = sql::one(
        &tx,
        "SELECT count(*) AS count FROM federation_provider WHERE deleted_at IS NULL",
        vec![],
    )
    .await?
    .ok_or(ApiError::Unavailable)?
    .try_get("", "count")?;
    if count >= 32 {
        return Err(ApiError::Invalid(
            "at most 32 inbound providers may be configured",
        ));
    }
    let id = Uuid::new_v4();
    let encrypted = input
        .secret
        .as_ref()
        .map(|value| {
            state
                .secrets
                .seal(&format!("federation-provider:{id}"), value)
        })
        .transpose()?;
    sql::exec(
        &tx,
        "INSERT INTO federation_provider(id,name,config,metadata,secret) VALUES($1,$2,$3,$4,$5)",
        vec![
            id.into(),
            input.name.clone().into(),
            json!(input.config).into(),
            json!(metadata).into(),
            encrypted.into(),
        ],
    )
    .await?;
    audit(&tx, id, &access.actor(), "create", 1).await?;
    let value = provider(&tx, id).await?.view(&state);
    tx.commit().await?;
    Ok(HttpResponse::Created().json(value))
}
/// Revoke sessions as well as checking enablement, so reenabling cannot resurrect them.
async fn retire(tx: &DatabaseTransaction, id: Uuid) -> Result<(), ApiError> {
    sql::exec(tx,"UPDATE user_session SET revoked_at=clock_timestamp() WHERE credential_id IN (SELECT id FROM credential WHERE federation_provider=$1) AND revoked_at IS NULL",vec![id.into()]).await?;
    sql::exec(
        tx,
        "DELETE FROM federation_flow WHERE provider_id=$1",
        vec![id.into()],
    )
    .await?;
    Ok(())
}
async fn replace(
    actor: Operator,
    state: web::Data<AppState>,
    name: web::Path<String>,
    input: web::Json<Replace>,
) -> Result<HttpResponse, ApiError> {
    admin(&actor, &state.db, true).await?;
    let old = named(&state.db, &name).await?;
    if old.revision != input.revision {
        return Err(ApiError::Conflict);
    }
    input.config.validate()?;
    if old.config.issuer != input.config.issuer
        || old.config.client_id != input.config.client_id
        || old.config.public != input.config.public
    {
        return Err(ApiError::Invalid(
            "provider issuer, client identifier and type are immutable",
        ));
    }
    if input.secret.is_some() {
        secret(&input.config, input.secret.as_deref())?;
    }
    let metadata = if input.rediscover {
        rp::discover(&input.config.http()?, &input.config.issuer)
            .await
            .map_err(|_| ApiError::Invalid("provider discovery failed"))?
    } else {
        old.metadata
    };
    compatible(&input.config, &metadata)?;
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let access = admin(&actor, &tx, true).await?;
    let encrypted = input
        .secret
        .as_ref()
        .map(|value| {
            state
                .secrets
                .seal(&format!("federation-provider:{}", old.id), value)
        })
        .transpose()?;
    if sql::exec(&tx,"UPDATE federation_provider SET config=$2,metadata=$3,secret=COALESCE($4,secret),revision=revision+1 WHERE id=$1 AND revision=$5 AND deleted_at IS NULL",vec![old.id.into(),json!(input.config).into(),json!(metadata).into(),encrypted.into(),input.revision.into()]).await?.rows_affected()!=1 {return Err(ApiError::Conflict);}
    retire(&tx, old.id).await?;
    audit(&tx, old.id, &access.actor(), "replace", input.revision + 1).await?;
    let value = provider(&tx, old.id).await?.view(&state);
    tx.commit().await?;
    Ok(HttpResponse::Ok().json(value))
}
async fn remove(
    actor: Operator,
    state: web::Data<AppState>,
    name: web::Path<String>,
    input: web::Query<Revision>,
) -> Result<HttpResponse, ApiError> {
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let access = admin(&actor, &tx, true).await?;
    let old = named(&tx, &name).await?;
    if old.revision != input.revision {
        return Err(ApiError::Conflict);
    }
    sql::exec(&tx,"UPDATE federation_provider SET deleted_at=clock_timestamp(),revision=revision+1,secret=NULL WHERE id=$1",vec![old.id.into()]).await?;
    retire(&tx, old.id).await?;
    audit(&tx, old.id, &access.actor(), "delete", old.revision + 1).await?;
    tx.commit().await?;
    Ok(HttpResponse::NoContent().finish())
}
async fn enrollment_providers(
    actor: Operator,
    state: web::Data<AppState>,
) -> Result<HttpResponse, ApiError> {
    if !actor
        .access(&state.db)
        .await?
        .has("idm_oauth2_account_admins")
    {
        return Err(ApiError::Forbidden);
    }
    let mut values = Vec::new();
    for row in sql::all(&state.db,"SELECT id,name,config FROM federation_provider WHERE deleted_at IS NULL AND (config->>'enabled')::boolean ORDER BY name LIMIT 32",vec![]).await? {
        let config:Value=row.try_get("","config")?;
        values.push(json!({"uuid":row.try_get::<Uuid>("","id")?,"name":row.try_get::<String>("","name")?,"display_name":config["display_name"],"issuer":config["issuer"]}));
    }
    Ok(HttpResponse::Ok().json(values))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Enrollment {
    provider: Uuid,
    subject: String,
    label: String,
}
async fn enroll(
    actor: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
    input: web::Json<Enrollment>,
) -> Result<HttpResponse, ApiError> {
    if input.subject.is_empty()
        || input.subject.len() > 255
        || !input.subject.is_ascii()
        || input.subject.chars().any(char::is_control)
        || input.label.is_empty()
        || input.label.len() > 128
        || input.label.chars().any(char::is_control)
    {
        return Err(ApiError::Invalid("invalid subject or credential label"));
    }
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let access = actor.access(&tx).await?;
    access.write("idm_oauth2_account_admins")?;
    // Binding an external subject is a credential write: same privilege and silo
    // boundary as resets.
    let peer = crate::auth::account_write(&tx, &access, *id).await?;
    if groups::privileged(&tx, *id).await? && !peer && !access.has("idm_people_admins") {
        return Err(ApiError::Forbidden);
    }
    credentials::live_person(&tx, *id).await?;
    if groups::effective_policy(&tx, *id)
        .await?
        .credential_type_minimum
        > crate::policy::CredentialClass::Any
    {
        return Err(ApiError::Invalid(
            "external authentication does not satisfy this account's credential policy",
        ));
    }
    let provider = provider(&tx, input.provider).await?;
    if !provider.config.enabled {
        return Err(ApiError::Forbidden);
    }
    let count: i64 = sql::one(
        &tx,
        "SELECT count(*) AS count FROM credential WHERE person_id=$1 AND revoked_at IS NULL",
        vec![(*id).into()],
    )
    .await?
    .ok_or(ApiError::Unavailable)?
    .try_get("", "count")?;
    if count >= 64 {
        return Err(ApiError::Invalid("maximum 64 credentials"));
    }
    let credential = Uuid::new_v4();
    let material = json!({"subject_hash":subject_hash(&state,provider.id,&input.subject)});
    sql::exec(&tx,"INSERT INTO credential(id,person_id,label,kind,material,federation_provider) VALUES($1,$2,$3,'federated',$4,$5)",vec![credential.into(),(*id).into(),input.label.clone().into(),material.into(),provider.id.into()]).await?;
    credentials::event(&tx, *id, Some(credential), "credential.federated_enrolled").await?;
    tx.commit().await?;
    Ok(HttpResponse::Created().json(
        json!({"uuid":credential,"kind":"federated","label":input.label,"provider":provider.id}),
    ))
}
fn subject_hash(state: &AppState, provider: Uuid, subject: &str) -> String {
    state
        .secrets
        .name_hash(&format!("federation-subject:{provider}:{subject}"))
}
/// Check current provider trust without inspecting or exposing remote subject material.
pub(crate) async fn available<C: ConnectionTrait>(
    db: &C,
    credential: Uuid,
) -> Result<bool, ApiError> {
    Ok(sql::one(db,"SELECT c.id FROM credential c LEFT JOIN federation_provider p ON p.id=c.federation_provider WHERE c.id=$1 AND c.revoked_at IS NULL AND (c.kind<>'federated' OR (p.deleted_at IS NULL AND (p.config->>'enabled')::boolean))",vec![credential.into()]).await?.is_some())
}
