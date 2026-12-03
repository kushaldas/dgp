//! Bounded, read-only LDAPv3 over mandatory TLS, using the web certificate.
//!
//! Authentication selects a live credential reference. Every operation resolves
//! that reference again; password proofs never inherit interactive capabilities.

mod identity;
mod search;
use crate::{api::AppState, auth::Operator, error::ApiError, groups, sql, system};
use futures_util::{SinkExt, StreamExt};
use ldap3_proto::{LdapCodec, proto::*};
use sea_orm::TransactionTrait;
use serde::Deserialize;
use serde_json::json;
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{net::TcpListener, sync::Semaphore};
use tokio_rustls::{TlsAcceptor, rustls};
use tokio_util::codec::Framed;
use tracing::Instrument;
use tunnelbana_runtime::{
    actix_web::{HttpResponse, web},
    core::config::TlsConfig,
};

const CONNECTION_LIMIT: usize = 64;
const PEER_CONNECTION_LIMIT: usize = 8;
const FIRST_MESSAGE_TIMEOUT: Duration = Duration::from_secs(5);
const ANONYMOUS_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const BOUND_IDLE_TIMEOUT: Duration = Duration::from_secs(120);

/// Bound active pre-authentication work per network source without retaining history.
struct PeerCapacity {
    active: Mutex<HashMap<IpAddr, usize>>,
}
impl PeerCapacity {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            active: Mutex::new(HashMap::new()),
        })
    }
    fn try_acquire(self: &Arc<Self>, peer: IpAddr) -> Option<PeerPermit> {
        // One IPv6 /64 is one source; per-address slots would be trivially multiplied.
        let peer = crate::auth_rate::peer_key(peer);
        let mut active = self
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let count = active.entry(peer).or_default();
        if *count >= PEER_CONNECTION_LIMIT {
            return None;
        }
        *count += 1;
        Some(PeerPermit {
            capacity: self.clone(),
            peer,
        })
    }
}
/// Release a source slot on every handshake, protocol, timeout and disconnect path.
struct PeerPermit {
    capacity: Arc<PeerCapacity>,
    peer: IpAddr,
}
impl Drop for PeerPermit {
    fn drop(&mut self) {
        let mut active = self
            .capacity
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(count) = active.get_mut(&self.peer) {
            *count -= 1;
            if *count == 0 {
                active.remove(&self.peer);
            }
        }
    }
}

/// The startup base is immutable until restart; other settings are resolved live.
pub struct Gateway {
    listener: TcpListener,
    tls: TlsAcceptor,
    base: String,
}

/// Configuration lives separately from domain presentation and its revision.
pub fn configure(routes: &mut web::ServiceConfig) {
    routes
        .route("/system/ldap", web::get().to(settings))
        .route("/system/ldap", web::put().to(set_settings));
}
/// Only simple alphanumeric naming contexts are accepted, with no escaping ambiguity.
fn normalize_base(value: &str) -> Result<String, ApiError> {
    if value.is_empty()
        || value.len() > 256
        || !value.split(',').all(|rdn| {
            rdn.trim().split_once('=').is_some_and(|(key, value)| {
                matches!(key.to_ascii_lowercase().as_str(), "dc" | "ou" | "o")
                    && !value.is_empty()
                    && value.bytes().all(|b| b.is_ascii_alphanumeric())
            })
        })
    {
        return Err(ApiError::Invalid(
            "base DN requires alphanumeric dc, ou or o components",
        ));
    }
    Ok(value
        .split(',')
        .map(|r| r.trim().to_ascii_lowercase())
        .collect::<Vec<_>>()
        .join(","))
}
/// Read current persisted settings, including the next-start naming context.
async fn settings(actor: Operator, state: web::Data<AppState>) -> Result<HttpResponse, ApiError> {
    if !actor.access(&state.db).await?.has("domain_admins") {
        return Err(ApiError::Forbidden);
    }
    let row = sql::one(&state.db, "SELECT * FROM ldap_config", vec![])
        .await?
        .ok_or(ApiError::Unavailable)?;
    Ok(HttpResponse::Ok().json(json!({"basedn":row.try_get::<Option<String>>("","basedn")?,"allow_password_bind":row.try_get::<bool>("","allow_password_bind")?,"queryable_attrs":row.try_get::<i32>("","queryable_attrs")?,"revision":row.try_get::<i64>("","revision")?})))
}
/// Full optimistic replacement; null base restores the origin-derived default.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    basedn: Option<String>,
    allow_password_bind: bool,
    queryable_attrs: i32,
    revision: i64,
}
/// Apply live limits immediately; keep naming-context changes explicitly restart-bound.
async fn set_settings(
    actor: Operator,
    state: web::Data<AppState>,
    input: web::Json<Settings>,
) -> Result<HttpResponse, ApiError> {
    let base = input.basedn.as_deref().map(normalize_base).transpose()?;
    if !(1..=256).contains(&input.queryable_attrs) {
        return Err(ApiError::Invalid("queryable_attrs must be 1..256"));
    }
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let access = actor.access(&tx).await?;
    access.write("domain_admins")?;
    if sql::exec(&tx,"UPDATE ldap_config SET basedn=$1,allow_password_bind=$2,queryable_attrs=$3,revision=revision+1 WHERE revision=$4",vec![base.into(),input.allow_password_bind.into(),input.queryable_attrs.into(),input.revision.into()]).await?.rows_affected()!=1{return Err(ApiError::Conflict);}
    system::audit(&tx, &access.actor(), "ldap.settings.update").await?;
    tx.commit().await?;
    Ok(
        HttpResponse::Ok()
            .json(json!({"revision":input.revision+1,"basedn_requires_restart":true})),
    )
}

impl Gateway {
    /// Bind before HTTP starts so an invalid LDAP address or identity fails startup.
    pub async fn prepare(state: &AppState, address: &str, tls: &TlsConfig) -> anyhow::Result<Self> {
        let cert = std::fs::read(&tls.cert_path)?;
        let key = std::fs::read(&tls.key_path)?;
        let certs = rustls_pemfile::certs(&mut cert.as_slice()).collect::<Result<Vec<_>, _>>()?;
        let key = rustls_pemfile::private_key(&mut key.as_slice())?
            .ok_or_else(|| anyhow::anyhow!("LDAP TLS private key missing"))?;
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(certs, key)?;
        let base = sql::one(&state.db, "SELECT basedn FROM ldap_config", vec![])
            .await?
            .ok_or(ApiError::Unavailable)?
            .try_get::<Option<String>>("", "basedn")?;
        let base = match base {
            Some(base) => normalize_base(&base)?,
            None => url::Url::parse(&state.origin)?
                .host_str()
                .ok_or_else(|| anyhow::anyhow!("missing origin host"))?
                .split('.')
                .map(|p| format!("dc={p}"))
                .collect::<Vec<_>>()
                .join(","),
        };
        Ok(Self {
            listener: TcpListener::bind(address).await?,
            tls: TlsAcceptor::from(Arc::new(config)),
            base,
        })
    }
    /// Limit live TLS connections and idle time; no plaintext or StartTLS listener exists.
    pub async fn run(self, state: web::Data<AppState>) -> anyhow::Result<()> {
        let capacity = Arc::new(Semaphore::new(CONNECTION_LIMIT));
        let peer_capacity = PeerCapacity::new();
        loop {
            let (socket, peer) = self.listener.accept().await?;
            let Some(peer_permit) = peer_capacity.try_acquire(peer.ip()) else {
                drop(socket);
                continue;
            };
            let Ok(permit) = capacity.clone().try_acquire_owned() else {
                drop(socket);
                continue;
            };
            let tls = self.tls.clone();
            let state = state.clone();
            let base = self.base.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let _peer_permit = peer_permit;
                if let Ok(Ok(stream)) =
                    tokio::time::timeout(Duration::from_secs(10), tls.accept(socket)).await
                {
                    let mut stream = Framed::new(stream, LdapCodec::new(Some(32768), Some(24)));
                    let mut identity = identity::Identity::Anonymous;
                    for request_number in 0..4096 {
                        let idle = if request_number == 0 {
                            FIRST_MESSAGE_TIMEOUT
                        } else if matches!(&identity, identity::Identity::Anonymous) {
                            ANONYMOUS_IDLE_TIMEOUT
                        } else {
                            BOUND_IDLE_TIMEOUT
                        };
                        let Ok(Some(Ok(message))) = tokio::time::timeout(idle, stream.next()).await
                        else {
                            break;
                        };
                        if message.msgid <= 0 || matches!(message.op, LdapOp::UnbindRequest) {
                            break;
                        }
                        if matches!(message.op, LdapOp::AbandonRequest(_)) {
                            continue;
                        }
                        let msgid = message.msgid;
                        let operation = match &message.op {
                            LdapOp::BindRequest(_) => "bind",
                            LdapOp::SearchRequest(_) => "search",
                            LdapOp::CompareRequest(_) => "compare",
                            _ => "other",
                        };
                        let responses = handle(&state, &base, &mut identity, message, peer)
                            .instrument(tracing::info_span!(
                                "ldaps.operation",
                                otel.kind = "server",
                                operation
                            ))
                            .await;
                        for op in responses {
                            if !matches!(
                                tokio::time::timeout(
                                    Duration::from_secs(10),
                                    stream.send(LdapMsg {
                                        msgid,
                                        op,
                                        ctrl: vec![]
                                    })
                                )
                                .await,
                                Ok(Ok(()))
                            ) {
                                return;
                            }
                        }
                    }
                }
            });
        }
    }
}

/// Responses contain stable status classes, never SQL diagnostics or request secrets.
fn result(code: LdapResultCode) -> LdapResult {
    LdapResult {
        code,
        matcheddn: String::new(),
        message: String::new(),
        referral: vec![],
    }
}

/// Convert only known public error classes to LDAP status codes.
fn error_code(error: ApiError) -> LdapResultCode {
    match error {
        ApiError::Unauthorized => LdapResultCode::InvalidCredentials,
        ApiError::Forbidden => LdapResultCode::InsufficentAccessRights,
        ApiError::NotFound => LdapResultCode::NoSuchObject,
        ApiError::Invalid(_) => LdapResultCode::UnwillingToPerform,
        _ => LdapResultCode::Unavailable,
    }
}
/// Unknown noncritical controls can be ignored; controls requiring semantics fail closed.
fn critical(control: &ldap3_proto::control::LdapControl) -> bool {
    use ldap3_proto::control::LdapControl::*;
    match control {
        Unknown { criticality, .. }
        | SyncRequest { criticality, .. }
        | ManageDsaIT { criticality }
        | PasswordPolicyRequest { criticality }
        | SearchOptions { criticality, .. }
        | ShowDeleted { criticality }
        | SdFlags { criticality, .. }
        | ExtendedDn { criticality, .. } => *criticality,
        _ => true,
    }
}
/// Reset bind authority even when malformed credentials or controls reject the new bind.
async fn handle(
    state: &AppState,
    base: &str,
    identity: &mut identity::Identity,
    message: LdapMsg,
    peer: std::net::SocketAddr,
) -> Vec<LdapOp> {
    let control_error = message.ctrl.iter().any(critical);
    if let LdapOp::BindRequest(bind) = message.op {
        let subject = identity::audit_subject(state, base, &bind.dn).await;
        *identity = identity::Identity::Anonymous;
        let code = if control_error {
            LdapResultCode::UnavailableCriticalExtension
        } else if bind.version != 3 {
            LdapResultCode::ProtocolError
        } else if !matches!(bind.cred, LdapBindCred::Simple(_)) {
            LdapResultCode::AuthMethodNotSupported
        } else {
            match identity::bind(state, base, bind, peer.ip()).await {
                Ok(bound) => {
                    *identity = bound;
                    LdapResultCode::Success
                }
                Err(error) => error_code(error),
            }
        };
        if code != LdapResultCode::Success {
            crate::observability::denied("LDAPS", Some(peer), subject.as_ref());
        }
        return vec![LdapOp::BindResponse(LdapBindResponse {
            res: result(code),
            saslcreds: None,
        })];
    }
    let denied = if control_error {
        Some(LdapResultCode::UnavailableCriticalExtension)
    } else {
        None
    };
    match message.op {
        LdapOp::SearchRequest(request) => {
            if let Some(code) = denied {
                return vec![LdapOp::SearchResultDone(result(code))];
            }
            let duration = if request.timelimit > 0 {
                u64::try_from(request.timelimit).unwrap_or(10).min(10)
            } else {
                10
            };
            match tokio::time::timeout(
                Duration::from_secs(duration),
                search::run(state, base, identity, &request),
            )
            .await
            {
                Ok(Ok((entries, code))) => entries
                    .into_iter()
                    .map(LdapOp::SearchResultEntry)
                    .chain(std::iter::once(LdapOp::SearchResultDone(result(code))))
                    .collect(),
                Ok(Err(error)) => vec![LdapOp::SearchResultDone(result(error_code(error)))],
                Err(_) => vec![LdapOp::SearchResultDone(result(
                    LdapResultCode::TimeLimitExceeded,
                ))],
            }
        }
        LdapOp::CompareRequest(request) => {
            let code = if let Some(code) = denied {
                code
            } else {
                match search::compare(state, base, identity, request).await {
                    Ok(code) => code,
                    Err(e) => error_code(e),
                }
            };
            vec![LdapOp::CompareResult(result(code))]
        }
        LdapOp::ExtendedRequest(request) => {
            let mut value = None;
            let code = if let Some(code) = denied {
                code
            } else if request.name != OID_WHOAMI || request.value.is_some() {
                LdapResultCode::UnwillingToPerform
            } else {
                match identity::whoami(state, identity).await {
                    Ok(name) => {
                        value = Some(name.into_bytes());
                        LdapResultCode::Success
                    }
                    Err(e) => error_code(e),
                }
            };
            vec![LdapOp::ExtendedResponse(LdapExtendedResponse {
                res: result(code),
                name: None,
                value,
            })]
        }
        LdapOp::ModifyRequest(_) => vec![LdapOp::ModifyResponse(result(
            denied.unwrap_or(LdapResultCode::UnwillingToPerform),
        ))],
        LdapOp::AddRequest(_) => vec![LdapOp::AddResponse(result(
            denied.unwrap_or(LdapResultCode::UnwillingToPerform),
        ))],
        LdapOp::DelRequest(_) => vec![LdapOp::DelResponse(result(
            denied.unwrap_or(LdapResultCode::UnwillingToPerform),
        ))],
        LdapOp::ModifyDNRequest(_) => vec![LdapOp::ModifyDNResponse(result(
            denied.unwrap_or(LdapResultCode::UnwillingToPerform),
        ))],
        _ => vec![LdapOp::ExtendedResponse(LdapExtendedResponse {
            res: result(LdapResultCode::ProtocolError),
            name: None,
            value: None,
        })],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_capacity_isolated_and_released() {
        let capacity = PeerCapacity::new();
        let first = "192.0.2.10".parse().unwrap();
        let second = "192.0.2.11".parse().unwrap();
        let mut permits = (0..PEER_CONNECTION_LIMIT)
            .map(|_| capacity.try_acquire(first).unwrap())
            .collect::<Vec<_>>();
        assert!(capacity.try_acquire(first).is_none());
        assert!(capacity.try_acquire(second).is_some());
        permits.pop();
        assert!(capacity.try_acquire(first).is_some());
        drop(permits);
        assert!(
            !capacity
                .active
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .contains_key(&first)
        );
    }

    #[test]
    fn peer_capacity_aggregates_ipv6_prefix() {
        let capacity = PeerCapacity::new();
        let _permits = (0..PEER_CONNECTION_LIMIT)
            .map(|index| {
                capacity
                    .try_acquire(format!("2001:db8:5:6::{:x}", index + 1).parse().unwrap())
                    .unwrap()
            })
            .collect::<Vec<_>>();
        assert!(
            capacity
                .try_acquire("2001:db8:5:6:ffff::1".parse().unwrap())
                .is_none()
        );
        assert!(
            capacity
                .try_acquire("2001:db8:5:7::1".parse().unwrap())
                .is_some()
        );
    }
}
