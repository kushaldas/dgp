//! Live LDAP identities with deliberately reduced password-bind authority.
use crate::{
    api::AppState,
    auth::{Access, Operator},
    auth_rate::{self, Verdict},
    credentials::Mfa,
    error::ApiError,
    groups,
    policy::EffectivePolicy,
    security, sql,
};
use chrono::{DateTime, Utc};
use ldap3_proto::proto::{LdapBindCred, LdapBindRequest};
use sea_orm::{ConnectionTrait, TransactionTrait};
use std::net::IpAddr;
use uuid::Uuid;

/// Connections retain references and generation digests, never submitted passwords.
pub(super) enum Identity {
    Anonymous,
    Service(String),
    Password { person: Uuid, proof: Proof },
}
/// A changed or removed credential invalidates an already-bound connection.
pub(super) enum Proof {
    Unix(DateTime<Utc>),
    Primary(Uuid, String),
    Application(Uuid),
}

/// Normalize supported literal DNs. Names cannot contain commas, equals or escapes.
pub(super) fn split_dn<'a>(
    dn: &'a str,
    base: &str,
) -> Result<(&'a str, Option<&'a str>), ApiError> {
    let mut parts = dn.split(',');
    let first = parts.next().unwrap_or_default();
    let tail = parts.collect::<Vec<_>>().join(",");
    let mut app = None;
    if !tail.is_empty() {
        if let Some((head, suffix)) = tail.split_once(',') {
            if head.to_ascii_lowercase().starts_with("app=") {
                if !suffix.eq_ignore_ascii_case(base) {
                    return Err(ApiError::Unauthorized);
                }
                // Return a slice from the original DN, not the normalized temporary.
                let offset = first.len() + 1;
                app = Some(&dn[offset + 4..offset + head.len()]);
            } else if !tail.eq_ignore_ascii_case(base) {
                return Err(ApiError::Unauthorized);
            }
        } else if !tail.eq_ignore_ascii_case(base) {
            return Err(ApiError::Unauthorized);
        }
    }
    let value = first.split_once('=').map_or(first, |(_, v)| v);
    if value.is_empty() || value.len() > 256 || value.contains(['\\', '+', '"', '\0']) {
        return Err(ApiError::Unauthorized);
    }
    Ok((value, app))
}
/// Convert an allowed SPN to its canonical account name; reject foreign domains.
fn account_name(value: &str, origin: &str) -> Result<String, ApiError> {
    let host = url::Url::parse(origin).map_err(|_| ApiError::Unavailable)?;
    if let Some((name, domain)) = value.split_once('@') {
        if !domain.eq_ignore_ascii_case(host.host_str().ok_or(ApiError::Unavailable)?) {
            return Err(ApiError::Unauthorized);
        }
        Ok(name.to_ascii_lowercase())
    } else {
        Ok(value.to_ascii_lowercase())
    }
}
/// All password paths share the live global switch, including existing binds.
async fn passwords_allowed<C: ConnectionTrait>(db: &C) -> Result<(), ApiError> {
    if !sql::one(db, "SELECT allow_password_bind FROM ldap_config", vec![])
        .await?
        .ok_or(ApiError::Unavailable)?
        .try_get::<bool>("", "allow_password_bind")?
    {
        return Err(ApiError::Unauthorized);
    }
    Ok(())
}
/// Authenticate once; API tokens have their own namespace and live authority ceiling.
pub(super) async fn bind(
    state: &AppState,
    base: &str,
    bind: LdapBindRequest,
    peer: IpAddr,
) -> Result<Identity, ApiError> {
    let LdapBindCred::Simple(password) = bind.cred else {
        return Err(ApiError::Unauthorized);
    };
    if password.len() > 512 || bind.dn.len() > 1024 {
        return Err(ApiError::Unauthorized);
    }
    if bind.dn.is_empty() && password.is_empty() {
        return Ok(Identity::Anonymous);
    }
    if password.is_empty() {
        return Err(ApiError::Unauthorized);
    }
    if bind.dn.eq_ignore_ascii_case("dn=token") || bind.dn.is_empty() {
        let token = password
            .strip_prefix("svc_")
            .ok_or(ApiError::Unauthorized)?;
        if !state.secrets.verify_session(token) {
            return Err(ApiError::Unauthorized);
        }
        let hash = security::token_hash(&password);
        Operator::Service(hash.clone()).access(&state.db).await?;
        return Ok(Identity::Service(hash));
    }
    let (name, application) = split_dn(&bind.dn, base)?;
    let name = account_name(name, &state.origin)?;
    let peer = Some(peer);
    // Reads, admission and hold checks commit before any password KDF, so a rejected
    // bind keeps its rate-limit evidence and the KDF never runs under the graph lock.
    let tx = state.db.begin().await?;
    passwords_allowed(&tx).await?;
    let (column, value) = crate::domain::EntrySelector::parse(&name).bind("id", "name", None);
    let row=sql::one(&tx,&format!("SELECT id FROM person WHERE {column}=$1 AND deleted_at IS NULL AND (valid_from IS NULL OR valid_from<=now()) AND (expires_at IS NULL OR expires_at>now())"),vec![value]).await?;
    let Some(row) = row else {
        tx.commit().await?;
        auth_rate::decoy(password).await?;
        return Err(ApiError::Unauthorized);
    };
    let person: Uuid = row.try_get("", "id")?;
    let admitted = auth_rate::admit(&tx, state, peer, person).await?;
    if !admitted {
        tx.commit().await?;
        return Err(ApiError::RateLimited);
    }
    if let Some(app) = application {
        // Application passwords are random tokens compared by digest; no KDF runs.
        let row=sql::one(&tx,"SELECT p.id FROM application_password p JOIN password_application a ON a.id=p.application_id JOIN dgp_memberof($1) m ON m.id=a.allow_group WHERE p.person_id=$1 AND p.password_hash=$2 AND p.revoked_at IS NULL AND a.name=$3 AND a.deleted_at IS NULL",vec![person.into(),security::token_hash(&password).into(),app.to_ascii_lowercase().into()]).await?;
        tx.commit().await?;
        let proof = Proof::Application(row.ok_or(ApiError::Unauthorized)?.try_get("", "id")?);
        return Ok(Identity::Password { person, proof });
    }
    let pending = pending(&tx, state, peer, person).await;
    tx.commit().await?;
    let pending = match pending? {
        Some(Some(pending)) => pending,
        Some(None) => return Err(ApiError::Unauthorized),
        None => {
            auth_rate::decoy(password).await?;
            return Err(ApiError::Unauthorized);
        }
    };
    let verdict = match &pending {
        Pending::Unix { material, .. } => {
            let hash = state
                .secrets
                .open(&format!("unix-password:{person}"), material)?;
            crate::unix::check_password(state, person, password, hash).await?
        }
        Pending::Primary { id, kind, material } if kind.as_str() == "password" => {
            crate::credentials::legacy::check(state, *id, &serde_json::json!(material), password)
                .await?
        }
        Pending::Primary { id, material, .. } => {
            let mfa = Mfa::open(&state.secrets, *id, material)?;
            if security::verify_password(password, mfa.password).await? {
                Verdict::Valid(None)
            } else {
                Verdict::Invalid
            }
        }
    };
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    passwords_allowed(&tx).await?;
    sql::one(&tx,"SELECT id FROM person WHERE id=$1 AND deleted_at IS NULL AND (valid_from IS NULL OR valid_from<=now()) AND (expires_at IS NULL OR expires_at>now())",vec![person.into()]).await?.ok_or(ApiError::Unauthorized)?;
    let proof = match pending {
        Pending::Unix { material } => {
            // The verified machine password must still be current.
            let row = sql::one(
                &tx,
                "SELECT changed_at FROM unix_password WHERE entry_id=$1 AND material=$2 FOR UPDATE",
                vec![person.into(), material.into()],
            )
            .await?
            .ok_or(ApiError::Unauthorized)?;
            let target = auth_rate::Proof::Unix(person);
            let Verdict::Valid(upgrade) = verdict else {
                auth_rate::fail(&tx, state, peer, target, false).await?;
                tx.commit().await?;
                return Err(ApiError::Unauthorized);
            };
            if auth_rate::locked(&tx, state, peer, target).await? {
                return Err(ApiError::Unauthorized);
            }
            if let Some(material) = upgrade {
                crate::unix::store_upgrade(&tx, person, material).await?;
            }
            sql::exec(&tx,"UPDATE unix_password SET failures=0,locked_until=NULL,last_failure=NULL WHERE entry_id=$1",vec![person.into()]).await?;
            Proof::Unix(row.try_get("", "changed_at")?)
        }
        Pending::Primary { id, material, .. } => {
            // Fallback must still be allowed, still shadowed by no machine password, and
            // the verified credential material unchanged.
            if !groups::effective_policy(&tx, person)
                .await?
                .allow_primary_cred_fallback
            {
                return Err(ApiError::Unauthorized);
            }
            let current = sql::one(&tx,"SELECT material FROM credential WHERE id=$1 AND person_id=$2 AND revoked_at IS NULL AND NOT EXISTS(SELECT 1 FROM unix_password WHERE entry_id=$2) FOR UPDATE",vec![id.into(),person.into()]).await?.ok_or(ApiError::Unauthorized)?;
            if current
                .try_get::<serde_json::Value>("", "material")?
                .as_str()
                != Some(material.as_str())
            {
                return Err(ApiError::Unauthorized);
            }
            let target = auth_rate::Proof::Credential(id);
            let Verdict::Valid(upgrade) = verdict else {
                auth_rate::fail(&tx, state, peer, target, false).await?;
                tx.commit().await?;
                return Err(ApiError::Unauthorized);
            };
            if auth_rate::locked(&tx, state, peer, target).await? {
                return Err(ApiError::Unauthorized);
            }
            let digest = security::token_hash(upgrade.as_deref().unwrap_or(&material));
            if let Some(sealed) = upgrade {
                crate::credentials::legacy::upgrade(&tx, person, id, sealed).await?;
            }
            sql::exec(
                &tx,
                "UPDATE credential SET failures=0,locked_until=NULL WHERE id=$1",
                vec![id.into()],
            )
            .await?;
            Proof::Primary(id, digest)
        }
    };
    tx.commit().await?;
    Ok(Identity::Password { person, proof })
}

/// Password material read before the unlocked KDF and compared again afterwards.
enum Pending {
    Unix {
        material: String,
    },
    Primary {
        id: Uuid,
        kind: String,
        material: String,
    },
}

/// Select the proof a named bind must verify. `None` means no usable proof exists, and
/// the caller spends decoy KDF work; `Some(None)` means the proof is held.
async fn pending(
    db: &sea_orm::DatabaseTransaction,
    state: &AppState,
    peer: Option<IpAddr>,
    person: Uuid,
) -> Result<Option<Option<Pending>>, ApiError> {
    // Unix credentials take precedence. Fallback never bypasses their hold.
    if sql::one(
        db,
        "SELECT entry_id FROM unix_identity WHERE entry_id=$1",
        vec![person.into()],
    )
    .await?
    .is_none()
    {
        return Ok(None);
    }
    if let Some(row) = sql::one(
        db,
        "SELECT material FROM unix_password WHERE entry_id=$1",
        vec![person.into()],
    )
    .await?
    {
        if auth_rate::locked(db, state, peer, auth_rate::Proof::Unix(person)).await? {
            return Ok(Some(None));
        }
        return Ok(Some(Some(Pending::Unix {
            material: row.try_get("", "material")?,
        })));
    }
    if !groups::effective_policy(db, person)
        .await?
        .allow_primary_cred_fallback
    {
        return Ok(None);
    }
    // The newest primary credential, even if held: an induced hold on it must not make
    // an older, still-valid password eligible. Fallback never grants interactive rights.
    let Some(row) = sql::one(db,"SELECT id,kind,material FROM credential WHERE person_id=$1 AND kind IN ('mfa','password') AND revoked_at IS NULL ORDER BY created_at DESC LIMIT 1",vec![person.into()]).await? else {
        return Ok(None);
    };
    let id: Uuid = row.try_get("", "id")?;
    if auth_rate::locked(db, state, peer, auth_rate::Proof::Credential(id)).await? {
        return Ok(Some(None));
    }
    Ok(Some(Some(Pending::Primary {
        id,
        kind: row.try_get("", "kind")?,
        material: row
            .try_get::<serde_json::Value>("", "material")?
            .as_str()
            .ok_or(ApiError::Unavailable)?
            .to_owned(),
    })))
}
/// Return optional service authority and limits after revalidating the source proof.
pub(super) async fn access<C: ConnectionTrait>(
    db: &C,
    identity: &Identity,
) -> Result<(Option<Access>, EffectivePolicy), ApiError> {
    match identity {
        Identity::Service(hash) => {
            let access = Operator::Service(hash.clone()).access(db).await?;
            let policy =
                groups::effective_policy(db, access.person.ok_or(ApiError::Unauthorized)?).await?;
            Ok((Some(access), policy))
        }
        Identity::Anonymous => {
            let row=sql::one(db,"SELECT id FROM service_account WHERE name='anonymous' AND deleted_at IS NULL AND (valid_from IS NULL OR valid_from<=now()) AND (expires_at IS NULL OR expires_at>now())",vec![]).await?.ok_or(ApiError::Unauthorized)?;
            Ok((
                None,
                groups::effective_policy(db, row.try_get("", "id")?).await?,
            ))
        }
        Identity::Password { person, proof } => {
            passwords_allowed(db).await?;
            sql::one(db,"SELECT id FROM person WHERE id=$1 AND deleted_at IS NULL AND (valid_from IS NULL OR valid_from<=now()) AND (expires_at IS NULL OR expires_at>now())",vec![(*person).into()]).await?.ok_or(ApiError::Unauthorized)?;
            let policy = groups::effective_policy(db, *person).await?;
            let valid=match proof{
                Proof::Unix(changed)=>sql::one(db,"SELECT entry_id FROM unix_password WHERE entry_id=$1 AND changed_at=$2",vec![(*person).into(),(*changed).into()]).await?.is_some(),
                Proof::Primary(id,digest)=>{
                    if !policy.allow_primary_cred_fallback{return Err(ApiError::Unauthorized);}
                    sql::one(db,"SELECT material FROM credential WHERE id=$1 AND person_id=$2 AND revoked_at IS NULL AND NOT EXISTS(SELECT 1 FROM unix_password WHERE entry_id=$2)",vec![(*id).into(),(*person).into()]).await?.map(|row|row.try_get::<serde_json::Value>("","material").map(|v|v.as_str().is_some_and(|v|security::token_hash(v)==*digest))).transpose()?.unwrap_or(false)
                },
                Proof::Application(id)=>sql::one(db,"SELECT p.id FROM application_password p JOIN password_application a ON a.id=p.application_id JOIN dgp_memberof($2) m ON m.id=a.allow_group WHERE p.id=$1 AND p.person_id=$2 AND p.revoked_at IS NULL AND a.deleted_at IS NULL",vec![(*id).into(),(*person).into()]).await?.is_some(),
            };
            if !valid {
                return Err(ApiError::Unauthorized);
            }
            Ok((None, policy))
        }
    }
}
/// Whoami reveals a live SPN, without treating it as authorization for other operations.
pub(super) async fn whoami(state: &AppState, identity: &Identity) -> Result<String, ApiError> {
    if matches!(identity, Identity::Anonymous) {
        return Ok(String::new());
    }
    let (access, _) = access(&state.db, identity).await?;
    let id = match identity {
        Identity::Password { person, .. } => *person,
        _ => access
            .and_then(|a| a.person)
            .ok_or(ApiError::Unauthorized)?,
    };
    let row = sql::one(
        &state.db,
        "SELECT name FROM directory_entry WHERE id=$1 AND deleted_at IS NULL",
        vec![id.into()],
    )
    .await?
    .ok_or(ApiError::Unauthorized)?;
    let host = url::Url::parse(&state.origin).map_err(|_| ApiError::Unavailable)?;
    Ok(format!(
        "u: {}@{}",
        row.try_get::<String>("", "name")?,
        host.host_str().ok_or(ApiError::Unavailable)?
    ))
}

/// Resolve a named bind's audit identity without treating that identity as proof.
pub(super) async fn audit_subject(
    state: &AppState,
    base: &str,
    dn: &str,
) -> Option<crate::observability::Subject> {
    if dn.is_empty() || dn.len() > 1024 || dn.eq_ignore_ascii_case("dn=token") {
        return None;
    }
    let (name, _) = split_dn(dn, base).ok()?;
    let name = account_name(name, &state.origin).ok()?;
    let (column, value) = crate::domain::EntrySelector::parse(&name).bind("id", "name", None);
    let row = sql::one(
        &state.db,
        &format!(
            "SELECT id FROM directory_entry WHERE kind IN ('person','service') AND {column}=$1"
        ),
        vec![value],
    )
    .await
    .ok()??;
    crate::observability::subject(&state.db, &state.origin, row.try_get("", "id").ok()?).await
}
