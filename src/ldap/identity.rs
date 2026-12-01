//! Live LDAP identities with deliberately reduced password-bind authority.
use crate::{
    api::AppState,
    auth::{Access, Operator},
    credentials::Mfa,
    error::ApiError,
    groups,
    policy::EffectivePolicy,
    security, sql,
};
use chrono::{DateTime, Utc};
use ldap3_proto::proto::{LdapBindCred, LdapBindRequest};
use sea_orm::{ConnectionTrait, TransactionTrait};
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
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    passwords_allowed(&tx).await?;
    let row=sql::one(&tx,"SELECT id FROM person WHERE (name=$1 OR id::text=$1) AND deleted_at IS NULL AND (valid_from IS NULL OR valid_from<=now()) AND (expires_at IS NULL OR expires_at>now())",vec![name.into()]).await?.ok_or(ApiError::Unauthorized)?;
    let person: Uuid = row.try_get("", "id")?;
    let proof = if let Some(app) = application {
        let row=sql::one(&tx,"SELECT p.id FROM application_password p JOIN password_application a ON a.id=p.application_id JOIN dgp_memberof($1) m ON m.id=a.allow_group WHERE p.person_id=$1 AND p.password_hash=$2 AND p.revoked_at IS NULL AND a.name=$3 AND a.deleted_at IS NULL",vec![person.into(),security::token_hash(&password).into(),app.to_ascii_lowercase().into()]).await?.ok_or(ApiError::Unauthorized)?;
        Proof::Application(row.try_get("", "id")?)
    } else {
        // Unix credentials take precedence. Fallback never bypasses their soft lock.
        sql::one(
            &tx,
            "SELECT entry_id FROM unix_identity WHERE entry_id=$1",
            vec![person.into()],
        )
        .await?
        .ok_or(ApiError::Unauthorized)?;
        if let Some(row) = sql::one(
            &tx,
            "SELECT * FROM unix_password WHERE entry_id=$1",
            vec![person.into()],
        )
        .await?
        {
            if row
                .try_get::<Option<DateTime<Utc>>>("", "locked_until")?
                .is_some_and(|t| t > Utc::now())
            {
                return Err(ApiError::Unauthorized);
            }
            let hash = state.secrets.open(
                &format!("unix-password:{person}"),
                &row.try_get::<String>("", "material")?,
            )?;
            if !crate::unix::verify_and_upgrade(&tx, state, person, password, hash).await? {
                sql::exec(&tx,"UPDATE unix_password SET failures=CASE WHEN last_failure<now()-interval '24 hours' THEN 1 ELSE LEAST(failures+1,20) END,locked_until=now()+make_interval(secs=>CASE WHEN failures>=9 THEN 86400 ELSE power(2,LEAST(failures+1,9))::integer END),last_failure=now() WHERE entry_id=$1",vec![person.into()]).await?;
                tx.commit().await?;
                return Err(ApiError::Unauthorized);
            }
            sql::exec(&tx,"UPDATE unix_password SET failures=0,locked_until=NULL,last_failure=NULL WHERE entry_id=$1",vec![person.into()]).await?;
            Proof::Unix(row.try_get("", "changed_at")?)
        } else {
            if !groups::effective_policy(&tx, person)
                .await?
                .allow_primary_cred_fallback
            {
                return Err(ApiError::Unauthorized);
            }
            // Select the newest primary credential; fallback never grants interactive rights.
            let row=sql::one(&tx,"SELECT id,kind,material FROM credential WHERE person_id=$1 AND kind IN ('mfa','password') AND revoked_at IS NULL AND (locked_until IS NULL OR locked_until<=now()) ORDER BY created_at DESC LIMIT 1",vec![person.into()]).await?.ok_or(ApiError::Unauthorized)?;
            let id: Uuid = row.try_get("", "id")?;
            let material = row
                .try_get::<serde_json::Value>("", "material")?
                .as_str()
                .ok_or(ApiError::Unavailable)?
                .to_owned();
            let valid = if row.try_get::<String>("", "kind")? == "password" {
                crate::credentials::legacy::verify(
                    &tx,
                    state,
                    person,
                    id,
                    &serde_json::json!(material),
                    password,
                )
                .await?
            } else {
                let mfa: Mfa = state.secrets.open("mfa", &material)?;
                security::verify_password(password, mfa.password).await?
            };
            if !valid {
                sql::exec(&tx,"UPDATE credential SET failures=LEAST(failures+1,20),locked_until=now()+make_interval(secs=>CASE WHEN failures>=9 THEN 86400 ELSE power(2,failures)::integer END) WHERE id=$1",vec![id.into()]).await?;
                tx.commit().await?;
                return Err(ApiError::Unauthorized);
            }
            sql::exec(
                &tx,
                "UPDATE credential SET failures=0,locked_until=NULL WHERE id=$1",
                vec![id.into()],
            )
            .await?;
            let current: serde_json::Value = sql::one(
                &tx,
                "SELECT material FROM credential WHERE id=$1",
                vec![id.into()],
            )
            .await?
            .ok_or(ApiError::Unavailable)?
            .try_get("", "material")?;
            Proof::Primary(
                id,
                security::token_hash(current.as_str().ok_or(ApiError::Unavailable)?),
            )
        }
    };
    tx.commit().await?;
    Ok(Identity::Password { person, proof })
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
    let row=sql::one(&state.db,"SELECT id FROM directory_entry WHERE kind IN ('person','service') AND (name=$1 OR id::text=$1)",vec![name.into()]).await.ok()??;
    crate::observability::subject(&state.db, &state.origin, row.try_get("", "id").ok()?).await
}
