//! Shared, durable admission control for local authentication proofs.

use crate::{api::AppState, error::ApiError, sql};
use sea_orm::DatabaseTransaction;
use std::net::{IpAddr, Ipv6Addr};
use uuid::Uuid;

// The domain-wide count only raises an alert: a hard deny would let a handful of
// addresses refuse every password login, Unix authentication and LDAP bind.
const GLOBAL_ALERT: i32 = 5_000;
// Shared gateways and NATs may legitimately authenticate many distinct accounts.
const PEER_LIMIT: i32 = 1_000;
const PEER_ACCOUNT_LIMIT: i32 = 20;
// Ceremonies against one account from all peers only raise an alert: any stranger can
// generate them, so denying would hand out a targeted lockout.
const ACCOUNT_ALERT: i32 = 100;
const BACKOFF_CAP: i64 = 300;
const FAILURE_CAP: i32 = 20;

/// Group addresses one party is likely to control: an IPv6 /64 is a single subscriber.
pub(crate) fn peer_key(peer: IpAddr) -> IpAddr {
    match peer {
        IpAddr::V4(_) => peer,
        IpAddr::V6(address) => match address.to_ipv4_mapped() {
            Some(mapped) => IpAddr::V4(mapped),
            None => IpAddr::V6(Ipv6Addr::from(u128::from(address) & !u128::from(u64::MAX))),
        },
    }
}

/// Delay after the `failures`th consecutive failure: 2, 4, 8 ... seconds, capped.
pub(crate) fn backoff(failures: i32) -> i64 {
    if failures <= 0 {
        return 0;
    }
    (2_i64 << (failures - 1).min(30)).min(BACKOFF_CAP)
}

/// Bucket counts for one ceremony; the global and account counts never deny.
struct Counts {
    global: i32,
    peer: i32,
    peer_account: i32,
    account: i32,
}

impl Counts {
    fn allowed(&self) -> bool {
        self.peer <= PEER_LIMIT && self.peer_account <= PEER_ACCOUNT_LIMIT
    }

    /// Alert once per window when the domain-wide volume crosses the threshold.
    fn global_alert(&self) -> bool {
        self.global == GLOBAL_ALERT + 1
    }

    /// Alert once per window when one account is attempted unusually often.
    fn account_alert(&self) -> bool {
        self.account == ACCOUNT_ALERT + 1
    }
}

/// Count one authentication ceremony without storing a network address or account name.
///
/// The caller must commit the transaction even when this returns `false`; otherwise the
/// rejected attempt would roll back its own rate-limit evidence. Commit promptly: the
/// shared counter rows stay locked until then.
pub(crate) async fn admit(
    tx: &DatabaseTransaction,
    state: &AppState,
    peer: Option<IpAddr>,
    account: Uuid,
) -> Result<bool, ApiError> {
    let peer = peer_hash(state, peer);
    let account = state
        .secrets
        .name_hash(&format!("authentication-account:{account}"));
    let counts = Counts {
        global: count(tx, "global".into()).await?,
        peer: count(tx, format!("peer:{peer}")).await?,
        peer_account: count(tx, format!("peer-account:{peer}:{account}")).await?,
        account: count(tx, format!("account:{account}")).await?,
    };
    if counts.global_alert() {
        tracing::warn!(
            limit = GLOBAL_ALERT,
            "Domain-wide authentication volume exceeded the alert threshold"
        );
    }
    if counts.account_alert() {
        // The keyed digest correlates repeats without logging the account itself.
        tracing::warn!(
            limit = ACCOUNT_ALERT,
            account = %account,
            "Authentication attempts against one account exceeded the alert threshold"
        );
    }
    // Per-peer failure holds outlive the one-minute admission windows.
    sql::exec(
        tx,
        "DELETE FROM authentication_attempt WHERE window_start<clock_timestamp()-CASE WHEN bucket LIKE 'backoff:%' THEN interval '1 hour' ELSE interval '2 minutes' END",
        vec![],
    )
    .await?;
    Ok(counts.allowed())
}

/// Opaque, keyed peer identity; IPv6 peers are aggregated by /64.
fn peer_hash(state: &AppState, peer: Option<IpAddr>) -> String {
    let peer = peer.map_or_else(|| "unknown".to_owned(), |value| peer_key(value).to_string());
    state
        .secrets
        .name_hash(&format!("authentication-peer:{peer}"))
}

/// Advance one fixed-window bucket under the caller's authentication transaction.
async fn count(tx: &DatabaseTransaction, bucket: String) -> Result<i32, ApiError> {
    let row=sql::one(tx,"INSERT INTO authentication_attempt(bucket,window_start,attempts) VALUES($1,clock_timestamp(),1) ON CONFLICT(bucket) DO UPDATE SET attempts=CASE WHEN authentication_attempt.window_start<=clock_timestamp()-interval '1 minute' THEN 1 ELSE LEAST(authentication_attempt.attempts+1,1000000) END,window_start=CASE WHEN authentication_attempt.window_start<=clock_timestamp()-interval '1 minute' THEN clock_timestamp() ELSE authentication_attempt.window_start END RETURNING attempts",vec![bucket.into()]).await?.ok_or(ApiError::Unavailable)?;
    Ok(row.try_get::<i32>("", "attempts")?)
}

/// Result of a password check performed without holding any database lock.
pub(crate) enum Verdict {
    Invalid,
    /// Correct; carries replacement sealed material when a legacy hash must be upgraded.
    Valid(Option<String>),
}

/// Spend the same Argon2id work as a real check when no account or proof exists,
/// so response timing does not reveal which names hold a password.
pub(crate) async fn decoy(password: String) -> Result<(), ApiError> {
    // Base64url of 16 and 32 zero bytes: well-formed, and matches no real password.
    crate::security::verify_password(
        password,
        crate::security::PasswordHash::Native {
            salt: "AAAAAAAAAAAAAAAAAAAAAA".into(),
            hash: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
        },
    )
    .await
    .map(|_| ())
}

/// Scope of the account-wide streak; base64url peer digests never contain ':'.
const ACCOUNT_SCOPE: &str = "account:second-factor";

/// A password-bearing proof whose consecutive failures are counted.
#[derive(Clone, Copy)]
pub(crate) enum Proof {
    /// An interactive or LDAP-fallback credential row.
    Credential(Uuid),
    /// A machine password row.
    Unix(Uuid),
}

impl Proof {
    fn table(self) -> (&'static str, &'static str, Uuid) {
        match self {
            Self::Credential(id) => ("credential", "id", id),
            Self::Unix(id) => ("unix_password", "entry_id", id),
        }
    }

    /// Failure streak storage: per peer, or `ACCOUNT_SCOPE` for the account-wide streak.
    fn bucket(self, state: &AppState, scope: &str) -> String {
        let (table, _, id) = self.table();
        format!(
            "backoff:{}",
            state
                .secrets
                .name_hash(&format!("authentication-backoff:{table}:{id}:{scope}"))
        )
    }

    fn peer_bucket(self, state: &AppState, peer: Option<IpAddr>) -> String {
        self.bucket(state, &peer_hash(state, peer))
    }
}

/// Whether a hold applies: the account-wide one, or this peer's own failure streak.
/// A peer streak is only honored while the proof still has unreset failures, so
/// success, an administrator soft-lock reset or a password change clear it as well.
fn held(failures: i32, account: bool, peer: Option<(i32, f64)>) -> bool {
    account
        || (failures > 0
            && peer.is_some_and(|(attempts, elapsed)| elapsed < backoff(attempts) as f64))
}

/// Check the hold for a peer before spending password-hash work or issuing a session.
pub(crate) async fn locked(
    tx: &DatabaseTransaction,
    state: &AppState,
    peer: Option<IpAddr>,
    proof: Proof,
) -> Result<bool, ApiError> {
    let (table, key, id) = proof.table();
    let Some(row) = sql::one(
        tx,
        &format!(
            "SELECT t.failures,COALESCE(t.locked_until>now(),false) AS held,a.attempts,EXTRACT(EPOCH FROM clock_timestamp()-a.window_start)::float8 AS elapsed FROM {table} t LEFT JOIN authentication_attempt a ON a.bucket=$2 WHERE t.{key}=$1"
        ),
        vec![id.into(), proof.peer_bucket(state, peer).into()],
    )
    .await?
    else {
        return Ok(true);
    };
    let attempts: Option<i32> = row.try_get("", "attempts")?;
    let elapsed: Option<f64> = row.try_get("", "elapsed")?;
    Ok(held(
        row.try_get("", "failures")?,
        row.try_get("", "held")?,
        attempts.zip(elapsed),
    ))
}

/// Record one failed proof and escalate this peer's hold at once.
///
/// `second_factor` marks a failed second factor from a caller who proved the correct
/// password. Only such failures escalate the account-wide hold that applies to every
/// peer: a stranger without the password cannot trigger it, while online guessing of
/// TOTP against a known password is throttled however many addresses it uses.
pub(crate) async fn fail(
    tx: &DatabaseTransaction,
    state: &AppState,
    peer: Option<IpAddr>,
    proof: Proof,
    second_factor: bool,
) -> Result<(), ApiError> {
    let (table, key, id) = proof.table();
    let extra = if matches!(proof, Proof::Unix(_)) {
        ",last_failure=now()"
    } else {
        ""
    };
    let Some(row) = sql::one(
        tx,
        &format!(
            "UPDATE {table} SET failures=LEAST(failures+1,{FAILURE_CAP}){extra} WHERE {key}=$1 RETURNING failures"
        ),
        vec![id.into()],
    )
    .await?
    else {
        return Ok(());
    };
    // A new streak (after success, reset or password change) restarts every escalation.
    let restart = row.try_get::<i32>("", "failures")? == 1;
    streak(tx, proof.peer_bucket(state, peer), restart).await?;
    if second_factor {
        let failures = streak(tx, proof.bucket(state, ACCOUNT_SCOPE), restart).await?;
        sql::exec(
            tx,
            &format!(
                "UPDATE {table} SET locked_until=now()+make_interval(secs=>$2) WHERE {key}=$1"
            ),
            vec![id.into(), (backoff(failures) as f64).into()],
        )
        .await?;
    }
    Ok(())
}

/// Extend one failure streak and return its length.
async fn streak(tx: &DatabaseTransaction, bucket: String, restart: bool) -> Result<i32, ApiError> {
    let row=sql::one(tx,&format!("INSERT INTO authentication_attempt(bucket,window_start,attempts) VALUES($1,clock_timestamp(),1) ON CONFLICT(bucket) DO UPDATE SET attempts=CASE WHEN $2 THEN 1 ELSE LEAST(authentication_attempt.attempts+1,{FAILURE_CAP}) END,window_start=clock_timestamp() RETURNING attempts"),vec![bucket.into(),restart.into()]).await?.ok_or(ApiError::Unavailable)?;
    Ok(row.try_get("", "attempts")?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv6_peers_are_aggregated_by_prefix() {
        let a: IpAddr = "2001:db8:1:2:aaaa::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:ffff:ffff:ffff:ffff".parse().unwrap();
        let other: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        assert_eq!(peer_key(a), peer_key(b));
        assert_eq!(peer_key(a), "2001:db8:1:2::".parse::<IpAddr>().unwrap());
        assert_ne!(peer_key(a), peer_key(other));
    }

    #[test]
    fn ipv4_peers_keep_full_address_and_mapped_forms_match() {
        let v4: IpAddr = "192.0.2.7".parse().unwrap();
        let mapped: IpAddr = "::ffff:192.0.2.7".parse().unwrap();
        assert_eq!(peer_key(v4), v4);
        assert_eq!(peer_key(mapped), v4);
        assert_ne!(peer_key("192.0.2.8".parse().unwrap()), peer_key(v4));
    }

    #[test]
    fn global_and_account_volume_alert_without_denying() {
        let mut counts = Counts {
            global: GLOBAL_ALERT * 10,
            peer: 1,
            peer_account: 1,
            account: ACCOUNT_ALERT * 10,
        };
        assert!(counts.allowed());
        assert!(!counts.global_alert() && !counts.account_alert());
        counts.global = GLOBAL_ALERT + 1;
        counts.account = ACCOUNT_ALERT + 1;
        assert!(counts.global_alert() && counts.account_alert());
        counts.global = GLOBAL_ALERT;
        counts.account = ACCOUNT_ALERT;
        assert!(!counts.global_alert() && !counts.account_alert());
    }

    #[test]
    fn peer_buckets_still_deny() {
        let ok = || Counts {
            global: 1,
            peer: PEER_LIMIT,
            peer_account: PEER_ACCOUNT_LIMIT,
            account: 1,
        };
        assert!(ok().allowed());
        let mut counts = ok();
        counts.peer += 1;
        assert!(!counts.allowed());
        let mut counts = ok();
        counts.peer_account += 1;
        assert!(!counts.allowed());
    }

    #[test]
    fn backoff_doubles_and_caps() {
        assert_eq!(backoff(0), 0);
        assert_eq!(backoff(-3), 0);
        assert_eq!(backoff(1), 2);
        assert_eq!(backoff(2), 4);
        assert_eq!(backoff(5), 32);
        assert_eq!(backoff(8), 256);
        assert_eq!(backoff(9), BACKOFF_CAP);
        assert_eq!(backoff(FAILURE_CAP), BACKOFF_CAP);
        assert_eq!(backoff(i32::MAX), BACKOFF_CAP);
    }

    #[tokio::test]
    async fn decoy_hash_is_well_formed() {
        decoy("not a password".into()).await.unwrap();
    }

    #[test]
    fn mfa_material_is_bound_to_its_credential() {
        use crate::credentials::Mfa;
        let secrets = crate::security::Secrets::new(&[7; 32]).unwrap();
        let mfa = || Mfa {
            password: crate::security::PasswordHash::Native {
                salt: "s".into(),
                hash: "h".into(),
            },
            password_length: 12,
            secret: "JBSWY3DPEHPK3PXP".into(),
            recovery: vec![],
        };
        let (first, second) = (Uuid::new_v4(), Uuid::new_v4());
        let sealed = mfa().seal(&secrets, first).unwrap();
        assert_eq!(
            Mfa::open(&secrets, first, &sealed).unwrap().password_length,
            12
        );
        assert!(Mfa::open(&secrets, second, &sealed).is_err());
        // Material sealed before credential binding stays readable.
        let legacy = secrets.seal("mfa", &mfa()).unwrap();
        assert!(Mfa::open(&secrets, second, &legacy).is_ok());
    }

    #[test]
    fn peer_hold_requires_live_streak() {
        assert!(held(0, true, None));
        assert!(held(1, false, Some((1, 1.0))));
        assert!(!held(1, false, Some((1, 2.5))));
        assert!(held(3, false, Some((3, 7.0))));
        // Reset or success zeroes failures, which voids stale peer streaks.
        assert!(!held(0, false, Some((5, 1.0))));
        assert!(!held(4, false, None));
    }
}
