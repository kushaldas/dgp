//! Shared, expiring replay markers for OAuth and OpenID Federation.
//!
//! Valkey is deliberately separate from durable directory state. Every marker
//! has a protocol-derived TTL and is inserted atomically, so all application
//! replicas agree which request first consumed a one-time value.

use async_trait::async_trait;
use grindvakt::{RedisStore, TokenUseStore};

/// Valkey-backed one-time-use storage and readiness probing.
///
/// The inner Grindvakt store performs atomic `SET NX EX` operations. A separate
/// multiplexed connection is retained for health checks so readiness does not
/// create or extend replay markers.
pub struct ReplayStore {
    tokens: RedisStore,
    readiness: redis::aio::ConnectionManager,
}

impl ReplayStore {
    /// Construct a lazy Valkey connection from a Redis-compatible URL.
    ///
    /// Use [`Self::require_ready`] during server startup to turn the lazy
    /// connection into a fail-closed dependency check.
    pub fn new(url: &str) -> anyhow::Result<Self> {
        let client = redis::Client::open(url)?;
        let readiness =
            client.get_connection_manager_lazy(redis::aio::ConnectionManagerConfig::new())?;
        let tokens = RedisStore::from_client(client)?.with_key_prefix("dgp:replay:");
        Ok(Self { tokens, readiness })
    }

    /// Return whether Valkey accepts commands without mutating replay state.
    pub async fn ready(&self) -> bool {
        let mut connection = self.readiness.clone();
        redis::cmd("PING")
            .query_async::<String>(&mut connection)
            .await
            .is_ok_and(|response| response == "PONG")
    }

    /// Refuse application startup when the shared replay authority is absent.
    pub async fn require_ready(&self) -> anyhow::Result<()> {
        anyhow::ensure!(self.ready().await, "Valkey replay store is unavailable");
        Ok(())
    }
}

#[async_trait]
impl TokenUseStore for ReplayStore {
    async fn consume(&self, token_hash: &str, ttl_secs: u64) -> Result<bool, String> {
        self.tokens.consume(token_hash, ttl_secs).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reject unrelated URL schemes before the application starts serving.
    #[test]
    fn replay_store_rejects_non_valkey_urls() {
        assert!(ReplayStore::new("postgres://db/dgp").is_err());
    }
}
