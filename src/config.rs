//! Fail-closed startup policy and PostgreSQL connection configuration.

use crate::migration::Migrator;
use sea_orm::DatabaseConnection;
use sea_orm_migration::MigratorTrait;
use tunnelbana_runtime::core::config::ProxyConfig;
use url::Url;

/// Require HTTPS, secure cookies, and an origin without path or credentials.
///
/// Tunnelbana proxy plugins stay disabled: DGP binds its directory-aware protocols
/// directly, with live authorization and persistent protocol state.
pub fn validate_transport(config: &ProxyConfig) -> anyhow::Result<()> {
    let origin = Url::parse(&config.base_url)?;
    anyhow::ensure!(
        origin.scheme() == "https"
            && origin.host_str().is_some()
            && origin.username().is_empty()
            && origin.password().is_none()
            && origin.path() == "/"
            && origin.query().is_none()
            && origin.fragment().is_none()
            && config.tls.is_some()
            && config.cookie_secure,
        "DGP requires a HTTPS origin, inbound TLS, and secure cookies"
    );
    anyhow::ensure!(
        config.frontends.is_empty()
            && config.backends.is_empty()
            && config.microservices.is_empty(),
        "protocol plugins require a DGP authentication adapter and are not enabled yet"
    );
    Ok(())
}

/// Build a verified-TLS database URL, percent-encoding the secret as a password.
///
/// The returned value contains a secret and must never be logged.
pub fn database_url() -> anyhow::Result<String> {
    let host = std::env::var("DGP_DB_HOST").unwrap_or_else(|_| "db".into());
    let mut url = Url::parse("postgres://dgp@db/dgp")?;
    url.set_host(Some(&host))?;
    let password = std::fs::read_to_string(std::env::var("DGP_DB_PASSWORD_FILE")?)?;
    anyhow::ensure!(!password.trim().is_empty(), "database password is empty");
    url.set_password(Some(password.trim()))
        .map_err(|()| anyhow::anyhow!("cannot set database password"))?;
    let ca = std::env::var("DGP_DB_CA_FILE")?;
    url.query_pairs_mut()
        .append_pair("sslmode", "verify-full")
        .append_pair("sslrootcert", &ca);
    Ok(url.into())
}

/// Refuse to serve against a schema that has not had all migrations applied.
pub async fn require_current_schema(db: &DatabaseConnection) -> anyhow::Result<()> {
    anyhow::ensure!(
        Migrator::get_pending_migrations(db).await?.is_empty(),
        "database schema is behind; run dgp migrate before starting the server"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Validated runtime settings still have to satisfy DGP's stronger TLS policy.
    fn configured(origin: &str, secure: bool, tls: bool) -> ProxyConfig {
        let transport = if tls {
            "\n[tls]\ncert_path = 'server.crt'\nkey_path = 'server.key'\n"
        } else {
            ""
        };
        ProxyConfig::from_str(&format!(
            "base_url = '{origin}'\nstate_encryption_key = 'test-secret-of-at-least-thirty-two-bytes'\ncookie_secure = {secure}\n{transport}"
        )).unwrap()
    }

    /// Refuse TLS termination gaps and ambiguous public origins before serving.
    #[test]
    fn mandatory_tls_policy() {
        assert!(validate_transport(&configured("https://localhost:8443", true, true)).is_ok());
        for origin in [
            "http://localhost",
            "https://localhost/path",
            "https://user@localhost",
            "https://localhost?x=1",
            "https://localhost#fragment",
        ] {
            assert!(validate_transport(&configured(origin, true, true)).is_err());
        }
        assert!(validate_transport(&configured("https://localhost", false, true)).is_err());
        assert!(validate_transport(&configured("https://localhost", true, false)).is_err());
    }
}
