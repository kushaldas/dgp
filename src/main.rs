//! Start the DGP identity directory using Tunnelbana's reusable server.

use dgp::{api, auth::BootstrapToken, config, migration::Migrator};
use sea_orm::{ConnectOptions, Database};
use sea_orm_migration::MigratorTrait;
use std::time::Duration;
use tunnelbana_runtime::{ServerBuilder, actix_web::web, core::config::ProxyConfig};

/// Create the Actix system through Tunnelbana's re-exported runtime.
fn main() -> anyhow::Result<()> {
    tunnelbana_runtime::actix_web::rt::System::new().block_on(run())
}

/// Validate transport and secrets before connecting or accepting requests.
async fn run() -> anyhow::Result<()> {
    let path = std::env::var("DGP_CONFIG").unwrap_or_else(|_| "/app/config/server.toml".into());
    let config = ProxyConfig::load(&path)?;
    config::validate_transport(&config)?;
    let token_path = std::env::var("DGP_BOOTSTRAP_TOKEN_FILE")?;
    let token = BootstrapToken::parse(&std::fs::read_to_string(token_path)?)?;
    let mut options = ConnectOptions::new(config::database_url()?);
    options
        .max_connections(10)
        .connect_timeout(Duration::from_secs(5))
        .acquire_timeout(Duration::from_secs(5))
        .sqlx_logging(false);
    let db = Database::connect(options).await?;
    // Schema changes have an explicit command so app restarts never race DDL.
    if std::env::args().nth(1).as_deref() == Some("migrate") {
        Migrator::up(&db, None).await?;
        return Ok(());
    }
    config::require_current_schema(&db).await?;
    let state = web::Data::new(api::AppState { db, token });
    ServerBuilder::new()
        .configure_routes(move |routes| {
            routes.app_data(state.clone());
            api::configure(routes);
        })
        .bind(std::env::var("DGP_BIND").unwrap_or_else(|_| "0.0.0.0:8443".into()))
        .initialize_tracing()
        .run(path)
        .await
}
