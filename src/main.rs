//! Start the DGP identity directory using Tunnelbana's reusable server.

use dgp::{api, auth::BootstrapToken, config};
use sea_orm::{ConnectOptions, Database};
use std::{sync::Arc, time::Duration};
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
    let telemetry = dgp::observability::initialize(&path)?;
    let token_path = std::env::var("DGP_BOOTSTRAP_TOKEN_FILE")?;
    let token = BootstrapToken::parse(&std::fs::read_to_string(token_path)?)?;
    let mut options = ConnectOptions::new(config::database_url()?);
    options
        .max_connections(10)
        .connect_timeout(Duration::from_secs(5))
        .acquire_timeout(Duration::from_secs(5))
        .sqlx_logging(false);
    let db = Database::connect(options).await?;
    let origin = std::env::var("DGP_ORIGIN").unwrap_or_else(|_| config.base_url.clone());
    let origin_url = url::Url::parse(&origin)?;
    anyhow::ensure!(
        origin_url.scheme() == "https"
            && origin_url.host_str().is_some()
            && origin_url.username().is_empty()
            && origin_url.password().is_none()
            && origin_url.path() == "/"
            && origin_url.query().is_none()
            && origin_url.fragment().is_none(),
        "DGP_ORIGIN must be an HTTPS origin"
    );
    let origin = origin_url.origin().ascii_serialization();
    let arguments = std::env::args().skip(1).collect::<Vec<_>>();
    if !arguments.is_empty() && arguments != ["serve"] {
        return dgp::maintenance::command(&db, &arguments, &origin).await;
    }
    config::require_current_schema(&db).await?;
    dgp::maintenance::verify_origin(&db, &origin).await?;
    let replay = Arc::new(dgp::replay::ReplayStore::new(
        &std::env::var("DGP_VALKEY_URL").unwrap_or_else(|_| "redis://valkey/".into()),
    )?);
    replay.require_ready().await?;
    let webauthn = webauthn_rs::WebauthnBuilder::new(
        origin_url
            .host_str()
            .ok_or_else(|| anyhow::anyhow!("origin host required"))?,
        &origin_url,
    )?
    .rp_name("DGP")
    .build()?;
    let secrets =
        dgp::security::Secrets::new(&std::fs::read(std::env::var("DGP_STATE_KEY_FILE")?)?)?;
    let override_css = match std::env::var("DGP_CSS_OVERRIDE") {
        Ok(path) => std::fs::read_to_string(path)?,
        Err(_) => String::new(),
    };
    anyhow::ensure!(
        override_css.len() <= 65536,
        "CSS override must be at most 64 KiB"
    );
    let state = web::Data::new(api::AppState {
        db,
        token,
        secrets,
        replay,
        origin,
        override_css,
        webauthn,
        migration_path: dgp::declarative::configured_path(&path)?,
    });
    // Assertions must finish before either protocol accepts traffic. Each file's
    // digest commits with its changes, so restart never repeats unchanged work.
    dgp::declarative::apply(&state, None).await?;
    let mut reload_signal = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;
    let reload_state = state.clone();
    let reload = async move {
        while reload_signal.recv().await.is_some() {
            match dgp::declarative::apply(&reload_state, None).await {
                Ok(applied) => tracing::info!(applied, "Entry assertions reloaded"),
                Err(_) => {
                    tracing::error!("Entry assertion reload failed; failing file rolled back")
                }
            }
        }
        anyhow::bail!("reload signal stream ended")
    };
    let ldap = match std::env::var("DGP_LDAP_BIND") {
        Ok(address) if !address.is_empty() => Some(
            dgp::ldap::Gateway::prepare(
                &state,
                &address,
                config
                    .tls
                    .as_ref()
                    .ok_or_else(|| anyhow::anyhow!("LDAP requires TLS"))?,
            )
            .await?,
        ),
        _ => None,
    };
    let ldap_state = state.clone();
    let http = ServerBuilder::new()
        .configure_routes(move |routes| {
            routes.app_data(state.clone());
            api::configure(routes);
        })
        .bind(std::env::var("DGP_BIND").unwrap_or_else(|_| "0.0.0.0:8443".into()))
        .run(path);
    let result = match ldap {
        Some(ldap) => {
            tokio::select! { result = http => result, result = ldap.run(ldap_state) => result, result = reload => result }
        }
        None => tokio::select! { result = http => result, result = reload => result },
    };
    telemetry.shutdown().await;
    result
}
