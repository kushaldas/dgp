//! Standalone HTTPS relying party for checking an OAuth/OIDC client registration.
//!
//! This tool needs no directory database or bootstrap credential. Secrets and tokens
//! stay in memory; stdout contains the authorization URL and a verified summary.
use anyhow::{Context, bail, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use grindvakt::{
    AuthorizationResponseOptions, HttpClient,
    jose_rs::algorithm::JwsAlgorithm,
    parse_authorization_response_str,
    rp::{self, ClientAuth, IdTokenOptions, ProviderInfo, RpClient},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    fs::File,
    io::{BufReader, Read, Write},
    net::SocketAddr,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::sync::oneshot;
use tokio_rustls::rustls;
use tunnelbana_runtime::actix_web::{App, HttpRequest, HttpResponse, HttpServer, web};

const HELP: &str = "Usage: dgp-oidc-test --config FILE\n\nRun one HTTPS authorization-code/PKCE exchange and verify the resulting identity.\nThe TOML file supplies issuer, client_id, redirect_uri, tls_certificate and\ntls_private_key. Optional: client_secret_file, ca_path, bind, scope,\ntimeout_seconds (5..600), and legacy_crypto (RS256 instead of ES256).\nSecrets and issued tokens are never printed. See docs/integrations/oidc.rst.\n";

/// The configured callback is exact; no registration changes happen implicitly.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    issuer: String,
    client_id: String,
    redirect_uri: String,
    tls_certificate: PathBuf,
    tls_private_key: PathBuf,
    client_secret_file: Option<PathBuf>,
    ca_path: Option<PathBuf>,
    bind: Option<SocketAddr>,
    #[serde(default = "default_scope")]
    scope: String,
    #[serde(default = "default_timeout")]
    timeout_seconds: u64,
    #[serde(default)]
    legacy_crypto: bool,
}
fn default_scope() -> String {
    "openid profile".into()
}
fn default_timeout() -> u64 {
    300
}

/// Read bounded regular files; private keys and client secrets cannot be group/world-readable.
fn read(path: &Path, private: bool) -> anyhow::Result<Vec<u8>> {
    let file = File::open(path).context("could not open configured file")?;
    let metadata = file.metadata()?;
    ensure!(metadata.is_file(), "configured path must be a regular file");
    if private {
        ensure!(
            metadata.permissions().mode() & 0o077 == 0,
            "secret files must not be readable by group or others"
        );
    }
    let mut bytes = Vec::new();
    file.take(65537).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= 65536, "configured file exceeds 64 KiB");
    Ok(bytes)
}

/// A single browser-bound ceremony; a verified callback can claim it only once.
struct Ceremony {
    provider: ProviderInfo,
    client: RpClient,
    http: Arc<dyn HttpClient>,
    callback: url::Url,
    state: String,
    nonce: String,
    verifier: String,
    require_issuer: bool,
    algorithm: JwsAlgorithm,
    claimed: AtomicBool,
    completion: Mutex<Option<oneshot::Sender<Result<Value, &'static str>>>>,
}

/// Render fixed text only. Neither upstream errors nor callback secrets enter the page.
fn page(status: u16, message: &str) -> HttpResponse {
    HttpResponse::build(tunnelbana_runtime::actix_web::http::StatusCode::from_u16(status).unwrap_or(tunnelbana_runtime::actix_web::http::StatusCode::BAD_REQUEST))
        .insert_header(("Cache-Control","no-store"))
        .insert_header(("Referrer-Policy","no-referrer"))
        .insert_header(("X-Content-Type-Options","nosniff"))
        .insert_header(("Content-Security-Policy","default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'"))
        .content_type("text/html; charset=utf-8")
        .body(format!("<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>DGP OIDC test</title><style>body{{background:white;color:#18232b;font:18px system-ui;margin:4rem auto;padding:0 1.5rem;max-width:40rem}}h1{{font-size:2rem}}</style><h1>OIDC registration test</h1><p>{message}</p><p>Return to the terminal for the result.</p></html>"))
}

/// Verify the code exchange with fresh provider keys and exact issuer/audience/nonce bindings.
async fn verify(ceremony: &Ceremony, code: &str) -> Result<Value, &'static str> {
    let tokens = rp::exchange_code(
        &ceremony.http,
        &ceremony.provider,
        &ceremony.client,
        code,
        Some(&ceremony.verifier),
    )
    .await
    .map_err(|_| "token exchange failed")?;
    let keys = rp::fetch_jwks(
        &ceremony.http,
        ceremony
            .provider
            .jwks_uri
            .as_deref()
            .ok_or("provider has no signing keys endpoint")?,
        &ceremony.provider.issuer,
    )
    .await
    .map_err(|_| "signing keys could not be fetched")?;
    let claims = rp::verify_id_token_with(
        &keys,
        &tokens.id_token,
        &ceremony.provider.issuer,
        &ceremony.client.client_id,
        Some(&ceremony.nonce),
        &[ceremony.algorithm],
        &[],
        &IdTokenOptions::new()
            .with_leeway(5)
            .with_access_token(&tokens.access_token)
            .with_authorization_code(code),
    )
    .map_err(|_| "ID token verification failed")?;
    let subject = claims.sub.ok_or("ID token has no subject")?;
    let userinfo = if let Some(endpoint) = &ceremony.provider.userinfo_endpoint {
        rp::fetch_userinfo(
            &ceremony.http,
            endpoint,
            &tokens.access_token,
            &subject,
            &ceremony.provider.issuer,
        )
        .await
        .map_err(|_| "userinfo verification failed")?;
        true
    } else {
        false
    };
    let scope = tokens
        .raw
        .get("scope")
        .and_then(Value::as_str)
        .unwrap_or(&ceremony.client.scope);
    Ok(
        json!({"verified":true,"issuer":ceremony.provider.issuer,"subject":subject,"client_id":ceremony.client.client_id,"scope":scope,"userinfo_verified":userinfo,"id_token_algorithm":if ceremony.algorithm==JwsAlgorithm::RS256 {"RS256"} else {"ES256"}}),
    )
}

/// Reject unrelated or tampered callbacks without consuming the legitimate ceremony.
async fn callback(ceremony: web::Data<Ceremony>, request: HttpRequest) -> HttpResponse {
    // HTTP/2 carries the authority in the URI, while HTTP/1 uses Host.
    // Never use proxy-forwarded host headers to establish the callback origin.
    let authority = request
        .uri()
        .authority()
        .map(|value| value.as_str())
        .or_else(|| {
            request
                .headers()
                .get("host")
                .and_then(|value| value.to_str().ok())
        });
    let valid_host = authority
        .and_then(|host| url::Url::parse(&format!("https://{host}")).ok())
        .is_some_and(|url| {
            url.username().is_empty()
                && url.password().is_none()
                && url.origin() == ceremony.callback.origin()
        });
    if !valid_host
        || request.path() != ceremony.callback.path()
        || request.query_string().len() > 16384
    {
        return page(400, "This is not the configured callback.");
    }
    let Ok(response) = parse_authorization_response_str(
        request.query_string(),
        &AuthorizationResponseOptions::new(),
    ) else {
        return page(400, "The callback parameters are invalid.");
    };
    if !response.matches_state(&ceremony.state, true)
        || !response.matches_iss(&ceremony.provider.issuer, ceremony.require_issuer)
    {
        return page(400, "The callback does not match this sign-in request.");
    }
    if ceremony.claimed.swap(true, Ordering::SeqCst) {
        return page(409, "This sign-in request has already been processed.");
    }
    let result = if response.is_error() {
        Err("authorization was declined or failed")
    } else if let Some(code) = response.code() {
        verify(&ceremony, code).await
    } else {
        Err("authorization response has no code")
    };
    let success = result.is_ok();
    if let Ok(mut sender) = ceremony.completion.lock()
        && let Some(sender) = sender.take()
    {
        let _ = sender.send(result);
    }
    if success {
        page(200, "The provider response was verified successfully.")
    } else {
        page(400, "The provider response could not be verified.")
    }
}

/// Start the local TLS callback before showing the authorization URL, then stop after one result.
async fn run(path: &Path) -> anyhow::Result<()> {
    let config: Config = toml::from_str(std::str::from_utf8(&read(path, false)?)?)
        .context("invalid OIDC tester configuration")?;
    ensure!(
        (5..=600).contains(&config.timeout_seconds),
        "timeout_seconds must be 5..600"
    );
    ensure!(
        !config.client_id.is_empty()
            && config.client_id.len() <= 256
            && !config.client_id.chars().any(char::is_control),
        "invalid client_id"
    );
    ensure!(
        config.scope.len() <= 4096 && config.scope.split_whitespace().any(|s| s == "openid"),
        "scope must include openid"
    );
    let issuer = url::Url::parse(&config.issuer)?;
    ensure!(issuer.scheme() == "https", "issuer must use HTTPS");
    let redirect = url::Url::parse(&config.redirect_uri)?;
    ensure!(
        redirect.scheme() == "https"
            && redirect.host_str().is_some()
            && redirect.username().is_empty()
            && redirect.password().is_none()
            && redirect.fragment().is_none()
            && redirect.query().is_none(),
        "redirect_uri must be an HTTPS callback without query, fragment or credentials"
    );
    let bind = config.bind.unwrap_or_else(|| {
        SocketAddr::from((
            [127, 0, 0, 1],
            redirect.port_or_known_default().unwrap_or(443),
        ))
    });
    let _ = rustls::crypto::ring::default_provider().install_default();
    let http = dgp::outbound::client(config.ca_path.as_deref())?;
    let metadata = rp::discover(&http, &config.issuer)
        .await
        .map_err(|_| anyhow::anyhow!("provider discovery failed"))?;
    let require_issuer = metadata
        .extra
        .get("authorization_response_iss_parameter_supported")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let provider = ProviderInfo::from(metadata);
    let auth = if let Some(path) = config.client_secret_file {
        let secret =
            String::from_utf8(read(&path, true)?).context("client secret must be UTF-8")?;
        let secret = secret.trim_end_matches(['\r', '\n']).to_owned();
        ensure!(
            !secret.is_empty() && secret.len() <= 4096,
            "invalid client secret length"
        );
        ClientAuth::ClientSecretBasic(secret)
    } else {
        ClientAuth::None
    };
    let client = RpClient {
        client_id: config.client_id,
        redirect_uri: config.redirect_uri.clone(),
        auth,
        scope: config.scope,
    };
    let state = dgp::security::token().map_err(|_| anyhow::anyhow!("randomness unavailable"))?;
    let nonce = dgp::security::token().map_err(|_| anyhow::anyhow!("randomness unavailable"))?;
    let verifier = dgp::security::token().map_err(|_| anyhow::anyhow!("randomness unavailable"))?;
    let challenge = URL_SAFE_NO_PAD.encode(ring::digest::digest(
        &ring::digest::SHA256,
        verifier.as_bytes(),
    ));
    let authorization =
        rp::authorization_url(&provider, &client, &state, &nonce, Some(&challenge), &[])
            .map_err(|_| anyhow::anyhow!("provider or authorization configuration is invalid"))?;
    let certs = rustls_pemfile::certs(&mut BufReader::new(
        read(&config.tls_certificate, false)?.as_slice(),
    ))
    .collect::<Result<Vec<_>, _>>()?;
    let key = rustls_pemfile::private_key(&mut BufReader::new(
        read(&config.tls_private_key, true)?.as_slice(),
    ))?
    .context("TLS private key is missing")?;
    let tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    let (sender, receiver) = oneshot::channel();
    let data = web::Data::new(Ceremony {
        provider,
        client,
        http,
        callback: redirect,
        state,
        nonce,
        verifier,
        require_issuer,
        algorithm: if config.legacy_crypto {
            JwsAlgorithm::RS256
        } else {
            JwsAlgorithm::ES256
        },
        claimed: AtomicBool::new(false),
        completion: Mutex::new(Some(sender)),
    });
    let server = HttpServer::new(move || {
        App::new()
            .app_data(data.clone())
            .default_service(web::get().to(callback))
    })
    .workers(1)
    .shutdown_timeout(3)
    .bind_rustls_0_23(bind, tls)?
    .run();
    let handle = server.handle();
    println!(
        "{}",
        json!({"authorization_url":authorization,"redirect_uri":config.redirect_uri})
    );
    std::io::stdout().flush()?;
    // Keep polling the server while waiting for graceful shutdown acknowledgments.
    let mut server = tunnelbana_runtime::actix_web::rt::spawn(server);
    let result = tokio::select! {
        result=&mut server=>{
            result.context("callback server task failed")??;
            bail!("callback server stopped before verification");
        },
        result=receiver=>result.unwrap_or(Err("callback verification was interrupted")),
        _=tokio::time::sleep(Duration::from_secs(config.timeout_seconds))=>Err("callback timed out"),
    };
    handle.stop(true).await;
    server.await.context("callback server task failed")??;
    match result {
        Ok(report) => {
            println!("{report}");
            Ok(())
        }
        Err(error) => bail!("{error}"),
    }
}

/// Keep application secrets, configuration and databases entirely out of this executable.
fn main() -> anyhow::Result<()> {
    let arguments = std::env::args().skip(1).collect::<Vec<_>>();
    if matches!(arguments.as_slice(),[flag] if flag=="--help" || flag=="-h") {
        print!("{HELP}");
        return Ok(());
    }
    if matches!(arguments.as_slice(),[flag] if flag=="--version") {
        println!("dgp-oidc-test {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    let [flag, path] = arguments.as_slice() else {
        bail!("{HELP}");
    };
    ensure!(flag == "--config", "{HELP}");
    tunnelbana_runtime::actix_web::rt::System::new().block_on(run(Path::new(path)))
}
