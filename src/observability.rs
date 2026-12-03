//! Metadata-only request tracing and a separate JSON authentication-denial stream.
use crate::sql;
use chrono::Utc;
use futures_util::future::{LocalBoxFuture, Ready, ready};
use opentelemetry::{propagation::Extractor, trace::TracerProvider as _};
use opentelemetry_otlp::{WithExportConfig, WithTonicConfig};
use opentelemetry_sdk::{Resource, propagation::TraceContextPropagator, trace::SdkTracerProvider};
use sea_orm::ConnectionTrait;
use serde::Deserialize;
use std::{
    io::Write,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tracing::Instrument;
use tracing_opentelemetry::OpenTelemetrySpanExt;
use tracing_subscriber::{EnvFilter, Layer, layer::SubscriberExt, util::SubscriberInitExt};
use tunnelbana_runtime::actix_web::{
    Error, HttpMessage, HttpRequest,
    dev::{Service, ServiceRequest, ServiceResponse, Transform},
    http::header::HeaderMap,
};
use uuid::Uuid;

/// Validated database identity; callers never populate this from submitted names.
#[derive(Clone, serde::Serialize)]
pub struct Subject {
    /// Immutable account identifier.
    pub uuid: Uuid,
    /// Current canonical service principal name.
    pub spn: String,
}
#[derive(Clone, Default)]
struct AuditSubject(Arc<Mutex<Option<Subject>>>);

/// Resolve an existing identity without trusting a client-supplied display value.
pub async fn subject<C: ConnectionTrait>(db: &C, origin: &str, id: Uuid) -> Option<Subject> {
    let row = sql::one(
        db,
        "SELECT name FROM directory_entry WHERE id=$1",
        vec![id.into()],
    )
    .await
    .ok()??;
    let name: String = row.try_get("", "name").ok()?;
    let domain = url::Url::parse(origin).ok()?.host_str()?.to_owned();
    Some(Subject {
        uuid: id,
        spn: format!("{name}@{domain}"),
    })
}
/// Attach only an identity resolved from authoritative storage to the request audit.
pub async fn mark<C: ConnectionTrait>(request: &HttpRequest, db: &C, origin: &str, id: Uuid) {
    let value = subject(db, origin, id).await;
    if let Some(slot) = request.extensions().get::<AuditSubject>()
        && let Ok(mut entry) = slot.0.lock()
    {
        *entry = value;
    }
}
/// Write one complete JSON object to stdout; normal diagnostics use stderr.
pub fn denied(protocol: &str, source: Option<SocketAddr>, subject: Option<&Subject>) {
    let event = serde_json::json!({"event":"authentication_denied","timestamp":Utc::now().to_rfc3339(),"protocol":protocol,"source":source.map(|s|s.to_string()),"account_uuid":subject.map(|s|s.uuid),"spn":subject.map(|s|s.spn.as_str())});
    if writeln!(std::io::stdout().lock(), "{event}").is_err() {
        tracing::error!("Authentication audit output failed");
    }
}

/// Own the exporter until all protocol listeners stop, then flush pending spans.
pub struct Telemetry(Option<SdkTracerProvider>);
impl Telemetry {
    /// Drain the bounded export queue off the request runtime during shutdown.
    pub async fn shutdown(self) {
        if let Some(provider) = self.0 {
            let _ = tokio::task::spawn_blocking(move || {
                provider.shutdown_with_timeout(Duration::from_secs(5))
            })
            .await;
        }
    }
}
/// Install DGP's subscriber before startup migrations; no secrets enter span fields.
pub fn initialize(path: &str) -> anyhow::Result<Telemetry> {
    #[derive(Deserialize, Default)]
    struct Settings {
        log_level: Option<String>,
        otel_grpc_endpoint: Option<String>,
        #[serde(default)]
        logging: Logging,
    }
    #[derive(Deserialize, Default)]
    struct Logging {
        level: Option<String>,
        format: Option<String>,
    }
    let settings: Settings = toml::from_str(&std::fs::read_to_string(path)?)?;
    let level = std::env::var("DGP_LOG_LEVEL")
        .ok()
        .or(settings.log_level)
        .or(settings.logging.level)
        .unwrap_or_else(|| "info".into());
    let filter = EnvFilter::try_new(level)?;
    let endpoint = [
        "DGP_OTEL_EXPORTER_OTLP_ENDPOINT",
        "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
        "OTEL_EXPORTER_OTLP_ENDPOINT",
    ]
    .into_iter()
    .find_map(|key| std::env::var(key).ok().filter(|v| !v.is_empty()))
    .or(settings.otel_grpc_endpoint);
    let provider = if let Some(endpoint) = endpoint {
        let url = url::Url::parse(&endpoint)?;
        anyhow::ensure!(
            matches!(url.scheme(), "http" | "https")
                && url.host_str().is_some()
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none(),
            "OTLP endpoint must be an HTTP(S) origin without credentials"
        );
        let mut builder = opentelemetry_otlp::SpanExporter::builder()
            .with_tonic()
            .with_endpoint(endpoint)
            .with_timeout(Duration::from_secs(5));
        if url.scheme() == "https" {
            let certificate = [
                "DGP_OTEL_EXPORTER_OTLP_CERTIFICATE",
                "OTEL_EXPORTER_OTLP_TRACES_CERTIFICATE",
                "OTEL_EXPORTER_OTLP_CERTIFICATE",
            ]
            .into_iter()
            .find_map(|key| std::env::var(key).ok().filter(|v| !v.is_empty()));
            let tls = if let Some(path) = certificate {
                let pem = std::fs::read(path)?;
                anyhow::ensure!(pem.len() <= 1024 * 1024, "OTLP CA file exceeds 1 MiB");
                tonic::transport::ClientTlsConfig::new()
                    .ca_certificate(tonic::transport::Certificate::from_pem(pem))
            } else {
                tonic::transport::ClientTlsConfig::new().with_native_roots()
            };
            builder = builder.with_tls_config(tls);
        }
        if let Ok(headers) = std::env::var("DGP_OTEL_EXPORTER_OTLP_HEADERS") {
            let mut metadata = tonic::metadata::MetadataMap::new();
            anyhow::ensure!(headers.len() <= 8192, "OTLP headers exceed 8192 bytes");
            for item in headers.split(',').filter(|s| !s.is_empty()) {
                let (key, value) = item
                    .split_once('=')
                    .ok_or_else(|| anyhow::anyhow!("invalid OTLP header configuration"))?;
                let key = tonic::metadata::MetadataKey::from_bytes(key.trim().as_bytes())
                    .map_err(|_| anyhow::anyhow!("invalid OTLP header name"))?;
                let decoded = percent_encoding::percent_decode_str(value.trim())
                    .decode_utf8()
                    .map_err(|_| anyhow::anyhow!("invalid OTLP header encoding"))?;
                let value = decoded
                    .parse::<tonic::metadata::MetadataValue<_>>()
                    .map_err(|_| anyhow::anyhow!("invalid OTLP header value"))?;
                metadata.insert(key, value);
            }
            builder = builder.with_metadata(metadata);
        }
        let exporter = builder.build()?;
        let service = std::env::var("DGP_OTEL_SERVICE_NAME")
            .ok()
            .or_else(|| std::env::var("OTEL_SERVICE_NAME").ok())
            .unwrap_or_else(|| "dgp".into());
        anyhow::ensure!(
            !service.is_empty() && service.len() <= 256 && !service.chars().any(char::is_control),
            "invalid telemetry service name"
        );
        Some(
            SdkTracerProvider::builder()
                .with_batch_exporter(exporter)
                .with_resource(Resource::builder().with_service_name(service).build())
                .build(),
        )
    } else {
        None
    };
    // The audit stream remains independent from the configured diagnostic level.
    let diagnostics = tracing_subscriber::fmt::layer()
        .with_writer(std::io::stderr)
        .with_ansi(false);
    let diagnostics = if settings.logging.format.as_deref() == Some("json") {
        diagnostics.json().boxed()
    } else {
        diagnostics.boxed()
    };
    let telemetry = provider.as_ref().map(|provider| {
        tracing_opentelemetry::layer()
            .with_tracer(provider.tracer("dgp"))
            .with_filter(tracing_subscriber::filter::filter_fn(|meta| {
                meta.target().starts_with("dgp")
            }))
    });
    tracing_subscriber::registry()
        .with(diagnostics.with_filter(filter))
        .with(telemetry)
        .try_init()?;
    opentelemetry::global::set_text_map_propagator(TraceContextPropagator::new());
    Ok(Telemetry(provider))
}
struct Headers<'a>(&'a HeaderMap);
impl Extractor for Headers<'_> {
    fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key)?.to_str().ok()
    }
    fn keys(&self) -> Vec<&str> {
        self.0.keys().map(|key| key.as_str()).collect()
    }
}
/// Accept a client `traceparent` for correlation only. Clients choose the trace
/// ID, but cannot unsample (hide) their own requests or inject `tracestate`.
fn remote_parent(headers: &HeaderMap) -> opentelemetry::Context {
    use opentelemetry::propagation::TextMapPropagator;
    use opentelemetry::trace::{SpanContext, TraceContextExt, TraceFlags, TraceState};
    let extracted = TraceContextPropagator::new().extract(&Headers(headers));
    let remote = extracted.span().span_context().clone();
    if !remote.is_valid() {
        return opentelemetry::Context::new();
    }
    opentelemetry::Context::new().with_remote_span_context(SpanContext::new(
        remote.trace_id(),
        remote.span_id(),
        TraceFlags::SAMPLED,
        true,
        TraceState::default(),
    ))
}
/// Trace only route templates and status, never URLs, headers, bodies or SQL values.
pub struct HttpObservability;
impl<S, B> Transform<S, ServiceRequest> for HttpObservability
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    B: 'static,
{
    type Response = ServiceResponse<B>;
    type Error = Error;
    type InitError = ();
    type Transform = HttpMiddleware<S>;
    type Future = Ready<Result<Self::Transform, Self::InitError>>;
    fn new_transform(&self, service: S) -> Self::Future {
        ready(Ok(HttpMiddleware { service }))
    }
}
/// One worker-local wrapper around the application's route service.
pub struct HttpMiddleware<S> {
    service: S,
}
impl<S, B> Service<ServiceRequest> for HttpMiddleware<S>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    B: 'static,
{
    type Response = ServiceResponse<B>;
    type Error = Error;
    type Future = LocalBoxFuture<'static, Result<Self::Response, Self::Error>>;
    tunnelbana_runtime::actix_web::dev::forward_ready!(service);
    fn call(&self, request: ServiceRequest) -> Self::Future {
        let source = request.peer_addr();
        let is_auth = matches!(
            request.path(),
            "/api/v1/auth/start"
                | "/api/v1/auth/totp"
                | "/api/v1/auth/password"
                | "/api/v1/auth/passkey"
                | "/api/v1/unix/authenticate"
        );
        let subject = AuditSubject::default();
        request.extensions_mut().insert(subject.clone());
        let span = tracing::info_span!("http.request",otel.kind="server",http.request.method=%request.method(),http.route=tracing::field::Empty,http.response.status_code=tracing::field::Empty);
        let _ = span.set_parent(remote_parent(request.headers()));
        let future = self.service.call(request);
        Box::pin(
            async move {
                let result = future.await;
                let status = result
                    .as_ref()
                    .map(|r| r.status())
                    .unwrap_or_else(|e| e.as_response_error().status_code());
                let route = result
                    .as_ref()
                    .ok()
                    .and_then(|r| r.request().match_pattern())
                    .unwrap_or_else(|| "unmatched".into());
                tracing::Span::current()
                    .record("http.route", route.as_str())
                    .record("http.response.status_code", i64::from(status.as_u16()));
                if matches!(
                    route.as_str(),
                    "/scim/v2/Bulk" | "/api/v1/system/entries/reload"
                ) && status.is_client_error()
                {
                    let reason = result
                        .as_ref()
                        .ok()
                        .and_then(|response| response.response().error())
                        .and_then(|error| error.as_error::<crate::error::ApiError>())
                        .map(ToString::to_string)
                        .unwrap_or_else(|| "request rejected".into());
                    tracing::warn!(
                        event = "directory_reconciliation_rejected",
                        route,
                        status = status.as_u16(),
                        reason
                    );
                }
                if status.as_u16() == 401 || (is_auth && status.as_u16() == 403) {
                    let subject = subject.0.lock().ok().and_then(|value| value.clone());
                    denied("HTTPS", source, subject.as_ref());
                }
                result
            }
            .instrument(span),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use opentelemetry::trace::TraceContextExt;
    use tunnelbana_runtime::actix_web::http::header::{HeaderName, HeaderValue};

    fn headers(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.insert(
                HeaderName::from_static(name),
                HeaderValue::from_static(value),
            );
        }
        map
    }

    /// Client trace context keeps its IDs but not its sampling decision or state.
    #[test]
    fn traceparent_correlates_without_trusting_flags_or_state() {
        let parent = remote_parent(&headers(&[
            (
                "traceparent",
                "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00",
            ),
            ("tracestate", "vendor=injected"),
        ]));
        let context = parent.span().span_context().clone();
        assert!(context.is_valid() && context.is_remote() && context.is_sampled());
        assert_eq!(
            context.trace_id().to_string(),
            "4bf92f3577b34da6a3ce929d0e0e4736"
        );
        assert_eq!(context.span_id().to_string(), "00f067aa0ba902b7");
        assert_eq!(context.trace_state().header(), "");
        for invalid in [
            "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
            "not a traceparent",
        ] {
            let mut map = HeaderMap::new();
            map.insert(
                HeaderName::from_static("traceparent"),
                HeaderValue::from_str(invalid).unwrap(),
            );
            assert!(!remote_parent(&map).span().span_context().is_valid());
        }
        assert!(
            !remote_parent(&HeaderMap::new())
                .span()
                .span_context()
                .is_valid()
        );
    }
}
