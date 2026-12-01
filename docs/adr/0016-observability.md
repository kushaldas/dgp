# ADR 0016: Separate denial auditing and bounded OTLP request tracing

Status: accepted.

## Decision

DGP owns the process tracing subscriber through Tunnelbana's supported embedding
hook. Diagnostic logs go to stderr, with `log_level`/`DGP_LOG_LEVEL` control and
optional JSON formatting. Authentication denials go to a separate stdout stream
as one JSON object per event, independent of diagnostic verbosity. Fields are
UTC timestamp, transport, actual socket peer address, and the UUID/current SPN
when authoritative storage resolves an account. Unknown subjects have null
identity fields. Forwarded headers, supplied names, passwords, bearer tokens,
challenge cookies and request bodies are never audit fields.

Trace DGP HTTP requests and LDAP operations, with parameter-free database helper
spans. HTTP fields are method, matched route template and response status; URL
queries and concrete path values are excluded. W3C trace context connects an
incoming request to its caller without changing authentication. A bounded batch
exporter sends OTLP over gRPC and flushes on server shutdown. An unavailable
collector does not become an authentication or readiness dependency.

`otel_grpc_endpoint` opts into export. DGP-prefixed endpoint, header and service
name environment overrides take precedence; standard OpenTelemetry environment
variables remain supported. Header parsing rejects invalid metadata without
including its values in errors. HTTPS exporters use the platform trust roots.
An optional CA file replaces those roots for a private collector; hostname
verification remains enabled. The existing `/status` endpoint continues to check PostgreSQL and return a JSON
boolean, with HTTP 503 when unavailable.

## Verification

Container tests use the official OpenTelemetry Collector 0.166.0 with real gRPC
ingestion over verified HTTPS and a file exporter. They verify trace correlation, route templates,
service identity, metadata headers and exclusion of private request values.
Failed interactive HTTPS and real OpenLDAP binds produce matching JSON denial
events; spoofed forwarding headers cannot replace the peer address. Docker
orchestration captures stdout and stderr separately, and all assertions run in
the test container.

## References

- [Rust OTLP exporter](https://docs.rs/opentelemetry-otlp/latest/opentelemetry_otlp/)
- [Tracing bridge](https://docs.rs/tracing-opentelemetry/latest/tracing_opentelemetry/)
- [Collector file exporter](https://github.com/open-telemetry/opentelemetry-collector-contrib/blob/main/exporter/fileexporter/README.md)
