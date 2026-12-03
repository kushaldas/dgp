Monitoring and diagnostics
==========================

Readiness and logs
------------------

``GET /status`` returns JSON ``true``/200 after a successful database query or
``false``/503 on failure. ``/health`` is only process liveness. Both are distinct
from successful authentication and integration checks.

Operational diagnostics go to stderr. Authentication denials are separate JSON
records on stdout with:

* ``event``: ``authentication_denied``;
* UTC ``timestamp``;
* ``protocol``: ``HTTPS`` or ``LDAPS``;
* actual socket ``source``;
* known ``account_uuid`` and current ``spn``, or null for unknown identities.

HTTP 401 and authentication-related 403 responses are audited, as are LDAP bind
failures. Unrelated authorization failures are not mislabeled authentication
failures. Forwarded address headers do not override the transport peer. Logs
exclude passwords, bearer values and submitted request bodies.

Set TOML ``log_level`` or ``DGP_LOG_LEVEL``. Existing ``[logging] level`` and
``format = "json"`` settings are supported. Filtering operational diagnostics does
not turn off the separate denial stream.

OpenTelemetry export
--------------------

Tracing is disabled without an exporter endpoint. Configure OTLP gRPC using TOML
``otel_grpc_endpoint`` or an environment override. Endpoint precedence is:

1. ``DGP_OTEL_EXPORTER_OTLP_ENDPOINT``;
2. ``OTEL_EXPORTER_OTLP_TRACES_ENDPOINT``;
3. ``OTEL_EXPORTER_OTLP_ENDPOINT``;
4. TOML configuration.

HTTPS verifies the collector hostname against system trust or a selected PEM CA
file. CA-file precedence is ``DGP_OTEL_EXPORTER_OTLP_CERTIFICATE``, then the
standard traces-specific certificate variable, then the standard general
certificate variable. A custom file is limited to 1 MiB.

``DGP_OTEL_EXPORTER_OTLP_HEADERS`` accepts comma-separated ``key=value`` gRPC
metadata with percent-encoded values, at most 8 KiB. Standard OTLP header variables
apply when the DGP override is absent. ``DGP_OTEL_SERVICE_NAME`` overrides
``OTEL_SERVICE_NAME``; the default service name is ``dgp``.

For a verified collector::

    DGP_OTEL_EXPORTER_OTLP_ENDPOINT=https://collector.example.com:4317
    DGP_OTEL_EXPORTER_OTLP_CERTIFICATE=/run/dgp/collector-ca.crt
    DGP_OTEL_SERVICE_NAME=dgp

What spans contain
------------------

HTTP spans carry method, matched route template and status. SQL spans carry
static operation names, without SQL text or parameters. Request query values,
credentials and bodies are excluded. An incoming W3C ``traceparent`` provides
correlation only: its trace and parent span IDs are kept, but its sampling flag
is ignored (requests are always recorded, so a client cannot hide its own
requests) and incoming ``tracestate`` is discarded. Clients can still choose the
trace ID, so do not treat a trace ID as proof of request origin.

The exporter uses a bounded queue and bounded shutdown. Collector failure does
not block directory requests; traces can be dropped during an outage. Monitor
collector delivery separately instead of treating absent traces as proof that no
requests occurred.

Acceptance evidence
-------------------

The container suite uses a real TLS-enabled OTLP gRPC collector, validates
resource/header/correlation metadata and inspects stdout/stderr separately. It
also stops the collector and database to check their different failure behavior.
See :doc:`../development/testing` for the integrated harness.
