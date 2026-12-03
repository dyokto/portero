//! JSON logs on stdout, and OpenTelemetry spans over OTLP/gRPC when an
//! endpoint is configured (off by default).
//!
//! Each decision is one `portero::decision` log event and one
//! `portero.check` span.

use opentelemetry::trace::TracerProvider as _;
use opentelemetry_otlp::WithExportConfig as _;
use tracing_subscriber::layer::SubscriberExt as _;
use tracing_subscriber::util::SubscriberInitExt as _;

use crate::config::Telemetry;

/// Installs the global subscriber. Returns the tracer provider to shut down
/// on exit, when OTLP export is on.
///
/// # Errors
///
/// If the OTLP exporter cannot be built.
pub fn init(
    telemetry: &Telemetry,
) -> Result<Option<opentelemetry_sdk::trace::SdkTracerProvider>, String> {
    let filter =
        tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into());
    let logs = tracing_subscriber::fmt::layer().json();
    let Some(endpoint) = &telemetry.otlp_endpoint else {
        tracing_subscriber::registry()
            .with(filter)
            .with(logs)
            .init();
        return Ok(None);
    };
    let exporter = opentelemetry_otlp::SpanExporter::builder()
        .with_tonic()
        .with_endpoint(endpoint)
        .build()
        .map_err(|e| format!("otlp exporter: {e}"))?;
    let provider = opentelemetry_sdk::trace::SdkTracerProvider::builder()
        .with_batch_exporter(exporter)
        .with_resource(
            opentelemetry_sdk::Resource::builder()
                .with_service_name(
                    telemetry
                        .service_name
                        .clone()
                        .unwrap_or_else(|| "portero".into()),
                )
                .build(),
        )
        .build();
    let tracer = provider.tracer("portero");
    tracing_subscriber::registry()
        .with(filter)
        .with(logs)
        .with(tracing_opentelemetry::layer().with_tracer(tracer))
        .init();
    Ok(Some(provider))
}
