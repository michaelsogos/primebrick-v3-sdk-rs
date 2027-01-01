//! Telemetry plane — the rust mirror of the reference init/restart machinery
//! (`primebrick-v3-sdk/src/telemetry/otel.ts`).
//!
//! What lives here (slice T1 of RS-W74):
//! - the pipeline lifecycle: build/swap/teardown driven by `TelemetryConfig`
//!   — the same config shape SharedConfig.telemetry carries in the
//!   reference (otel.ts:60-77), minus the payload-capture keys (security
//!   lane territory, excluded from this slice);
//! - the hot-swap truth the reference measured the hard way: consumers must
//!   NEVER bind a boot-time pipeline (otel.ts:82-98 — the fleet emitted
//!   spans only in the boot→first-restart window). Here the simplification
//!   is structural: every emission point is platform-owned inside this
//!   crate, so the facade is one internal resolution point —
//!   `current_tracer()` re-resolves the CURRENT pipeline on every call and
//!   there is no public tracer to cache;
//! - W3C traceparent+baggage propagation, composite exactly like the
//!   reference propagator registration;
//! - the OTLP/HTTP+protobuf exporter — the same transport shape as the
//!   reference (exporter-trace-otlp-http), riding the hyper client the
//!   lane already admitted.
//!
//! Scope honesty: author-facing custom spans do not exist — the closed
//! pipeline emits everything (server/client/nats); OTLP log export is
//! slice T2; journal payload capture is slice T3.

use std::sync::{Arc, OnceLock, RwLock};

use opentelemetry::KeyValue;
use opentelemetry::logs::{LogRecord as _, Logger as _, LoggerProvider as _, Severity};
use opentelemetry::propagation::{TextMapCompositePropagator, TextMapPropagator};
use opentelemetry::trace::{SpanKind, Status, TraceContextExt, TracerProvider};
use opentelemetry_sdk::logs::log_processor_with_async_runtime::BatchLogProcessor;
use opentelemetry_sdk::logs::{SdkLogger, SdkLoggerProvider};
use opentelemetry_sdk::propagation::{BaggagePropagator, TraceContextPropagator};
use opentelemetry_sdk::trace::{Sampler, SdkTracerProvider, ShouldSample};
use opentelemetry_sdk::{runtime, trace::span_processor_with_async_runtime::BatchSpanProcessor};

// ─── config shape — mirror of the reference TelemetryConfig ──────────────

/// Mirror of `TelemetryConfig` (otel.ts:60-77): the master switch, the
/// collector endpoint, the sampler family. The capture keys are NOT here —
/// payload capture is the security lane's journal surface, a later slice.
pub struct TelemetryConfig {
    pub enabled: bool,
    pub otlp_endpoint: Option<String>,
    pub otlp_headers: Option<Vec<(String, String)>>,
    /// "always_on" | "always_off" | "traceidratio" — default always_on,
    /// exactly like the reference.
    pub sampler: Option<String>,
    pub sampler_arg: Option<f64>,
}

// ─── the plane — one resolution point, never a cached tracer ─────────────

struct Pipeline {
    provider: SdkTracerProvider,
    /// RS-W75 — the logs signal of the same pipeline (otel.ts:238-251): one
    /// batch processor, one exporter, the SAME resource identity. The logger
    /// is cached inside the pipeline — cheap scope handle, re-created on
    /// every hot-swap exactly like the provider itself.
    logger_provider: SdkLoggerProvider,
    logger: SdkLogger,
}

static PLANE: OnceLock<RwLock<Option<Arc<Pipeline>>>> = OnceLock::new();

fn plane() -> &'static RwLock<Option<Arc<Pipeline>>> {
    PLANE.get_or_init(|| RwLock::new(None))
}

// ─── the noise-suppressing sampler — mirror of otel.ts:176-188 ───────────
//
// The reference drops the heartbeat span family BY NAME; because the inner
// sampler is parent-based, the decision propagates through the traceparent
// sampled-flag (W3C) and every downstream consumer/publisher in the cascade
// inherits non-recording — the whole heartbeat chain dies at zero export
// cost, no orphan fragments, no collector filtering needed.
const NOISE_SPAN_PREFIXES: [&str; 2] = [
    "nats.publish service.heartbeat",
    "nats.consume service.heartbeat",
];

#[derive(Clone, Debug)]
struct NoiseSuppressingSampler {
    inner: Sampler,
}

impl ShouldSample for NoiseSuppressingSampler {
    fn should_sample(
        &self,
        parent_context: Option<&opentelemetry::Context>,
        trace_id: opentelemetry::trace::TraceId,
        name: &str,
        span_kind: &SpanKind,
        attributes: &[KeyValue],
        links: &[opentelemetry::trace::Link],
    ) -> opentelemetry_sdk::trace::SamplingResult {
        if NOISE_SPAN_PREFIXES
            .iter()
            .any(|prefix| name.starts_with(prefix))
        {
            // the reference's NOT_RECORD — delegation to AlwaysOff yields
            // the correctly-shaped drop decision for this parent context.
            return Sampler::AlwaysOff.should_sample(
                parent_context,
                trace_id,
                name,
                span_kind,
                attributes,
                links,
            );
        }
        self.inner
            .should_sample(parent_context, trace_id, name, span_kind, attributes, links)
    }
}

fn build_sampler(cfg: &TelemetryConfig) -> NoiseSuppressingSampler {
    // the reference composition (otel.ts:189-201): parent-based ALWAYS
    // wraps the root — the cascade inheritance is the mechanism, never an
    // accident of configuration.
    let root = match cfg.sampler.as_deref() {
        Some("always_off") => Sampler::AlwaysOff,
        Some("traceidratio") => {
            Sampler::TraceIdRatioBased(cfg.sampler_arg.unwrap_or(1.0).clamp(0.0, 1.0))
        }
        // always_on is the reference default — explicit or absent alike.
        _ => Sampler::AlwaysOn,
    };
    NoiseSuppressingSampler {
        inner: Sampler::ParentBased(Box::new(root)),
    }
}

fn build_pipeline(
    cfg: &TelemetryConfig,
    service_name: &str,
    service_version: &str,
) -> Option<Pipeline> {
    use opentelemetry_otlp::{WithExportConfig as _, WithHttpConfig as _};
    if !cfg.enabled {
        return None;
    }
    let mut exporter_builder = opentelemetry_otlp::SpanExporter::builder().with_http();
    if let Some(endpoint) = &cfg.otlp_endpoint {
        // the config carries the collector BASE url exactly like the
        // reference ("OTLP collector base URL, e.g. http://collector:4318",
        // otel.ts:66-67) — the rust exporter posts to the endpoint
        // verbatim (measured: POST / never reaches the signal route), so
        // the per-signal path composition lives here, once.
        exporter_builder =
            exporter_builder.with_endpoint(format!("{}/v1/traces", endpoint.trim_end_matches('/')));
    }
    if let Some(headers) = &cfg.otlp_headers {
        exporter_builder = exporter_builder.with_headers(headers.iter().cloned().collect());
    }
    // the logs exporter — RS-W75: same transport shape, same headers, the
    // per-signal path composition of the reference (`${base}/v1/logs`,
    // otel.ts:245) — built here before the span exporter consumes the
    // endpoint string.
    let mut log_exporter_builder = opentelemetry_otlp::LogExporter::builder().with_http();
    if let Some(endpoint) = &cfg.otlp_endpoint {
        log_exporter_builder = log_exporter_builder
            .with_endpoint(format!("{}/v1/logs", endpoint.trim_end_matches('/')));
    }
    if let Some(headers) = &cfg.otlp_headers {
        log_exporter_builder = log_exporter_builder.with_headers(headers.iter().cloned().collect());
    }
    let log_exporter = log_exporter_builder
        .build()
        .expect("OTLP log exporter builds — the endpoint is validated config");
    let exporter = exporter_builder
        .build()
        .expect("OTLP span exporter builds — the endpoint is validated config");
    // the async-runtime batch processor — measured against the official
    // contract: the DEFAULT batch processor drives exports on a dedicated
    // OS thread without a tokio reactor, where the hyper client cannot run
    // (docs.rs opentelemetry_sdk 0.33 BatchSpanProcessor: "async HTTP
    // clients like reqwest-client and hyper-client are not supported by
    // this default processor"). The async-runtime variant rides the tokio
    // runtime the brick already owns — configure must therefore happen
    // inside the service runtime, which the brick boot always is.
    let batch = BatchSpanProcessor::builder(exporter, runtime::Tokio).build();
    // the logs batch processor rides the same async runtime for the same
    // measured reason — the default thread-based processor cannot drive
    // the hyper client.
    let log_batch = BatchLogProcessor::builder(log_exporter, runtime::Tokio).build();
    // the resource identity of the reference contract (otel.ts:216-221) —
    // the semconv quadruple that makes replicas distinguishable downstream:
    // the collector backend groups and names every span by THESE attributes,
    // never by per-span decoration. Instance id is the platform identity
    // (instance-identity, same source the instance-pin architecture routes
    // on); host.name rides the container/host env exactly like the reference.
    let resource = opentelemetry_sdk::Resource::builder()
        .with_attributes([
            KeyValue::new("service.name", service_name.to_string()),
            KeyValue::new("service.version", service_version.to_string()),
            KeyValue::new(
                "service.instance.id",
                crate::instance_identity::get_instance_id().to_string(),
            ),
            KeyValue::new(
                "host.name",
                std::env::var("HOSTNAME")
                    .or_else(|_| std::env::var("COMPUTERNAME"))
                    .unwrap_or_default(),
            ),
        ])
        .build();
    let provider = SdkTracerProvider::builder()
        .with_span_processor(batch)
        .with_sampler(build_sampler(cfg))
        .with_resource(resource.clone())
        .build();
    let logger_provider = SdkLoggerProvider::builder()
        .with_log_processor(log_batch)
        .with_resource(resource)
        .build();
    // the reference scope name (otel.ts:435: getLogger("primebrick")) — the
    // instrumentation scope every operational record carries downstream.
    let logger = logger_provider.logger("primebrick");
    Some(Pipeline {
        provider,
        logger_provider,
        logger,
    })
}

/// Build/swap the pipeline — the hot-swap entry. The retired provider is
/// shut down AFTER the swap completes, outside the write lock: spans
/// in-flight on the old pipeline still end there (correct OTel semantics,
/// otel.ts:96-98), and no emission ever blocks on the teardown.
pub fn configure_telemetry(cfg: TelemetryConfig, service_name: &str, service_version: &str) {
    let next = build_pipeline(&cfg, service_name, service_version).map(Arc::new);
    let retired = {
        let mut guard = plane().write().expect("telemetry plane write lock");
        std::mem::replace(&mut *guard, next)
    };
    if let Some(old) = retired {
        // shutdown is a blocking wait on the batch worker — running it on
        // the caller thread would deadlock a current-thread runtime (the
        // worker task shares that thread). The teardown owns no ordering
        // contract with the swap, so it rides its own detached thread:
        // spans in flight on the retired pipeline still flush out, no
        // emission ever blocks on the teardown.
        std::thread::spawn(move || {
            let _ = old.provider.shutdown();
            let _ = old.logger_provider.shutdown();
        });
    }
}

/// Force flush of the current pipeline — lifecycle correctness (graceful
/// shutdown) and the measurement seam of the spec: batch export is
/// scheduled, the flush makes the bytes leave when the caller needs them.
/// The underlying flush blocks on the batch worker; the wait rides the
/// blocking pool so the calling runtime thread never stalls — safe on
/// every runtime flavor.
pub async fn flush_telemetry() {
    let current = plane().read().expect("telemetry plane read lock").clone();
    if let Some(pipeline) = current {
        let _ = tokio::task::spawn_blocking(move || {
            let _ = pipeline.provider.force_flush();
            let _ = pipeline.logger_provider.force_flush();
        })
        .await;
    }
}

/// Drain + teardown of the current pipeline — mirror of shutdownTelemetry
/// (otel.ts:378-387), the graceful-shutdown cleanup of every brick. The
/// provider shutdowns FLUSH the batch queues: records emitted in a brick's
/// final seconds still reach the collector instead of dying silently in
/// the queue. Like the reference the drain runs BEFORE the plane clears —
/// emissions landing during the drain window still flush out.
/// Blocking waits ride the blocking pool: safe on every runtime flavor.
pub async fn shutdown_telemetry() {
    let current = plane().read().expect("telemetry plane read lock").clone();
    if let Some(pipeline) = current {
        let drained = tokio::task::spawn_blocking(move || {
            let _ = pipeline.provider.shutdown();
            let _ = pipeline.logger_provider.shutdown();
        })
        .await;
        let _ = drained;
    }
    let mut guard = plane().write().expect("telemetry plane write lock");
    *guard = None;
}

// ─── logs emission (RS-W75) — the otelLogSink mirror (otel.ts:432-441) ───

/// The severity contract of the reference table (otel.ts:391-407) — the
/// exact byte mapping downstream filtering routes on. `done` is the
/// INFO family by reference design.
fn severity_of(level: &str) -> (Severity, &'static str) {
    match level {
        "debug" => (Severity::Debug, "DEBUG"),
        "info" | "done" => (Severity::Info, "INFO"),
        "warn" => (Severity::Warn, "WARN"),
        _ => (Severity::Error, "ERROR"),
    }
}

/// Meta Value → OTel AnyValue. Scalars carry typed; every structural value
/// (object/array/decimal/instant/bytes/vector) carries ext-json stringified
/// — the ledgered RS-W75 decision: the OTel attribute model admits scalars
/// only, the reference TS passes objects through and lets its SDK degrade
/// them internally; the rust conversion stringifies explicitly so nothing
/// is ever dropped silently and the SIEM reads canonical bytes. Null is
/// skipped — the OTel attribute model has no null concept and downstream
/// drops it anyway.
fn meta_value_to_any(value: &primebrick_core::Value) -> Option<opentelemetry::logs::AnyValue> {
    use primebrick_core::Value;
    match value {
        Value::Null => None,
        Value::Bool(b) => Some((*b).into()),
        Value::Number(f) => Some((*f).into()),
        Value::BigInt(i) => {
            if let Ok(narrow) = i64::try_from(i) {
                Some(narrow.into())
            } else {
                // arbitrary precision beyond int64 — the wire degradation of
                // the value model itself: self-describing ext-json, never
                // truncation.
                Some(primebrick_core::ext_json_stringify(value, None).into())
            }
        }
        Value::Str(s) => Some(s.clone().into()),
        structural => Some(primebrick_core::ext_json_stringify(structural, None).into()),
    }
}

/// Emit one log record on the current pipeline — called by
/// `logger::host_log` AFTER the level gate, mirroring the reference emit
/// exactly (logger.ts:311-317: a filtered line never reaches the sink).
/// Re-resolves the plane on every call — the hot-swap truth of the traces
/// plane holds identically here. Telemetry disabled means the plane is
/// empty and the call costs one read lock — the noop contract.
///
/// The trace correlation is the sdk's own: emit auto-populates trace
/// context from `Context::current()` when a span is active (measured in
/// opentelemetry_sdk-0.33.1/src/logs/logger.rs) — the rust mirror of the
/// reference's explicit `context: context.active()`.
pub(crate) fn emit_log_record(level: &str, msg: &str, meta: Option<&primebrick_core::Value>) {
    let current = plane().read().expect("telemetry plane read lock").clone();
    let Some(pipeline) = current else { return };
    let (severity_number, severity_text) = severity_of(level);
    let mut record = pipeline.logger.create_log_record();
    record.set_severity_text(severity_text);
    record.set_severity_number(severity_number);
    record.set_body(msg.to_string().into());
    if let Some(primebrick_core::Value::Object(obj)) = meta {
        for (key, value) in obj.iter() {
            if let Some(any) = meta_value_to_any(value) {
                record.add_attribute(key.to_string(), any);
            }
        }
    }
    pipeline.logger.emit(record);
}

/// The composite propagator — traceparent + baggage exactly like the
/// reference registration (otel.ts:153-157). Propagation works even when
/// telemetry is disabled: correlation metadata must keep flowing.
fn composite_propagator() -> TextMapCompositePropagator {
    TextMapCompositePropagator::new(vec![
        Box::new(TraceContextPropagator::new()),
        Box::new(BaggagePropagator::new()),
    ])
}

// ─── the platform emission API — internal by construction ────────────────

/// The emission guard — owns the span context for the duration of the
/// platform operation. Mutation rides the interior-mutable span API; the
/// end is explicit at the operation boundary, never forgotten.
pub enum PlatformSpan {
    /// A live recording span — the context owns the span, mutation and end
    /// ride the span reference the context hands out.
    Live(opentelemetry::Context),
    /// Telemetry disabled — propagation metadata still flows but nothing
    /// records. The context is empty; end is a noop.
    Nop,
}

impl PlatformSpan {
    /// Mutate: set one attribute on the recording span — noop when
    /// disabled, exactly the reference's noop-cost contract.
    pub fn set_attribute(&self, key: &'static str, value: impl Into<opentelemetry::Value>) {
        if let PlatformSpan::Live(cx) = self {
            cx.span().set_attribute(KeyValue::new(key, value));
        }
    }

    /// Mark the span errored — the reference contract: status ERROR on
    /// transport failure and on response status >= 500
    /// (internal-client.ts:136,145).
    pub fn set_error(&self, description: &str) {
        if let PlatformSpan::Live(cx) = self {
            cx.span().set_status(Status::error(description.to_string()));
        }
    }

    /// End the span — the reference's `finally { span.end() }`
    /// (internal-client.ts:150). Idempotent-safe: ending twice is a
    /// no-op in the sdk.
    pub fn end(self) {
        if let PlatformSpan::Live(cx) = self {
            cx.span().end();
        }
    }

    /// Inject the propagation carrier — the traceparent/baggage headers
    /// of the outbound hop. The closure receives (name, value) pairs the
    /// caller writes into its own transport metadata (hyper headers, nats
    /// headers) — the plane never knows the transport.
    pub fn inject(&self, mut put: impl FnMut(String, String)) {
        struct ClosureCarrier<'a>(&'a mut dyn FnMut(String, String));
        impl opentelemetry::propagation::Injector for ClosureCarrier<'_> {
            fn set(&mut self, key: &str, value: String) {
                (self.0)(key.to_string(), value);
            }
        }
        let cx = match self {
            PlatformSpan::Live(cx) => cx.clone(),
            PlatformSpan::Nop => opentelemetry::Context::new(),
        };
        composite_propagator().inject_context(&cx, &mut ClosureCarrier(&mut put));
    }
}

/// Extract the parent context from inbound transport metadata — mirror of
/// the reference `extractTraceContext` (otel.ts:550-557): extraction layers
/// over the current context, exactly like `context.active()` there. The
/// carrier keys are the lowercase header names the transport edge
/// normalizes — the W3C header names are lowercase by specification.
pub fn extract_context(
    headers: &std::collections::HashMap<String, String>,
) -> opentelemetry::Context {
    struct MapExtractor<'a>(&'a std::collections::HashMap<String, String>);
    impl opentelemetry::propagation::Extractor for MapExtractor<'_> {
        fn get(&self, key: &str) -> Option<&str> {
            self.0.get(key).map(|v| v.as_str())
        }
        fn keys(&self) -> Vec<&str> {
            self.0.keys().map(|k| k.as_str()).collect()
        }
    }
    composite_propagator().extract(&MapExtractor(headers))
}

/// Start a platform span — THE emission seam of the closed pipeline.
/// Re-resolves the current pipeline on every call (the hot-swap truth);
/// when telemetry is disabled the guard is a zero-cost Nop and the
/// propagation headers still flow (the reference registers the propagator
/// unconditionally for exactly this reason).
pub fn start_platform_span(
    name: String,
    kind: SpanKind,
    attributes: Vec<KeyValue>,
) -> PlatformSpan {
    start_platform_span_with_parent(name, kind, attributes, &opentelemetry::Context::current())
}

/// Start a platform span with an explicit parent context — the SERVER
/// span seam: the parent arrives over the wire through extraction, never
/// from the ambient current context.
pub fn start_platform_span_with_parent(
    name: String,
    kind: SpanKind,
    attributes: Vec<KeyValue>,
    parent: &opentelemetry::Context,
) -> PlatformSpan {
    use opentelemetry::trace::Tracer as _;
    let current = plane().read().expect("telemetry plane read lock").clone();
    match current {
        Some(pipeline) => {
            let tracer = pipeline.provider.tracer("primebrick-sdk");
            let builder = opentelemetry::trace::SpanBuilder::from_name(name)
                .with_kind(kind)
                .with_attributes(attributes);
            let span = tracer.build_with_context(builder, parent);
            PlatformSpan::Live(parent.clone().with_span(span))
        }
        None => PlatformSpan::Nop,
    }
}
