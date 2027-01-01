//! RS-W75 — the logs export spec, end-user shaped.
//!
//! The end-user truth being proven: when platform code logs a line through
//! `logger::host_log` — the boot banners, the config-plane notices, every
//! operational line — the record ARRIVES at the OTLP collector on the logs
//! signal path, carrying the reference severity contract, the meta
//! attributes, and the trace identity of the span it happened inside. In
//! the observability console the operator reads the log lines OF the
//! request under investigation, not a disconnected firehose.
//!
//! The collector here is the same recording in-process receiver of the T1
//! specs: real TCP loopback, real OTLP protobuf bytes, decoded with the
//! contract types — never a mock of the exporter.
//!
//! What the spec measures (never the mechanism):
//!   1. shape — one host_log line arrives as one log record: exact body,
//!      severityNumber/severityText of the reference table (otel.ts:391-407),
//!      meta entries as attributes, service identity on the resource;
//!   2. trace correlation — inside an active span the record carries the
//!      span's trace/span ids: the log hangs on the trace graph;
//!   3. the level gate governs export exactly like stdout — a line below
//!      the floor NEVER reaches the collector (logger.ts:311-317: the gate
//!      precedes the sink);
//!   4. the severity ladder byte-exact: debug=5, done=9, warn=13, error=17;
//!   5. telemetry disabled means zero bytes on /v1/logs.
//!
//! RED expectation at authoring time: host_log and configure_telemetry both
//! exist (T1), so the spec COMPILES — the honest RED is runtime: zero POST
//! /v1/logs arrive because no logs pipeline exists in the plane. The first
//! run must measure exactly that.

use std::sync::{Arc, Mutex};

use axum::{Router, body::Bytes, response::IntoResponse, routing::post};
use prost::Message;

use opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceRequest;
use opentelemetry_proto::tonic::logs::v1::LogRecord;
use primebrick_core::{OrderedObject, Value, ext_json_stringify};
use primebrick_sdk::logger;
use primebrick_sdk::telemetry::{TelemetryConfig, configure_telemetry, flush_telemetry};

// ── the recording OTLP receiver — logs and traces routes both wired ─────

#[derive(Default)]
struct Captured {
    log_posts: Vec<Vec<u8>>,
    trace_posts: Vec<Vec<u8>>,
}

type Shared = Arc<Mutex<Captured>>;

async fn record_log_post(
    axum::extract::State(shared): axum::extract::State<Shared>,
    body: Bytes,
) -> impl IntoResponse {
    shared.lock().unwrap().log_posts.push(body.to_vec());
    (
        [(axum::http::header::CONTENT_TYPE, "application/x-protobuf")],
        Bytes::from(
            opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceResponse::default()
                .encode_to_vec(),
        ),
    )
}

async fn record_trace_post(
    axum::extract::State(shared): axum::extract::State<Shared>,
    body: Bytes,
) -> impl IntoResponse {
    shared.lock().unwrap().trace_posts.push(body.to_vec());
    (
        [(axum::http::header::CONTENT_TYPE, "application/x-protobuf")],
        Bytes::from(
            opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceResponse::default()
                .encode_to_vec(),
        ),
    )
}

async fn spawn_collector() -> (String, Shared) {
    let shared: Shared = Arc::new(Mutex::new(Captured::default()));
    let collector = Router::new()
        .route("/v1/logs", post(record_log_post))
        .route("/v1/traces", post(record_trace_post))
        .with_state(shared.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("collector binds");
    let addr = listener.local_addr().expect("collector addr");
    tokio::spawn(async move {
        axum::serve(listener, collector)
            .await
            .expect("collector serves");
    });
    (format!("http://{addr}"), shared)
}

// ── decode helpers — contract types, never re-implemented ───────────────

fn all_records(req: &ExportLogsServiceRequest) -> Vec<&LogRecord> {
    req.resource_logs
        .iter()
        .flat_map(|rs| rs.scope_logs.iter())
        .flat_map(|ss| ss.log_records.iter())
        .collect()
}

fn decoded_log_posts(shared: &Shared) -> Vec<ExportLogsServiceRequest> {
    shared
        .lock()
        .unwrap()
        .log_posts
        .iter()
        .map(|bytes| {
            ExportLogsServiceRequest::decode(bytes.as_slice())
                .expect("the collector bytes decode as ExportLogsServiceRequest")
        })
        .collect()
}

fn every_record(shared: &Shared) -> Vec<LogRecord> {
    decoded_log_posts(shared)
        .iter()
        .flat_map(|req| all_records(req).into_iter().cloned().collect::<Vec<_>>())
        .collect()
}

fn record_attr<'s>(rec: &'s LogRecord, key: &str) -> Option<&'s str> {
    rec.attributes
        .iter()
        .find(|kv| kv.key == key)
        .and_then(|kv| {
            kv.value.as_ref().and_then(|v| match v.value.as_ref()? {
                opentelemetry_proto::tonic::common::v1::any_value::Value::StringValue(s) => {
                    Some(s.as_str())
                }
                _ => None,
            })
        })
}

fn resource_attr(req: &ExportLogsServiceRequest, key: &str) -> Option<String> {
    req.resource_logs.first().and_then(|rs| {
        rs.resource.as_ref().and_then(|r| {
            r.attributes.iter().find(|kv| kv.key == key).and_then(|kv| {
                kv.value.as_ref().and_then(|v| match v.value.as_ref()? {
                    opentelemetry_proto::tonic::common::v1::any_value::Value::StringValue(s) => {
                        Some(s.clone())
                    }
                    _ => None,
                })
            })
        })
    })
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn body_text(rec: &LogRecord) -> String {
    match rec.body.as_ref().and_then(|b| b.value.as_ref()) {
        Some(opentelemetry_proto::tonic::common::v1::any_value::Value::StringValue(s)) => s.clone(),
        _ => String::new(),
    }
}

// ── the journey spec — one pass over the logs plane lifecycle ───────────

#[test]
fn telemetry_logs_end_to_end() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("tokio runtime");
    runtime.block_on(async {
        let (collector_url, shared) = spawn_collector().await;
        logger::init_host_log("specbrick", Some("0.0.0"));

        // ── measure 5 FIRST (the plane is hot-swappable — disabled before
        // enabled): telemetry off means zero bytes on /v1/logs.
        configure_telemetry(
            TelemetryConfig {
                enabled: false,
                otlp_endpoint: Some(collector_url.clone()),
                otlp_headers: None,
                sampler: None,
                sampler_arg: None,
            },
            "specbrick",
            "0.0.0",
        );
        logger::host_log("info", "never-exported-disabled", None);
        flush_telemetry().await;
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(
            shared.lock().unwrap().log_posts.is_empty(),
            "telemetry disabled must export zero log records — the noop contract"
        );

        // telemetry on, pointed at the recording collector.
        configure_telemetry(
            TelemetryConfig {
                enabled: true,
                otlp_endpoint: Some(collector_url.clone()),
                otlp_headers: None,
                sampler: None,
                sampler_arg: None,
            },
            "specbrick",
            "0.0.0",
        );

        // ── measure 1: shape, severity, meta attributes, resource identity.
        let mut meta = OrderedObject::new();
        meta.insert("operation", Value::string("config-reload"));
        meta.insert("attempt", Value::BigInt(primebrick_core::BigInt::from(3)));
        meta.insert("recovered", Value::Bool(true));
        let mut nested = OrderedObject::new();
        nested.insert("key", Value::string("value"));
        let nested_value = Value::Object(nested);
        let nested_expected = ext_json_stringify(&nested_value, None);
        meta.insert("detail", nested_value);
        logger::host_log("info", "spec-shape-check", Some(&Value::Object(meta)));
        flush_telemetry().await;

        let posts = decoded_log_posts(&shared);
        assert_eq!(
            posts.len(),
            1,
            "exactly one OTLP logs POST after one flushed line — batch export of a single record"
        );
        let records = all_records(&posts[0]);
        assert_eq!(records.len(), 1, "one line produces exactly one log record");
        let rec = records[0];
        assert_eq!(
            body_text(rec),
            "spec-shape-check",
            "the record body is the log message verbatim"
        );
        assert_eq!(
            rec.severity_number, 9,
            "info maps to severityNumber 9 (otel.ts:403)"
        );
        assert_eq!(
            rec.severity_text, "INFO",
            "info maps to severityText INFO (otel.ts:393)"
        );
        assert_eq!(
            record_attr(rec, "operation"),
            Some("config-reload"),
            "meta scalar entries ride as attributes"
        );
        let bool_present = rec.attributes.iter().any(|kv| {
            kv.key == "recovered"
                && matches!(
                    kv.value.as_ref().and_then(|v| v.value.as_ref()),
                    Some(opentelemetry_proto::tonic::common::v1::any_value::Value::BoolValue(true))
                )
        });
        assert!(bool_present, "bool meta entries carry as BoolValue");
        let int_present = rec.attributes.iter().any(|kv| {
            kv.key == "attempt"
                && matches!(
                    kv.value.as_ref().and_then(|v| v.value.as_ref()),
                    Some(opentelemetry_proto::tonic::common::v1::any_value::Value::IntValue(3))
                )
        });
        assert!(int_present, "integer meta entries carry as IntValue");
        assert_eq!(
            record_attr(rec, "detail"),
            Some(nested_expected.as_str()),
            "object meta entries carry ext-json stringified — never dropped, SIEM-readable"
        );
        assert_eq!(
            resource_attr(&posts[0], "service.name").as_deref(),
            Some("specbrick"),
            "the resource carries the service identity — the operator knows WHO logged"
        );
        assert_eq!(
            resource_attr(&posts[0], "service.version").as_deref(),
            Some("0.0.0"),
            "the resource carries the service version"
        );

        // ── measure 2: trace correlation — inside an active span the record
        // carries its ids (the auto-correlation measured in the sdk sources:
        // emit reads Context::current when the record has no explicit context).
        use opentelemetry::context::FutureExt as _;
        use opentelemetry::trace::TraceContextExt as _;
        let span = primebrick_sdk::telemetry::start_platform_span(
            "spec correlation-scope".to_string(),
            opentelemetry::trace::SpanKind::Internal,
            vec![],
        );
        let span_cx = match &span {
            primebrick_sdk::telemetry::PlatformSpan::Live(cx) => cx.clone(),
            primebrick_sdk::telemetry::PlatformSpan::Nop => {
                panic!("telemetry enabled — the span must be live")
            }
        };
        let span_ids = {
            let span_ref = span_cx.span();
            let sc = span_ref.span_context();
            (sc.trace_id().to_string(), sc.span_id().to_string())
        };
        async {
            logger::host_log("info", "correlated-line", None);
        }
        .with_context(span_cx)
        .await;
        span.end();
        flush_telemetry().await;

        let correlated = every_record(&shared)
            .into_iter()
            .find(|r| body_text(r) == "correlated-line")
            .expect("the correlated line reaches the collector");
        assert_eq!(
            hex(&correlated.trace_id),
            span_ids.0,
            "the log record carries the trace id of the span it happened inside — \
             the line hangs on the trace graph in the console"
        );
        assert_eq!(
            hex(&correlated.span_id),
            span_ids.1,
            "the log record carries the span id — exact placement in the cascade"
        );

        // ── measure 4: the severity ladder byte-exact. The floor drops to
        // debug first — otherwise the gate (correctly) swallows the debug
        // line before the sink and the ladder measures the gate, not the
        // mapping.
        logger::set_log_level("debug");
        logger::host_log("debug", "sev-debug", None);
        logger::host_log("done", "sev-done", None);
        logger::host_log("warn", "sev-warn", None);
        logger::host_log("error", "sev-error", None);
        flush_telemetry().await;
        let records = every_record(&shared);
        let sev_of = |body: &str| {
            records
                .iter()
                .find(|r| body_text(r) == body)
                .unwrap_or_else(|| panic!("{body} reaches the collector"))
                .severity_number
        };
        assert_eq!(sev_of("sev-debug"), 5, "debug maps to 5 (otel.ts:402)");
        assert_eq!(
            sev_of("sev-done"),
            9,
            "done maps to 9 — INFO family (otel.ts:404)"
        );
        assert_eq!(sev_of("sev-warn"), 13, "warn maps to 13 (otel.ts:405)");
        assert_eq!(sev_of("sev-error"), 17, "error maps to 17 (otel.ts:406)");

        // ── measure 3: the level gate governs export exactly like stdout.
        logger::set_log_level("warn");
        logger::host_log("info", "gated-below-floor", None);
        logger::host_log("warn", "passes-at-floor", None);
        flush_telemetry().await;
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        let records = every_record(&shared);
        assert!(
            records.iter().all(|r| body_text(r) != "gated-below-floor"),
            "a line below the configured floor NEVER reaches the collector — \
             the gate precedes the sink (logger.ts:311-317)"
        );
        assert!(
            records.iter().any(|r| body_text(r) == "passes-at-floor"),
            "a line at the floor exports normally"
        );

        // ── measure 6: the shutdown drain — the reference registers
        // shutdownTelemetry in the graceful-shutdown cleanup chain
        // (create-microservice.ts:1328, otel.ts:378-387): provider shutdown
        // FLUSHES the batch queue, so records emitted in the final seconds
        // of a brick's life still reach the collector. Without the drain
        // they die silently in the queue — the batch export timer never
        // fires inside a dying process.
        logger::set_log_level("info");
        let posts_before = shared.lock().unwrap().log_posts.len();
        logger::host_log("info", "final-line-before-shutdown", None);
        // NO flush here — the drain itself must deliver the bytes, or the
        // measure proves nothing.
        primebrick_sdk::telemetry::shutdown_telemetry().await;
        // the batch worker needs a beat to land the export after shutdown.
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        let posts_after = shared.lock().unwrap().log_posts.len();
        assert!(
            posts_after > posts_before,
            "the shutdown drain must deliver the queued records — \
             a brick's final lines reach the collector (otel.ts:378-387)"
        );
        assert!(
            every_record(&shared)
                .iter()
                .any(|r| body_text(r) == "final-line-before-shutdown"),
            "the final line itself arrives through the drain"
        );
    });
}
