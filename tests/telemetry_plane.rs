//! RS-W74 slice T1 — the telemetry plane spec, end-user shaped.
//!
//! The end-user truth being proven: when a brick calls another service
//! through `internal_fetch`, the platform emits the CLIENT span the
//! reference contract defines (internal-client.ts:114-121) and the span
//! ARRIVES at the OTLP collector — the trace graph the operator reads.
//! The collector here is a recording in-process receiver: no mocks of the
//! exporter, the wire is real TCP on loopback and the bytes are the real
//! OTLP protobuf payload, decoded with the contract types.
//!
//! What the spec measures (never the mechanism):
//!   1. the span arrives with the reference shape — name `METHOD /path`,
//!      kind CLIENT, attributes http.request.method / url.full /
//!      server.address / url.path;
//!   2. the W3C traceparent propagates into the outbound request headers
//!      and the trace/span ids in the header ARE the ids of the exported
//!      span — the distributed parent-child chain is real, not decoration;
//!   3. telemetry disabled means zero bytes leave the process — the noop
//!      contract of the reference (`enabled=false` → zero exporter
//!      overhead).
//!
//! RED expectation at authoring time: `primebrick_sdk::telemetry` does not
//! exist — the compile error IS the honest measurement of the ledgered
//! gap (internal_client.rs:18-20). Once it exists, the runtime RED is
//! zero spans arriving because nothing emits.

use std::sync::{Arc, Mutex, Once};

use axum::{
    Router,
    body::Bytes,
    extract::Request,
    response::IntoResponse,
    routing::{get, post},
};
use prost::Message;

use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
use primebrick_sdk::http_signing::MessageKeySource;
use primebrick_sdk::internal_client::{configure_internal_client, internal_fetch};

// ── static key material — identical shape to the internal-client proofs ──

struct StaticKeySource;

impl MessageKeySource for StaticKeySource {
    fn key_for_generation(&self, generation: i64) -> Option<Vec<u8>> {
        if generation == 1 {
            Some(vec![0x42u8; 32])
        } else {
            None
        }
    }
    fn current_key(&self) -> Option<(Vec<u8>, i64)> {
        Some((vec![0x42u8; 32], 1))
    }
}

static BOOT: Once = Once::new();

fn boot_client_once() {
    BOOT.call_once(|| {
        primebrick_sdk::http_signing::set_message_key_source(Arc::new(StaticKeySource));
        configure_internal_client(
            "specbrick",
            Arc::new(|| {
                vec![(
                    "user-agent".to_string(),
                    "primebrick-specbrick/0.0.0 (specbrick) Rust".to_string(),
                )]
            }),
        );
    });
}

// ── the recording OTLP receiver — the collector end of the real wire ─────

#[derive(Default)]
struct Captured {
    /// Raw protobuf bodies of every POST /v1/traces — the collector bytes.
    otlp_posts: Vec<Vec<u8>>,
    /// The traceparent header the fake target saw inbound — proof the
    /// propagation wrote transport metadata on the real request.
    target_traceparent: Vec<String>,
}

type Shared = Arc<Mutex<Captured>>;

async fn record_otlp_post(
    axum::extract::State(shared): axum::extract::State<Shared>,
    body: Bytes,
) -> impl IntoResponse {
    shared.lock().unwrap().otlp_posts.push(body.to_vec());
    (
        [(axum::http::header::CONTENT_TYPE, "application/x-protobuf")],
        Bytes::from(
            opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceResponse::default()
                .encode_to_vec(),
        ),
    )
}

async fn fake_target(
    axum::extract::State(shared): axum::extract::State<Shared>,
    req: Request,
) -> impl IntoResponse {
    let traceparent = req
        .headers()
        .get("traceparent")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    if let Some(tp) = traceparent {
        shared.lock().unwrap().target_traceparent.push(tp);
    }
    "hello"
}

async fn spawn_receiver_and_target() -> (String, String, Shared) {
    let shared: Shared = Arc::new(Mutex::new(Captured::default()));

    let collector = Router::new()
        .route("/v1/traces", post(record_otlp_post))
        .with_state(shared.clone());
    let collector_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("collector binds");
    let collector_addr = collector_listener.local_addr().expect("collector addr");
    tokio::spawn(async move {
        axum::serve(collector_listener, collector)
            .await
            .expect("collector serves");
    });

    let target = Router::new()
        .route("/hello", get(fake_target))
        .route(
            "/fail",
            get(|| async { (axum::http::StatusCode::BAD_GATEWAY, "bad") }),
        )
        .with_state(shared.clone());
    let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("target binds");
    let target_addr = target_listener.local_addr().expect("target addr");
    tokio::spawn(async move {
        axum::serve(target_listener, target)
            .await
            .expect("target serves");
    });

    (
        format!("http://{collector_addr}"),
        format!("http://{target_addr}"),
        shared,
    )
}

// ── decode helpers — the OTLP contract types, never re-implemented ───────

fn attr<'s>(span: &'s opentelemetry_proto::tonic::trace::v1::Span, key: &str) -> Option<&'s str> {
    span.attributes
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

fn attr_int(span: &opentelemetry_proto::tonic::trace::v1::Span, key: &str) -> Option<i64> {
    span.attributes
        .iter()
        .find(|kv| kv.key == key)
        .and_then(|kv| {
            kv.value.as_ref().and_then(|v| match v.value.as_ref()? {
                opentelemetry_proto::tonic::common::v1::any_value::Value::IntValue(i) => Some(*i),
                _ => None,
            })
        })
}

fn all_spans(req: &ExportTraceServiceRequest) -> Vec<&opentelemetry_proto::tonic::trace::v1::Span> {
    req.resource_spans
        .iter()
        .flat_map(|rs| rs.scope_spans.iter())
        .flat_map(|ss| ss.spans.iter())
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// ── the journey spec — one end-to-end pass over the plane lifecycle ──────

#[test]
fn telemetry_plane_end_to_end() {
    boot_client_once();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("tokio runtime");
    runtime.block_on(async {
        let (collector_url, target_url, shared) = spawn_receiver_and_target().await;

        // telemetry enabled, pointing at the recording collector — the
        // exact config shape SharedConfig.telemetry carries in the
        // reference (otel.ts:60-77).
        primebrick_sdk::telemetry::configure_telemetry(
            primebrick_sdk::telemetry::TelemetryConfig {
                enabled: true,
                otlp_endpoint: Some(collector_url.clone()),
                otlp_headers: None,
                sampler: None,
                sampler_arg: None,
            },
            "specbrick",
            "0.0.0",
        );

        // the end-user action: one internal hop, exactly what a brick does
        // when it calls a sibling service.
        let response = internal_fetch("GET", &format!("{target_url}/hello"), &[], None)
            .await
            .expect("internal fetch lands");
        assert_eq!(response.status, 200, "the hop itself succeeds");

        primebrick_sdk::telemetry::flush_telemetry().await;

        // ── measure 1: the span arrives at the collector with the
        // reference shape.
        let posts = shared.lock().unwrap().otlp_posts.clone();
        assert_eq!(
            posts.len(),
            1,
            "exactly one OTLP POST must reach the collector after one hop — \
             batch export of a single span"
        );
        let decoded = ExportTraceServiceRequest::decode(posts[0].as_slice())
            .expect("the collector bytes decode as ExportTraceServiceRequest");
        let spans = all_spans(&decoded);
        assert_eq!(spans.len(), 1, "one hop produces exactly one span");
        let span = spans[0];
        assert_eq!(
            span.name, "GET /hello",
            "the reference span name is `METHOD /path` (internal-client.ts:114)"
        );
        assert_eq!(
            span.kind, 3,
            "SPAN_KIND_CLIENT — the enum byte of the OTLP contract"
        );
        assert_eq!(
            attr(span, "http.request.method"),
            Some("GET"),
            "reference attribute (internal-client.ts:117)"
        );
        assert_eq!(
            attr(span, "url.full"),
            Some(format!("{target_url}/hello").as_str()),
            "reference attribute (internal-client.ts:118)"
        );
        assert_eq!(
            attr(span, "url.path"),
            Some("/hello"),
            "reference attribute (internal-client.ts:120)"
        );
        assert!(
            attr(span, "server.address").is_some(),
            "reference attribute — the target host (internal-client.ts:119)"
        );

        // ── measure 2: traceparent propagates AND carries the identity of
        // the exported span — the parent-child chain is real.
        let parents = shared.lock().unwrap().target_traceparent.clone();
        assert_eq!(
            parents.len(),
            1,
            "the target saw exactly one traceparent header inbound"
        );
        let tp = &parents[0];
        let parts: Vec<&str> = tp.split('-').collect();
        assert_eq!(
            parts.len(),
            4,
            "W3C traceparent shape version-traceid-spanid-flags"
        );
        assert_eq!(parts[0], "00", "W3C version byte");
        assert_eq!(
            parts[1],
            hex(&span.trace_id),
            "the propagated trace id IS the exported span's trace id — the chain is real"
        );
        assert_eq!(
            parts[2],
            hex(&span.span_id),
            "the propagated parent id IS the exported span's own id"
        );
        assert_eq!(parts[3], "01", "sampled flag set — always_on default");

        // ── measure 3: telemetry disabled means zero further bytes leave
        // the process (the noop contract, otel.ts:13-15).
        primebrick_sdk::telemetry::configure_telemetry(
            primebrick_sdk::telemetry::TelemetryConfig {
                enabled: false,
                otlp_endpoint: None,
                otlp_headers: None,
                sampler: None,
                sampler_arg: None,
            },
            "specbrick",
            "0.0.0",
        );
        internal_fetch("GET", &format!("{target_url}/hello"), &[], None)
            .await
            .expect("the second hop also lands");
        primebrick_sdk::telemetry::flush_telemetry().await;
        assert_eq!(
            shared.lock().unwrap().otlp_posts.len(),
            1,
            "disabled telemetry exports nothing — the post count stays exactly where it was"
        );

        // ── measure 4: the error contract of the reference
        // (internal-client.ts:136,145) — response status >= 500 marks the
        // span ERROR and the response code rides as an attribute; a
        // transport failure marks ERROR with no response attribute.
        primebrick_sdk::telemetry::configure_telemetry(
            primebrick_sdk::telemetry::TelemetryConfig {
                enabled: true,
                otlp_endpoint: Some(collector_url.clone()),
                otlp_headers: None,
                sampler: None,
                sampler_arg: None,
            },
            "specbrick",
            "0.0.0",
        );
        let upstream_fail = internal_fetch("GET", &format!("{target_url}/fail"), &[], None)
            .await
            .expect("a 502 is still a completed hop — the caller reads the status");
        assert_eq!(upstream_fail.status, 502);

        // a guaranteed-closed port: bound and immediately dropped.
        let dead_port = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind dead probe");
            let port = listener.local_addr().expect("dead probe addr").port();
            drop(listener);
            port
        };
        let transport =
            internal_fetch("GET", &format!("http://127.0.0.1:{dead_port}/x"), &[], None).await;
        assert!(
            transport.is_err(),
            "the dead port refuses — transport failure class"
        );

        primebrick_sdk::telemetry::flush_telemetry().await;
        let posts = shared.lock().unwrap().otlp_posts.clone();
        assert!(
            posts.len() >= 2,
            "the error hops must export — posts grew past the first one, got {}",
            posts.len()
        );
        // spans accumulate across posts — flatten everything exported so far.
        let mut error_statuses = Vec::new();
        let mut response_codes = Vec::new();
        for body in &posts[1..] {
            let decoded = ExportTraceServiceRequest::decode(body.as_slice()).expect("decode");
            for span in all_spans(&decoded) {
                let status = span.status.as_ref().expect("span status present");
                error_statuses.push((span.name.clone(), status.code));
                if let Some(code) = attr_int(span, "http.response.status_code") {
                    response_codes.push((span.name.clone(), code));
                }
            }
        }
        assert!(
            error_statuses
                .iter()
                .any(|(name, code)| name == "GET /fail" && *code == 2),
            "the 502 hop carries STATUS_CODE_ERROR=2 on the wire — got {:?}",
            error_statuses
        );
        assert!(
            response_codes
                .iter()
                .any(|(name, code)| name == "GET /fail" && *code == 502),
            "the response code rides as an int attribute — got {:?}",
            response_codes
        );
        assert!(
            error_statuses
                .iter()
                .any(|(name, code)| name == "GET /x" && *code == 2),
            "the transport failure also marks ERROR — got {:?}",
            error_statuses
        );
        assert!(
            !response_codes.iter().any(|(name, _)| name == "GET /x"),
            "no response ever existed for the transport failure — no response attribute"
        );
    });
}
