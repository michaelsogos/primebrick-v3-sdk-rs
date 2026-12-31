//! RS-W74 slice T1-b — the SERVER span spec, end-user shaped.
//!
//! The end-user truth being proven: when an HTTP request ARRIVES at a
//! brick, the platform emits the SERVER span the reference contract
//! defines (http-server.ts:109-121) and the span continues the distributed
//! chain — the traceparent the caller sent becomes the parent of the
//! server span. The operator reading the trace graph sees the request
//! cross the wire boundary as one unbroken chain, not disconnected
//! fragments.
//!
//! What the spec measures (never the mechanism):
//!   1. the span arrives with the reference shape — name `METHOD /path`,
//!      kind SERVER (OTLP byte 2), attributes http.request.method /
//!      url.path / url.query / service.name;
//!   2. the parentage is REAL: a crafted inbound traceparent's trace-id
//!      and span-id appear as the exported span's trace_id and
//!      parent_span_id — the chain continues exactly;
//!   3. the response status rides as an attribute
//!      (http-server.ts:153-157);
//!   4. downstream parenting: a CLIENT span emitted inside the request
//!      handling carries the SERVER span's id as its parent — the rust
//!      equivalent of the reference's context.with wrapping — so the
//!      graph shows gateway → service → sibling as one cascade.
//!
//! RED expectation at authoring time: telemetry configure/flush exist
//! since T1-a, so this spec COMPILES — the honest RED was runtime: zero
//! SERVER spans arrived because nothing emitted them (measured).

use std::sync::{Arc, Mutex};

use axum::{Router, body::Bytes, response::IntoResponse, routing::post};
use prost::Message;

use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
use primebrick_sdk::http_server::{
    HttpResponse, PipelineError, RouteHandler, ServerConfig, create_http_server,
};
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

static CLIENT_BOOT: std::sync::Once = std::sync::Once::new();

fn boot_client_once() {
    CLIENT_BOOT.call_once(|| {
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

// ── the recording OTLP receiver — identical shape to the plane spec ──────

#[derive(Default)]
struct Captured {
    otlp_posts: Vec<Vec<u8>>,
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

async fn spawn_collector() -> (String, Shared) {
    let shared: Shared = Arc::new(Mutex::new(Captured::default()));
    let collector = Router::new()
        .route("/v1/traces", post(record_otlp_post))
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

async fn spawn_hello_target() -> String {
    let target = Router::new().route("/hello", axum::routing::get(|| async { "hello" }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("target binds");
    let addr = listener.local_addr().expect("target addr");
    tokio::spawn(async move {
        axum::serve(listener, target).await.expect("target serves");
    });
    format!("http://{addr}")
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

// ── the raw HTTP probe — zero sdk involvement, full header control ───────

async fn raw_http_get(port: u16, target: &str, extra_headers: &[(&str, &str)]) -> u16 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("probe connects");
    let mut request = format!("GET {target} HTTP/1.1\r\nhost: 127.0.0.1\r\nconnection: close\r\n");
    for (name, value) in extra_headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str("\r\n");
    stream
        .write_all(request.as_bytes())
        .await
        .expect("probe writes");
    let mut response = Vec::new();
    stream
        .read_to_end(&mut response)
        .await
        .expect("probe reads");
    let head = String::from_utf8_lossy(&response);
    head.split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .expect("the response carries a status code")
}

// ── the journey spec ─────────────────────────────────────────────────────

#[test]
fn server_span_continues_the_chain() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("tokio runtime");
    runtime.block_on(async {
        let (collector_url, shared) = spawn_collector().await;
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

        boot_client_once();
        let target_url = spawn_hello_target().await;
        // the route handler performs one internal hop — exactly what a
        // brick does when its business logic calls a sibling service. The
        // CLIENT span of that hop must parent to THIS request's SERVER
        // span, never float free.
        let hop_url = target_url.clone();
        let route_handler: RouteHandler = Arc::new(move |_req, mut res| {
            let hop_url = hop_url.clone();
            Box::pin(async move {
                let _ = internal_fetch("GET", &format!("{hop_url}/hello"), &[], None).await;
                res.write_head(200, &[("content-type", "application/json")]);
                res.end(b"{}");
                Ok((res, true))
            })
                as futures_util::future::BoxFuture<
                    'static,
                    Result<(HttpResponse, bool), PipelineError>,
                >
        });
        let server = create_http_server(
            0,
            ServerConfig {
                service_name: "specbrick".to_string(),
                service_version: "0.0.0".to_string(),
                service_url: None,
                health_check: None,
                route_handler: Some(route_handler),
                identity_exempt_paths: vec![],
                internal_provenance: "off".to_string(),
            },
        )
        .await
        .expect("the server boots");

        // the crafted upstream traceparent — the operator's chain started
        // somewhere upstream (the gateway in production), and the server
        // span MUST continue it, never restart it.
        let upstream_trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
        let upstream_span_id = "00f067aa0ba902b7";
        let traceparent = format!("00-{upstream_trace_id}-{upstream_span_id}-01");

        let status = raw_http_get(
            server.port,
            "/health?probe=1",
            &[("traceparent", traceparent.as_str())],
        )
        .await;
        assert_eq!(status, 200, "the health endpoint answers — the hop is real");

        primebrick_sdk::telemetry::flush_telemetry().await;

        // ── measures 1+2+3: exactly one SERVER span, reference shape, real
        // parentage, response status attribute.
        let posts = shared.lock().unwrap().otlp_posts.clone();
        assert!(
            !posts.is_empty(),
            "at least one OTLP POST must reach the collector — the SERVER span exists"
        );
        let mut server_spans = Vec::new();
        for body in &posts {
            let decoded = ExportTraceServiceRequest::decode(body.as_slice()).expect("decode");
            for span in all_spans(&decoded) {
                if span.kind == 2 {
                    server_spans.push((
                        span.name.clone(),
                        hex(&span.trace_id),
                        hex(&span.parent_span_id),
                        attr_int(span, "http.response.status_code"),
                        attr(span, "url.query").map(|s| s.to_string()),
                        attr(span, "service.name").map(|s| s.to_string()),
                    ));
                }
            }
        }
        assert_eq!(
            server_spans.len(),
            1,
            "exactly one SERVER span for one inbound request — got {:?}",
            server_spans
        );
        let (name, trace_id, parent_span_id, response_code, query, service) = &server_spans[0];
        assert_eq!(
            name, "GET /health",
            "the reference span name is `METHOD /path` — query excluded (http-server.ts:111)"
        );
        assert_eq!(
            trace_id, upstream_trace_id,
            "the server span CONTINUES the upstream trace — never a new one"
        );
        assert_eq!(
            parent_span_id, upstream_span_id,
            "the crafted inbound span id IS the parent — the chain is real"
        );
        assert_eq!(
            *response_code,
            Some(200),
            "the response status rides as an attribute (http-server.ts:154)"
        );
        assert_eq!(
            query.as_deref(),
            Some("?probe=1"),
            "url.query carries the reference form — leading question mark, url.search semantics"
        );
        assert_eq!(service.as_deref(), Some("specbrick"));

        // ── measure 4: downstream parenting. The probe hits the routed
        // endpoint whose handler performs the internal hop; the CLIENT
        // span of that hop must hang under THIS request's SERVER span.
        let hop_status = raw_http_get(
            server.port,
            "/hop",
            &[("traceparent", traceparent.as_str())],
        )
        .await;
        assert_eq!(hop_status, 200, "the routed hop answers");

        primebrick_sdk::telemetry::flush_telemetry().await;

        let posts = shared.lock().unwrap().otlp_posts.clone();
        let mut hop_server: Option<(Vec<u8>, Vec<u8>)> = None; // (span_id, trace_id)
        let mut hop_client: Option<(Vec<u8>, Vec<u8>, Vec<u8>)> = None; // (span_id, parent_id, trace_id)
        for body in &posts {
            let decoded = ExportTraceServiceRequest::decode(body.as_slice()).expect("decode");
            for span in all_spans(&decoded) {
                if span.kind == 2 && span.name == "GET /hop" {
                    hop_server = Some((span.span_id.clone(), span.trace_id.clone()));
                }
                if span.kind == 3 && span.name == "GET /hello" {
                    hop_client = Some((
                        span.span_id.clone(),
                        span.parent_span_id.clone(),
                        span.trace_id.clone(),
                    ));
                }
            }
        }
        let (server_span_id, server_trace_id) =
            hop_server.expect("the /hop SERVER span exists — got none");
        let (_client_id, client_parent_id, client_trace_id) =
            hop_client.expect("the internal hop CLIENT span exists — got none");
        assert_eq!(
            hex(&client_trace_id),
            upstream_trace_id,
            "the whole cascade rides ONE trace — gateway to sibling"
        );
        assert_eq!(
            hex(&server_trace_id),
            upstream_trace_id,
            "the /hop server span continues the same trace"
        );
        assert_eq!(
            client_parent_id, server_span_id,
            "the CLIENT span's parent IS the SERVER span — the reference's \
             context.with wrapping mirrored: the graph is one cascade, \
             never disconnected fragments"
        );

        server.close().await;
    });
}
