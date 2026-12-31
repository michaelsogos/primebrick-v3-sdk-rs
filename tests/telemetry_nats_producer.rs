//! RS-W74 slice T1-c1 — the NATS PRODUCER span spec, end-user shaped.
//!
//! The end-user truth being proven: when a brick emits an event onto the
//! fabric, the platform emits the PRODUCER span the reference contract
//! defines (nats-client.ts:350/593) and the span's own context travels INSIDE
//! the message headers — so when a consumer anywhere in the constellation
//! processes that message, the operator sees it hang under the producer in
//! one unbroken trace, across the queue hop. And the heartbeat cascade —
//! the constant background chatter of presence frames — leaves zero
//! residue in the trace graph: the noise suppressor kills it at the source.
//!
//! What the spec measures (never the mechanism), against the LIVE spec-env
//! broker (spec-nats-lifecycle, jetstream-enabled, host loopback :4229 —
//! the governed fixture, reached through the chain's host networking):
//!   1. the emit produces exactly one PRODUCER span at the collector —
//!      name `nats.publish <subject>`, kind PRODUCER (OTLP byte 4),
//!      attributes messaging.system / messaging.destination.name;
//!   2. the propagation is REAL WIRE BYTES: the message as stored in the
//!      stream carries a traceparent header whose trace-id/span-id are
//!      EXACTLY the exported producer span's ids — consumed raw test-side,
//!      zero sdk involvement on the read path;
//!   3. the heartbeat noise dies at the source: presence frames published
//!      on `service.heartbeat` produce ZERO exported spans while honest
//!      traffic flows — the end-to-end proof of the noise sampler the
//!      user requirement demanded (otel.ts:176-188).
//!
//! RED expectation at authoring time: the spec COMPILES (plane API and
//! emit port exist) — the honest RED is runtime: no PRODUCER spans exist
//! because nothing emits them, and no traceparent header exists on the
//! wire.

use std::sync::{Arc, Mutex};

use axum::{Router, body::Bytes, response::IntoResponse, routing::post};
use prost::Message;

use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
use primebrick_core::Value;
use primebrick_sdk::nats_events::{
    NatsEntityEventPort, ensure_entity_events_stream, entity_event_subject,
};
use primebrick_sdk::service_registrar::publish_ephemeral_lossy;

const NATS_URL: &str = "127.0.0.1:4229";

// ── static key material — the window fixture over fixed bytes ────────────

struct StaticWindow;

impl primebrick_sdk::message_key_provider::MessageKeyWindow for StaticWindow {
    fn window_current_key(&self) -> Option<([u8; 32], i64)> {
        Some(([0x42u8; 32], 1))
    }
    fn window_key_for_generation(&self, generation: i64) -> Option<[u8; 32]> {
        if generation == 1 {
            Some([0x42u8; 32])
        } else {
            None
        }
    }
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

fn collect_span_index(posts: &[Vec<u8>]) -> Vec<(String, i32, String, String)> {
    // (name, kind, trace_id hex, span_id hex) of every exported span
    let mut index = Vec::new();
    for body in posts {
        let decoded = ExportTraceServiceRequest::decode(body.as_slice()).expect("decode");
        for span in all_spans(&decoded) {
            index.push((
                span.name.clone(),
                span.kind,
                hex(&span.trace_id),
                hex(&span.span_id),
            ));
        }
    }
    index
}

// ── the journey spec ─────────────────────────────────────────────────────

#[test]
fn producer_span_rides_the_wire() {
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

        // the live governed broker — never a mock: the wire bytes are the
        // measurement, and only a real broker stores them.
        let nc = async_nats::connect(NATS_URL)
            .await
            .expect("the spec-env broker is up — dev-stack start spec-env");
        let js = async_nats::jetstream::new(nc.clone());
        ensure_entity_events_stream(&js)
            .await
            .expect("the events stream ensures");

        // ── measure 1+2: one entity-event emit — the durable path of the
        // reference contract (nats-client.ts:593).
        // run-isolated uuid — the stream is persistent and retains 100
        // messages per subject by contract: reusing a fixed uuid across
        // runs would fetch the PREVIOUS run's message (measured: the RED
        // run's headerless frame shadowed the green one).
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .subsec_nanos();
        let uuid_value: &str =
            Box::leak(format!("018f3c7e-0000-7000-8000-{nanos:012}").into_boxed_str());
        let subject = entity_event_subject("specbrick", "invoice", uuid_value);
        let window = StaticWindow;
        let port = NatsEntityEventPort::new(js.clone(), &window, "specbrick");
        let draft = Value::object([(
            "event".to_string(),
            Value::object([
                ("entity".to_string(), Value::string("invoice")),
                ("uuid".to_string(), Value::string(uuid_value)),
                ("op".to_string(), Value::string("insert")),
            ]),
        )]);
        port.emit(&draft).await.expect("the emit durably stores");

        primebrick_sdk::telemetry::flush_telemetry().await;

        let posts = shared.lock().unwrap().otlp_posts.clone();
        let index = collect_span_index(&posts);
        let producers: Vec<_> = index
            .iter()
            .filter(|(name, kind, _, _)| kind == &4 && name.starts_with("nats.publish "))
            .collect();
        assert_eq!(
            producers.len(),
            1,
            "exactly one PRODUCER span for one emit — got {:?}",
            index
        );
        let (name, _, trace_id, span_id) = producers[0].clone();
        assert_eq!(
            name,
            format!("nats.publish {subject}"),
            "the reference span name carries the subject"
        );
        // the reference attribute pair — decoded from the same export batch
        let decoded = ExportTraceServiceRequest::decode(posts[0].as_slice()).expect("decode");
        let producer_span = all_spans(&decoded)
            .into_iter()
            .find(|s| s.kind == 4)
            .expect("the producer span is in the batch");
        assert_eq!(
            attr(producer_span, "messaging.system"),
            Some("nats"),
            "the messaging-semconv system attribute"
        );
        assert_eq!(
            attr(producer_span, "messaging.destination.name"),
            Some(subject.as_str()),
            "the destination attribute is the subject"
        );

        // measure 2 — the decisive one: the message AS STORED carries the
        // traceparent of exactly this span. Read raw, test-side, zero sdk.
        let consumer = js
            .get_stream("ENTITY_EVENTS")
            .await
            .expect("stream readable")
            .create_consumer(async_nats::jetstream::consumer::pull::Config {
                filter_subject: subject.clone(),
                ..Default::default()
            })
            .await
            .expect("the pull consumer creates");
        let mut messages = consumer
            .fetch()
            .max_messages(1)
            .messages()
            .await
            .expect("the fetch opens");
        use futures_util::StreamExt as _;
        let wire_msg = messages
            .next()
            .await
            .expect("one message in the stream")
            .expect("message decode ok");
        let wire_headers = wire_msg
            .message
            .headers
            .as_ref()
            .expect("the wire message carries headers — the propagation is real bytes");
        let wire_traceparent = wire_headers
            .get("traceparent")
            .map(|v| v.to_string())
            .expect("a traceparent header rides the stored message");
        let expected = format!("00-{trace_id}-{span_id}-01");
        assert_eq!(
            wire_traceparent, expected,
            "the stored traceparent IS the producer span's own context — \
             a consumer extracting it parents underneath, the queue hop \
             visible in the trace exactly like the reference contract"
        );

        // ── measure 3: the heartbeat noise dies at the source. Presence
        // frames on service.heartbeat produce the suppressed span name —
        // the exporter must NEVER see them, while honest traffic flows.
        let before = shared.lock().unwrap().otlp_posts.len();
        publish_ephemeral_lossy(
            &nc,
            &window,
            "service.heartbeat",
            &Value::object([("service".to_string(), Value::string("specbrick"))]),
        )
        .await
        .expect("the heartbeat publishes");
        publish_ephemeral_lossy(
            &nc,
            &window,
            "service.heartbeat",
            &Value::object([("service".to_string(), Value::string("specbrick"))]),
        )
        .await
        .expect("the second heartbeat publishes");
        primebrick_sdk::telemetry::flush_telemetry().await;

        let posts_after = shared.lock().unwrap().otlp_posts.clone();
        let new_index = collect_span_index(&posts_after[before.min(posts_after.len())..]);
        let heartbeat_leaks: Vec<_> = new_index
            .iter()
            .filter(|(name, _, _, _)| name.contains("service.heartbeat"))
            .collect();
        assert!(
            heartbeat_leaks.is_empty(),
            "zero heartbeat residue at the collector — the cascade dies at \
             the source, the operator's graph shows only honest traffic: {:?}",
            heartbeat_leaks
        );
    });
}
