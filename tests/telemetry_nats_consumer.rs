//! RS-W74 slice T1-c2 — the NATS CONSUMER span spec, end-user shaped.
//!
//! The end-user truth being proven: when a fabric message ARRIVES at a
//! platform subscription, the consume side of the reference contract
//! (nats-client.ts:431) emits its span and the distributed chain closes
//! the circle — the operator watching the trace sees ONE unbroken line:
//! whoever published → the queue hop → whoever consumed. Never two
//! disconnected fragments with a void in between.
//!
//! What the spec measures (never the mechanism), against the LIVE spec-env
//! broker like the producer spec:
//!   1. config.changed end-to-end: a frame published through the
//!      sanctioned producer path is consumed by the platform subscription
//!      primitive — the exported CONSUMER span carries the reference
//!      shape (name `nats.consume <subject>`, kind CONSUMER byte 5, the
//!      messaging-semconv attribute pair) and its parent IS the producer
//!      span of that very publish, same trace id — the full circle
//!      producer → wire → consumer measured on real exported bytes;
//!   2. the vault-rotation-hint consumer — the second platform-owned
//!      subscription — same contract, measured through its extracted
//!      seam (wire_vault_rotation_hints).
//!
//! Both sides share ONE real MessageKeyProvider in the spec: the seal and
//! the open derive the same keys, so the decode path is the honest
//! success path, never a fixture shortcut.
//!
//! RED expectation at authoring time: the spec COMPILES (the seams exist
//! — wire_vault_rotation_hints is the behavior-neutral extraction of the
//! boot inline block) — the honest RED is runtime: zero CONSUMER spans
//! arrive because nothing emits them yet.

use std::pin::Pin;
use std::sync::{Arc, Mutex};

use axum::{Router, body::Bytes, response::IntoResponse, routing::post};
use prost::Message;

use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
use primebrick_core::Value;
use primebrick_sdk::message_key_provider::{MessageKeyMaterial, MessageKeyProvider};
use primebrick_sdk::service_registrar::{publish_ephemeral_lossy, wire_vault_rotation_hints};
use primebrick_sdk::shared_config::subscribe_config_changed;

const NATS_URL: &str = "127.0.0.1:4229";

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

/// One exported span reduced to the measurement shape: (name, kind,
/// trace id hex, span id hex, parent span id hex).
type SpanIndex = (String, i32, String, String, String);

fn collect_span_index(posts: &[Vec<u8>]) -> Vec<SpanIndex> {
    let mut index = Vec::new();
    for body in posts {
        let decoded = ExportTraceServiceRequest::decode(body.as_slice()).expect("decode");
        for span in all_spans(&decoded) {
            index.push((
                span.name.clone(),
                span.kind,
                hex(&span.trace_id),
                hex(&span.span_id),
                hex(&span.parent_span_id),
            ));
        }
    }
    index
}

// ── the journey spec ─────────────────────────────────────────────────────

#[test]
fn consumer_span_closes_the_circle() {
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

        // ONE real provider shared by both sides — seal and open derive
        // the same keys, the decode path is the honest success path.
        let provider = MessageKeyProvider::new(
            Box::new(|| {
                Box::pin(async {
                    Some(MessageKeyMaterial {
                        generation: 1,
                        generations: vec![("1".to_string(), "cGFydC1iLWZpeHR1cmU".to_string())],
                    })
                })
                    as Pin<Box<dyn std::future::Future<Output = Option<MessageKeyMaterial>> + Send>>
            }),
            "spec-part-a",
            std::time::Duration::from_millis(0),
        );
        provider.refresh().await;
        assert!(
            provider.current_key().is_some(),
            "the provider holds the generation — fixture sanity"
        );

        let nc = async_nats::connect(NATS_URL)
            .await
            .expect("the spec-env broker is up — dev-stack start spec-env");
        nc.flush().await.expect("nats flush");

        // boot BOTH platform subscriptions exactly like the boot does.
        let _config_sub = subscribe_config_changed(&nc, provider.clone(), |_payload| async {})
            .await
            .expect("config.changed subscription boots");
        let _vault_task = wire_vault_rotation_hints(&nc, provider.clone(), None)
            .await
            .expect("vault-hint subscription boots");
        // the subscription operations must reach the broker before the
        // publish — same-connection ordering plus a flushed roundtrip.
        nc.flush().await.expect("subscription flush");

        // ── act: publish one frame on each subject through the sanctioned
        // producer path — which emits its own PRODUCER span and injects
        // the traceparent, exactly like production.
        publish_ephemeral_lossy(
            &nc,
            &provider,
            "config.changed",
            &Value::object([("service".to_string(), Value::string("specbrick"))]),
        )
        .await
        .expect("the config.changed frame publishes");
        publish_ephemeral_lossy(
            &nc,
            &provider,
            "secret_vault.rotated",
            &Value::object([
                ("scope".to_string(), Value::string("global")),
                (
                    "name".to_string(),
                    Value::string("service_message_key_material"),
                ),
            ]),
        )
        .await
        .expect("the vault-hint frame publishes");

        // ── measure: poll the collector until both consumer spans arrive
        // (consume is asynchronous by construction — the eventual truth,
        // never a sleep-guess).
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let mut index = Vec::new();
        while std::time::Instant::now() < deadline {
            primebrick_sdk::telemetry::flush_telemetry().await;
            let posts = shared.lock().unwrap().otlp_posts.clone();
            index = collect_span_index(&posts);
            let config_consumer = index
                .iter()
                .any(|(n, k, _, _, _)| k == &5 && n == "nats.consume config.changed");
            let vault_consumer = index
                .iter()
                .any(|(n, k, _, _, _)| k == &5 && n == "nats.consume secret_vault.rotated");
            if config_consumer && vault_consumer {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        }

        // measure 1 — the config.changed circle, full parentage proof.
        let config_consumer = index
            .iter()
            .find(|(n, k, _, _, _)| k == &5 && n == "nats.consume config.changed")
            .unwrap_or_else(|| {
                panic!(
                    "the config.changed CONSUMER span must arrive — got {:?}",
                    index
                )
            });
        let config_producer = index
            .iter()
            .find(|(n, k, _, _, _)| k == &4 && n == "nats.publish config.changed")
            .expect("the config.changed PRODUCER span exists in the same export");
        assert_eq!(
            config_consumer.2, config_producer.2,
            "consumer and producer ride ONE trace — the circle closes"
        );
        assert_eq!(
            config_consumer.4, config_producer.3,
            "the consumer span's parent IS the producer span — the queue hop \
             is visible in the trace, never collapsed"
        );

        // measure 2 — the vault-hint circle, same contract.
        let vault_consumer = index
            .iter()
            .find(|(n, k, _, _, _)| k == &5 && n == "nats.consume secret_vault.rotated")
            .unwrap_or_else(|| {
                panic!("the vault-hint CONSUMER span must arrive — got {:?}", index)
            });
        let vault_producer = index
            .iter()
            .find(|(n, k, _, _, _)| k == &4 && n == "nats.publish secret_vault.rotated")
            .expect("the vault-hint PRODUCER span exists in the same export");
        assert_eq!(
            vault_consumer.2, vault_producer.2,
            "the vault-hint consume rides the publish's trace"
        );
        assert_eq!(
            vault_consumer.4, vault_producer.3,
            "the vault-hint consumer parents under its producer"
        );

        // the reference attribute pair on a consumer span — decoded from
        // the raw export batch, never assumed.
        let posts = shared.lock().unwrap().otlp_posts.clone();
        let mut consumer_attrs_checked = false;
        for body in &posts {
            let decoded = ExportTraceServiceRequest::decode(body.as_slice()).expect("decode");
            for span in all_spans(&decoded) {
                if span.kind == 5 && span.name == "nats.consume config.changed" {
                    assert_eq!(
                        attr(span, "messaging.system"),
                        Some("nats"),
                        "the messaging-semconv system attribute on the consumer"
                    );
                    assert_eq!(
                        attr(span, "messaging.destination.name"),
                        Some("config.changed"),
                        "the destination attribute is the subject"
                    );
                    consumer_attrs_checked = true;
                }
            }
        }
        assert!(
            consumer_attrs_checked,
            "the consumer span attribute proof actually ran"
        );
    });
}
