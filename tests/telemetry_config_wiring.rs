//! RS-W74 slice T1-d — the config-plane telemetry wiring spec, end-user shaped.
//!
//! The end-user truth being proven: when the platform owner flips the
//! telemetry block in the shared configuration — one row in the operations
//! console, distributed by the BE — every rust service reconfigures its
//! trace pipeline with zero code changes and zero restarts. Before this
//! slice the wiring did not exist AT ALL: the spans rust learned to emit
//! in T1-a/b/c could never light up in production, because nothing ever
//! called configure outside the specs.
//!
//! What the spec measures (never the mechanism), against the LIVE spec-env
//! broker, through the REAL boot wiring — zero production-code shortcuts:
//!   1. a test-side responder answers `config.get` on the fabric exactly
//!      like the BE does — sealed envelope, wire-contractual shape — with
//!      a shared config whose telemetry block points at the recording
//!      collector;
//!   2. `wire_config_plane` — the byte-exact boot path every service
//!      runs — fetches it, applies it: afterwards a frame published
//!      through the sanctioned producer path produces a span that arrives
//!      at the collector. Before the wiring, nothing would ever arrive;
//!   3. the RESOURCE identity rides the export: the decoded OTLP resource
//!      carries service.name / service.version / service.instance.id —
//!      the semconv identity the operator's backend groups by
//!      (otel.ts:216-221), never per-span decoration.
//!
//! Scoping honesty: both application points (boot fetch and config.changed
//! convergence) funnel through the SAME refresh_config_planes code — the
//! boot fetch IS a refresh. Measuring the boot therefore covers the
//! application code the convergence rides; the convergence state machine
//! itself is conformance-measured in its own wave's specs.
//!
//! RED expectation at authoring time: compiles (the plane API exists) —
//! honest runtime RED: the wiring does not exist, so zero spans ever
//! arrive no matter what the config says.

use std::pin::Pin;
use std::sync::{Arc, Mutex};

use axum::{Router, body::Bytes, response::IntoResponse, routing::post};
use prost::Message;

use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
use primebrick_core::Value;
use primebrick_sdk::config_plane::wire_config_plane;
use primebrick_sdk::message_key_provider::{MessageKeyMaterial, MessageKeyProvider};
use primebrick_sdk::service_registrar::{
    decode_inbound_message, encode_outbound_message, publish_ephemeral_lossy,
};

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

// ── the journey spec ─────────────────────────────────────────────────────

#[test]
fn config_plane_lights_up_telemetry() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("tokio runtime");
    runtime.block_on(async {
        let (collector_url, shared) = spawn_collector().await;

        // ONE real provider — the fabric frames seal and open with the
        // same derivation on both sides, exactly like production.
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

        let nc = async_nats::connect(NATS_URL)
            .await
            .expect("the spec-env broker is up — dev-stack start spec-env");

        // ── the test-side BE: answer config.get with the crafted shared
        // config — the sealed-envelope wire shape, never a shortcut.
        {
            let nc_be = nc.clone();
            let kp = provider.clone();
            let endpoint = collector_url.clone();
            // the subscription is AWAITED here, never inside the spawn —
            // ordering truth: the SUB op reaches the broker before the boot
            // fetch can publish, the flush below actually means something.
            let be_sub = nc_be
                .subscribe("config.get")
                .await
                .expect("the config.get responder subscribes");
            tokio::spawn(async move {
                use futures_util::StreamExt as _;
                let mut sub = be_sub;
                while let Some(msg) = sub.next().await {
                    // the request must OPEN — foreign traffic is ignored,
                    // exactly like the real BE's posture.
                    if decode_inbound_message(&kp, &msg.payload).is_err() {
                        continue;
                    }
                    let answer = Value::object([
                        ("config_version".to_string(), Value::Number(1000.0)),
                        (
                            "telemetry".to_string(),
                            Value::object([
                                ("enabled".to_string(), Value::Bool(true)),
                                ("otlp_endpoint".to_string(), Value::string(endpoint.clone())),
                                ("sampler".to_string(), Value::string("always_on")),
                            ]),
                        ),
                    ]);
                    let sealed = encode_outbound_message(&kp, &answer).expect("seal");
                    if let Some(reply) = msg.reply {
                        let _ = nc_be
                            .publish(reply.to_string(), sealed.into())
                            .await;
                    }
                }
            });
        }
        // the subscription must reach the broker before the boot fetch —
        // same-connection ordering, flushed.
        nc.flush().await.expect("responder subscription flush");

        // ── act: the REAL boot wiring, byte-exact — what every rust
        // service runs at boot. Telemetry was NEVER configured before:
        // if the wiring is absent, nothing can ever arrive.
        wire_config_plane(&nc, provider.clone(), "specbrick", "1.2.3").await;

        // ── measure 1: the span arrives — the wiring lit the pipeline.
        // The probe emits INSIDE the poll loop: a single emission fired
        // before the application completes would be lost forever (the Nop
        // plane records nothing) — the honest eventual measurement emits,
        // flushes, checks, repeats.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(8);
        let mut found = false;
        while std::time::Instant::now() < deadline {
            publish_ephemeral_lossy(
                &nc,
                &provider,
                "probe.subject",
                &Value::object([("k".to_string(), Value::string("v"))]),
            )
            .await
            .expect("the probe publishes");
            primebrick_sdk::telemetry::flush_telemetry().await;
            let posts = shared.lock().unwrap().otlp_posts.clone();
            for body in &posts {
                let decoded = ExportTraceServiceRequest::decode(body.as_slice()).expect("decode");
                let has_probe = decoded
                    .resource_spans
                    .iter()
                    .flat_map(|rs| rs.scope_spans.iter())
                    .flat_map(|ss| ss.spans.iter())
                    .any(|s| s.name == "nats.publish probe.subject");
                if has_probe {
                    found = true;
                    break;
                }
            }
            if found {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        }
        assert!(
            found,
            "the probe span must arrive after the boot wiring applied the \
             telemetry block — before this slice nothing ever arrived"
        );

        // ── measure 2: the resource identity — decoded from the raw
        // export, the quadruple the backend groups by.
        let posts = shared.lock().unwrap().otlp_posts.clone();
        let mut resource_attrs: Vec<(String, String)> = Vec::new();
        for body in &posts {
            let decoded = ExportTraceServiceRequest::decode(body.as_slice()).expect("decode");
            for rs in &decoded.resource_spans {
                if let Some(resource) = &rs.resource {
                    for kv in &resource.attributes {
                        if let Some(v) = &kv.value
                            && let Some(opentelemetry_proto::tonic::common::v1::any_value::Value::StringValue(s)) =
                                v.value.as_ref()
                        {
                            resource_attrs.push((kv.key.clone(), s.clone()));
                        }
                    }
                }
            }
        }
        let lookup = |key: &str| {
            resource_attrs
                .iter()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v.clone())
        };
        assert_eq!(
            lookup("service.name").as_deref(),
            Some("specbrick"),
            "the resource carries the service identity — got {:?}",
            resource_attrs
        );
        assert_eq!(
            lookup("service.version").as_deref(),
            Some("1.2.3"),
            "the resource carries the artifact version"
        );
        assert!(
            lookup("service.instance.id").is_some(),
            "the resource carries the instance identity — replicas distinguishable"
        );
    });
}
