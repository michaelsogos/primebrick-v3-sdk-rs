//! Entity-events NATS port — Rust implementation of the fabric contract.
//! Faithful port of `primebrick-v3-sdk-py/src/primebrick_sdk/nats_events.py`.
//!
//! Contract sources (never re-invented here):
//! - subject shape `events.<service>.<entity>.<uuid>` — the action lives in
//!   the payload, never in the subject;
//! - stream ENTITY_EVENTS: filter `events.>`, max age 72h, per-subject 100,
//!   discard old — ensure is idempotent at boot, never an update;
//! - wire: envelope-only, AES-256-GCM sealed — plaintext on the wire is
//!   rejected by construction; the frame is ext-json `{p, h}`;
//! - key derivation: `enc_key(gen) = HMAC-SHA256(partA, partB + ":" + gen)`
//!   — the split-key dual-control model; partA is the fleet compile-time
//!   constant, partB never transits on NATS.

use primebrick_core::{OrderedObject, Value, seal_envelope};

use crate::message_key_provider::MessageKeyWindow;

pub const ENTITY_EVENTS_STREAM: &str = "ENTITY_EVENTS";
pub const ENTITY_EVENTS_FILTER: &str = "events.>";
pub const ENTITY_EVENTS_MAX_AGE_SECS: u64 = 72 * 3600;
pub const ENTITY_EVENTS_MAX_MSGS_PER_SUBJECT: i64 = 100;

/// partA — the fleet-common derivation root, defined ONCE in
/// `message_key_provider` (the faithful contract port) and re-exported here
/// for the events-emission consumers. Single definition, zero duplication.
pub use crate::message_key_provider::MESSAGE_KEY_PART_A;

pub fn entity_event_subject(service_code: &str, entity: &str, uuid_value: &str) -> String {
    format!("events.{service_code}.{entity}.{uuid_value}")
}

/// Stream ensure — idempotent boot pattern: create when absent, never
/// update an existing stream's configuration (mirror of the reference:
/// stream_info NotFound → add_stream, otherwise nothing).
pub async fn ensure_entity_events_stream(
    js: &async_nats::jetstream::Context,
) -> Result<(), String> {
    let config = async_nats::jetstream::stream::Config {
        name: ENTITY_EVENTS_STREAM.to_string(),
        subjects: vec![ENTITY_EVENTS_FILTER.to_string()],
        max_age: std::time::Duration::from_secs(ENTITY_EVENTS_MAX_AGE_SECS),
        max_messages_per_subject: ENTITY_EVENTS_MAX_MSGS_PER_SUBJECT,
        discard: async_nats::jetstream::stream::DiscardPolicy::Old,
        ..Default::default()
    };
    js.get_or_create_stream(config)
        .await
        .map_err(|e| format!("ensure_entity_events_stream: {e}"))?;
    Ok(())
}

/// The EntityEventPort the dal emits through — stamps `service`/`subject`
/// onto the draft (the repo knows neither), publishes JetStream-durable,
/// envelope-sealed. Fire-and-forget isolation is the CALLER's contract;
/// this port raises its own failures honestly.
pub struct NatsEntityEventPort<'a> {
    js: async_nats::jetstream::Context,
    provider: &'a (dyn MessageKeyWindow + Send + Sync),
    service_code: String,
}

impl<'a> NatsEntityEventPort<'a> {
    pub fn new(
        js: async_nats::jetstream::Context,
        provider: &'a (dyn MessageKeyWindow + Send + Sync),
        service_code: &str,
    ) -> Self {
        Self {
            js,
            provider,
            service_code: service_code.to_string(),
        }
    }

    pub async fn emit(&self, draft: &Value) -> Result<u64, String> {
        let draft_obj = draft.as_object().ok_or("emit: draft is not an object")?;
        let event = draft_obj
            .get("event")
            .and_then(|e| e.as_object())
            .ok_or("emit: draft.event missing")?;
        let entity = event
            .get("entity")
            .and_then(|v| v.as_str())
            .ok_or("emit: draft.event.entity missing")?;
        let uuid_value = event
            .get("uuid")
            .and_then(|v| v.as_str())
            .ok_or("emit: draft.event.uuid missing")?;
        let subject = entity_event_subject(&self.service_code, entity, uuid_value);

        // the port stamps service+subject onto the draft — appended after
        // the repo-owned keys, wire-contractual order.
        let mut stamped_event = OrderedObject::new();
        for (k, v) in event.iter() {
            stamped_event.insert(k, v.clone());
        }
        stamped_event.insert("service", Value::string(&self.service_code));
        stamped_event.insert("subject", Value::string(&subject));

        let mut stamped = OrderedObject::new();
        for (k, v) in draft_obj.iter() {
            if k == "event" {
                stamped.insert(k, Value::Object(stamped_event.clone()));
            } else {
                stamped.insert(k, v.clone());
            }
        }

        let (key, generation) = self.provider.window_current_key().ok_or(
            "MESSAGE_KEY_PROVIDER_UNAVAILABLE: no current generation — cannot seal outbound message",
        )?;
        let sealed = seal_envelope(&key, generation, &Value::Object(stamped), &[]);
        // the PRODUCER span of the reference contract (nats-client.ts:593) —
        // the messaging-semconv shape of the durable async handoff. The
        // injected traceparent is the span's OWN context: the consumer
        // downstream becomes ITS child and the queue hop stays visible in
        // the trace instead of collapsing onto the producer's parent.
        let span = crate::telemetry::start_platform_span(
            format!("nats.publish {subject}"),
            opentelemetry::trace::SpanKind::Producer,
            vec![
                opentelemetry::KeyValue::new("messaging.system", "nats"),
                opentelemetry::KeyValue::new("messaging.destination.name", subject.clone()),
            ],
        );
        let mut hdrs = async_nats::HeaderMap::new();
        span.inject(|name, value| {
            hdrs.insert(name, value);
        });
        let result = async {
            self.js
                .publish_with_headers(subject.clone(), hdrs, sealed.into())
                .await
                .map_err(|e| format!("jetstream publish on {subject}: {e}"))?
                .await
                .map_err(|e| format!("jetstream ack on {subject}: {e}"))
        }
        .await;
        // the reference error contract: status ERROR on failure, the error
        // rethrown, the span ended in finally — single-end shape here.
        if let Err(e) = &result {
            span.set_error(e);
        }
        span.end();
        Ok(result?.sequence)
    }
}

impl<'a> primebrick_dal_pg::entity_events::EntityEventPort for NatsEntityEventPort<'a> {
    fn emit<'s>(
        &'s self,
        draft: &'s Value,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<u64, String>> + Send + 's>> {
        Box::pin(NatsEntityEventPort::emit(self, draft))
    }
}

pub fn make_nats_entity_event_port<'a>(
    js: async_nats::jetstream::Context,
    provider: &'a (dyn MessageKeyWindow + Send + Sync),
    service_code: &str,
) -> NatsEntityEventPort<'a> {
    NatsEntityEventPort::new(js, provider, service_code)
}

// ── boot wiring + composition seam — mirror of nats_events.py ───────────────

use std::sync::{Arc, OnceLock};

use crate::message_key_provider::MessageKeyProvider;

/// The process-global wiring state: the provider Arc kept alive so the port
/// can borrow it for the process lifetime, and the installed port singleton
/// every service composition reads. None before wiring — writes are eventless
/// by construction, exactly like the reference.
static WIRING_PROVIDER: OnceLock<Arc<MessageKeyProvider>> = OnceLock::new();
static ENTITY_EVENT_PORT: OnceLock<
    Arc<dyn primebrick_dal_pg::entity_events::EntityEventPort + Send + Sync>,
> = OnceLock::new();

/// The composition-time read seam — mirror of python `get_entity_event_port`:
/// services pass this into `with_event_port(...)` at construction. None before
/// wiring: writes are eventless by construction, never a boot failure.
pub fn get_entity_event_port()
-> Option<Arc<dyn primebrick_dal_pg::entity_events::EntityEventPort + Send + Sync>> {
    ENTITY_EVENT_PORT.get().cloned()
}

/// The boot wiring — mirror of python `wire_entity_events` (itself the mirror
/// of wireEntityEventEmission + the onConnect effects):
///
/// 1. ensure the ENTITY_EVENTS stream (idempotent — failure tolerated here,
///    loud at first traffic exactly like the reference);
/// 2. construct the emission port over the boot key provider — the SAME
///    singleton the fabric message sealing already uses: entity events are
///    fabric-sealed traffic, never a second key chain;
/// 3. install the singleton every service composition reads. Idempotent by
///    construction: a second wiring is a no-op.
///
/// The python reference wraps the port in a sync fire-and-forget adapter
/// because its services are sync-callers; the rust write path is async
/// end-to-end and the dal already awaits-and-swallows — no wrapper exists
/// here because no impedance mismatch exists.
pub async fn wire_entity_events(
    nc: &async_nats::Client,
    provider: Arc<MessageKeyProvider>,
    service_code: &str,
) {
    if ENTITY_EVENT_PORT.get().is_some() {
        return;
    }
    let js = async_nats::jetstream::new(nc.clone());
    if let Err(exc) = ensure_entity_events_stream(&js).await {
        eprintln!(
            "[entity-events] ENTITY_EVENTS stream ensure failed at boot — first traffic retries honestly: {exc}"
        );
    }
    let _ = WIRING_PROVIDER.set(provider);
    let provider_static: &'static (dyn MessageKeyWindow + Send + Sync) =
        WIRING_PROVIDER.get().expect("just wired").as_ref();
    let port: Arc<dyn primebrick_dal_pg::entity_events::EntityEventPort + Send + Sync> =
        Arc::new(NatsEntityEventPort::new(js, provider_static, service_code));
    let _ = ENTITY_EVENT_PORT.set(port);
}
