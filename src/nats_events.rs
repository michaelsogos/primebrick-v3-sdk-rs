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
        let ack = self
            .js
            .publish(subject.clone(), sealed.into())
            .await
            .map_err(|e| format!("jetstream publish on {subject}: {e}"))?
            .await
            .map_err(|e| format!("jetstream ack on {subject}: {e}"))?;
        Ok(ack.sequence)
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
