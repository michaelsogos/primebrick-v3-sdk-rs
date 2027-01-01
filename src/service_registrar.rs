//! service_registrar — service lifecycle registrar, Rust implementation of
//! the fabric contract. Faithful port of
//! `primebrick-v3-sdk-py/src/primebrick_sdk/service_registrar.py`:
//!
//! register is a sealed request/reply retried forever until the BE acks it,
//! heartbeat is immediate-first and fire-and-forget, unregister is
//! fire-and-forget. Periodic re-registration ticks with the heartbeat
//! cadence (R.48 rendezvous-by-repetition — the extinct gateway_online
//! beacon is never consumed, R.50). The crypto/envelope primitives are
//! reused from core-rs — never re-implemented here.
//!
//! Heartbeat task shape: the reference loop borrows the registrar object;
//! in Rust a spawned task is 'static, so the registrar is shared through
//! `Arc` — `start_heartbeat`/`stop_heartbeat` are `self: &Arc<Self>`
//! methods, and the loop uses the same injected health check, the same
//! config, the same machinery. Nothing is re-created, nothing diverges.

use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use primebrick_core::{
    MessageEnvelope, OrderedObject, Value, ext_json_parse, is_envelope, open_envelope,
    seal_envelope,
};

use crate::instance_identity::get_instance_id;
use crate::message_key_provider::{MessageKeyProvider, MessageKeyWindow};

pub const SERVICE_SUBJECT_REGISTER: &str = "service.register";
/// Wave-4/RS-W77 proof attachment — the ONE seam where certification enters
/// the wire (mirror of service-registrar.ts attachProof). The payload is
/// signed VERBATIM before the proof fields are added; the verifier strips
/// exactly `certificate`+`payload_signature` and verifies the rest
/// byte-for-byte. Absent identity the payload travels unsigned —
/// observe-mode by construction, the gate decision lives in the verifier
/// never here.
pub fn attach_proof(payload: &Value, identity: Option<(&[u8], &Value)>) -> Value {
    let Some((seed, certificate)) = identity else {
        return payload.clone();
    };
    let signature = primebrick_core::sign_service_payload(payload, seed)
        .expect("runtime seed is always 32 bytes — signing is infallible here");
    let mut obj = match payload.as_object() {
        Some(o) => o.clone(),
        None => return payload.clone(),
    };
    obj.insert("certificate", certificate.clone());
    obj.insert("payload_signature", Value::string(signature));
    Value::Object(obj)
}

pub const SERVICE_SUBJECT_HEARTBEAT: &str = "service.heartbeat";
pub const SERVICE_SUBJECT_UNREGISTER: &str = "service.unregister";
pub const SERVICE_SUBJECT_STALE: &str = "service.stale";
pub const SERVICE_SUBJECT_GATEWAY_ONLINE: &str = "service.gateway_online";

pub const REGISTER_REQUEST_TIMEOUT_MS: u64 = 3000;
pub const REGISTER_RETRY_BACKOFF_SECONDS: u64 = 5;

fn current_key(key_provider: &impl MessageKeyWindow) -> Result<([u8; 32], i64), String> {
    key_provider.window_current_key().ok_or_else(|| {
        "MESSAGE_KEY_PROVIDER_UNAVAILABLE: no current generation — cannot seal outbound message"
            .to_string()
    })
}

/// Encode the fabric outbound frame: ext-json plaintext inside the sealed
/// envelope, envelope itself ext-json encoded. Transport-header splitting is
/// out of scope for the lifecycle surface — lifecycle carries no auth headers.
pub fn encode_outbound_message(
    key_provider: &impl MessageKeyWindow,
    payload: &Value,
) -> Result<Vec<u8>, String> {
    let (key, generation) = current_key(key_provider)?;
    Ok(seal_envelope(&key, generation, payload, &[]).into_bytes())
}

/// Open a sealed inbound fabric frame and return its business payload.
/// Plaintext or unauthenticated content is rejected by open_envelope/ext-json —
/// there is no plaintext fallback.
pub fn decode_inbound_message(
    key_provider: &impl MessageKeyWindow,
    payload: &[u8],
) -> Result<Value, String> {
    let text = std::str::from_utf8(payload).map_err(|e| e.to_string())?;
    let parsed = ext_json_parse(text).map_err(|e| e.to_string())?;
    if !is_envelope(&parsed) {
        return Err(
            "MESSAGE_PLAINTEXT_REJECTED: inbound payload is not a sealed envelope — plaintext on the NATS wire is rejected by construction"
                .to_string(),
        );
    }
    let obj = parsed.as_object().ok_or("envelope is not an object")?;
    let numeric = |key: &str| match obj.get(key) {
        Some(Value::BigInt(b)) => i64::try_from(b).ok(),
        Some(Value::Number(n)) if n.fract() == 0.0 => Some(*n as i64),
        _ => None,
    };
    let envelope = MessageEnvelope {
        enc: numeric("enc").ok_or("envelope enc missing")?,
        r#gen: numeric("gen").ok_or("envelope gen missing")?,
        iv: obj
            .get("iv")
            .and_then(|v| v.as_str())
            .ok_or("envelope iv missing")?
            .to_string(),
        data: obj
            .get("data")
            .and_then(|v| v.as_str())
            .ok_or("envelope data missing")?
            .to_string(),
    };
    let opened = open_envelope(&envelope, |g| {
        key_provider
            .window_key_for_generation(g)
            .map(|k| k.to_vec())
    })
    .map_err(|e| e.to_string())?;
    Ok(opened.payload)
}

/// Caller side of the fabric correlation-reply pattern.
///
/// Private inbox subscription first, sealed publish with reply subject, bounded
/// wait. NATS no-responders is a fast failure (503 headers-only reply); timeout
/// and reply-error envelopes reject honestly. The response payload is opened
/// through the same envelope contract as every other fabric message.
pub async fn call_nats(
    nc: &async_nats::Client,
    key_provider: &impl MessageKeyWindow,
    subject: &str,
    payload: &Value,
    timeout_ms: u64,
) -> Result<Value, String> {
    let inbox = nc.new_inbox();
    let mut sub = nc
        .subscribe(inbox.clone())
        .await
        .map_err(|e| format!("subscribe inbox: {e}"))?;
    nc.flush().await.map_err(|e| format!("flush: {e}"))?;
    let outbound = encode_outbound_message(key_provider, payload)?;
    nc.publish_with_reply(subject.to_string(), inbox, outbound.into())
        .await
        .map_err(|e| format!("publish on {subject}: {e}"))?;

    use futures_util::StreamExt;
    let msg = match tokio::time::timeout(std::time::Duration::from_millis(timeout_ms), sub.next())
        .await
    {
        Ok(Some(msg)) => msg,
        Ok(None) => return Err(format!("callNats reply channel closed on {subject}")),
        Err(_) => {
            return Err(format!(
                "callNats timeout after {timeout_ms}ms on {subject}"
            ));
        }
    };
    if msg.status.map(|s| s.as_u16()) == Some(503) {
        return Err(format!("no responders for {subject}"));
    }
    let decoded = decode_inbound_message(key_provider, &msg.payload)?;
    if let Some(err) = decoded
        .as_object()
        .and_then(|o| o.get("error"))
        .and_then(|e| e.as_object())
    {
        let code = err.get("code").and_then(|v| v.as_str()).unwrap_or("ERROR");
        let message = err.get("message").and_then(|v| v.as_str()).unwrap_or("");
        return Err(format!("{code}: {message}"));
    }
    Ok(decoded)
}

/// Core-NATS fire-and-forget publish — the only legitimate primitive for
/// lifecycle presence frames. No persistence, no redelivery, no ack.
pub async fn publish_ephemeral_lossy(
    nc: &async_nats::Client,
    key_provider: &impl MessageKeyWindow,
    subject: &str,
    payload: &Value,
) -> Result<(), String> {
    let outbound = encode_outbound_message(key_provider, payload)?;
    // the PRODUCER span of the reference contract (nats-client.ts:350) —
    // same messaging-semconv shape as the durable path. Presence frames
    // land on service.heartbeat — the noise-suppressing sampler kills the
    // family AT THE SOURCE by exact name, and the parent-based inner
    // sampler propagates the unsampled decision through the injected
    // traceparent: the whole heartbeat cascade dies at zero export cost.
    let span = crate::telemetry::start_platform_span(
        format!("nats.publish {subject}"),
        opentelemetry::trace::SpanKind::Producer,
        vec![
            opentelemetry::KeyValue::new("messaging.system", "nats"),
            opentelemetry::KeyValue::new("messaging.destination.name", subject.to_string()),
        ],
    );
    let mut hdrs = async_nats::HeaderMap::new();
    span.inject(|name, value| {
        hdrs.insert(name, value);
    });
    let result = nc
        .publish_with_headers(subject.to_string(), hdrs, outbound.into())
        .await
        .map_err(|e| format!("publish on {subject}: {e}"));
    if let Err(e) = &result {
        span.set_error(e);
    }
    span.end();
    result
}

/// Adapt the NATS transport metadata into the plane's carrier shape — the
/// conversion belongs to the transport seam, never to the plane (the
/// plane never knows async-nats exists). Keys normalize lowercase: the
/// W3C propagation names are lowercase by specification.
pub(crate) fn nats_headers_carrier(
    headers: Option<&async_nats::HeaderMap>,
) -> std::collections::HashMap<String, String> {
    let mut map = std::collections::HashMap::new();
    if let Some(h) = headers {
        for (name, values) in h.iter() {
            if let Some(first) = values.first() {
                map.insert(name.to_string().to_lowercase(), first.to_string());
            }
        }
    }
    map
}

/// The vault-rotation-hint consumer — extracted from the boot inline
/// block so the seam is callable in measurement: metadata-only broadcast
/// on the dedicated subject; the correct consumer reaction is a
/// direct-DAL re-read. The task lives for the process; the caller owns
/// the handle.
pub async fn wire_vault_rotation_hints(
    nc: &async_nats::Client,
    provider: Arc<MessageKeyProvider>,
    enrollment: Option<Arc<crate::brick_runtime_identity::EnrollmentLoopHolder>>,
) -> Result<tokio::task::JoinHandle<()>, String> {
    let mut sub = nc
        .subscribe("secret_vault.rotated")
        .await
        .map_err(|e| format!("vault-hint subscribe: {e}"))?;
    Ok(tokio::spawn(async move {
        use futures_util::StreamExt as _;
        while let Some(msg) = sub.next().await {
            // the CONSUMER span of the reference contract
            // (nats-client.ts:431): the parent extracted from the wire
            // headers — the chain crosses the queue hop and the operator
            // sees producer → consumer as one cascade, never fragments.
            let carrier = nats_headers_carrier(msg.headers.as_ref());
            let parent_cx = crate::telemetry::extract_context(&carrier);
            let span = crate::telemetry::start_platform_span_with_parent(
                format!("nats.consume {}", msg.subject),
                opentelemetry::trace::SpanKind::Consumer,
                vec![
                    opentelemetry::KeyValue::new("messaging.system", "nats"),
                    opentelemetry::KeyValue::new(
                        "messaging.destination.name",
                        msg.subject.to_string(),
                    ),
                ],
                &parent_cx,
            );
            let process = async {
                let hint = match decode_inbound_message(&provider, &msg.payload) {
                    Ok(v) => v,
                    Err(e) => return Err(e),
                };
                let Some(obj) = hint.as_object() else {
                    return Ok(());
                };
                let scope = obj.get("scope").and_then(|v| v.as_str());
                let name = obj.get("name").and_then(|v| v.as_str());
                if scope == Some("global") && name == Some("service_message_key_material") {
                    provider.refresh().await;
                    // the certificate pins the mesh generation at issuance —
                    // re-certify the same boot key against the new generation
                    // (wave-4 self-heal, create-microservice.ts:836-838).
                    if let Some(holder) = &enrollment {
                        holder.reenroll();
                    }
                }
                Ok(())
            };
            // the processing runs INSIDE the span context — the mirror of
            // the reference's context.with: anything the reaction emits
            // downstream parents here automatically.
            let outcome = match &span {
                crate::telemetry::PlatformSpan::Live(cx) => {
                    use opentelemetry::context::FutureExt as _;
                    process.with_context(cx.clone()).await
                }
                crate::telemetry::PlatformSpan::Nop => process.await,
            };
            // the reference error contract: a rejected frame is an
            // anomaly worth seeing — status ERROR, processing continues.
            if let Err(e) = &outcome {
                span.set_error(e);
            }
            span.end();
        }
    }))
}

/// The health check shape — the function owns the WHOLE verdict
/// `{http_healthy, checks}` (never just the checks), exactly like the reference.
pub type HealthCheckFn =
    Box<dyn Fn() -> Pin<Box<dyn std::future::Future<Output = Value> + Send>> + Send + Sync>;

fn cfg_get<'a>(cfg: &'a OrderedObject, key: &str) -> Option<&'a Value> {
    cfg.get(key).filter(|v| !matches!(v, Value::Null))
}

/// python `or` semantics for the code key: empty string is falsy too.
fn cfg_code(cfg: &OrderedObject) -> Value {
    for key in ["service_code", "code"] {
        if let Some(v) = cfg_get(cfg, key) {
            if v.as_str().is_some_and(|s| s.is_empty()) {
                continue;
            }
            return v.clone();
        }
    }
    Value::Null
}

/// One single registration attempt outcome — never raises, mirrors the
/// reference (acked, kind, error) tuple: the boot retry loop and the periodic
/// tick both branch without exception plumbing.
enum AttemptOutcome {
    Acked,
    Rejected(Option<String>),
    Unreachable(String),
}

/// Rust mirror of the sdk ServiceRegistrar lifecycle boundary. `config` is
/// the ext-json object carrying the snake_case wire vocabulary — dynamic
/// key semantics mirroring the reference dict exactly (nested shapes like
/// licensing pass through byte-faithful).
pub struct ServiceRegistrar<P: MessageKeyWindow + Send + Sync + 'static> {
    nc: async_nats::Client,
    key_provider: Arc<P>,
    health_check: Option<HealthCheckFn>,
    pkg_name: String,
    capabilities: Option<Value>,
    config: OrderedObject,
    heartbeat: Mutex<Option<tokio::task::JoinHandle<()>>>,
    reregister_in_progress: AtomicBool,
    identity: Mutex<Option<Arc<crate::brick_runtime_identity::EnrollmentLoopHolder>>>,
}

impl<P: MessageKeyWindow + Send + Sync + 'static> ServiceRegistrar<P> {
    pub fn new(
        nc: async_nats::Client,
        key_provider: Arc<P>,
        config: OrderedObject,
        health_check: Option<HealthCheckFn>,
        pkg_name: &str,
        capabilities: Option<Value>,
    ) -> Self {
        // constructor defaults — applied only where the key is absent or null,
        // mirroring the reference `{heartbeat_interval_ms: 30000,
        // is_behind_scaler: False, **config}` merge.
        let mut cfg = OrderedObject::new();
        for (k, v) in config.iter() {
            cfg.insert(k, v.clone());
        }
        if cfg_get(&cfg, "heartbeat_interval_ms").is_none() {
            cfg.insert("heartbeat_interval_ms", Value::bigint(30000));
        }
        if cfg_get(&cfg, "is_behind_scaler").is_none() {
            cfg.insert("is_behind_scaler", Value::Bool(false));
        }
        Self {
            nc,
            key_provider,
            health_check,
            pkg_name: pkg_name.to_string(),
            capabilities,
            config: cfg,
            heartbeat: Mutex::new(None),
            reregister_in_progress: AtomicBool::new(false),
            identity: Mutex::new(None),
        }
    }

    fn heartbeat_interval_ms(&self) -> u64 {
        match self.config.get("heartbeat_interval_ms") {
            Some(Value::BigInt(b)) => u64::try_from(b).unwrap_or(30000),
            Some(Value::Number(n)) => *n as u64,
            _ => 30000,
        }
    }

    fn connected(&self) -> bool {
        matches!(
            self.nc.connection_state(),
            async_nats::connection::State::Connected
        )
    }

    async fn run_health_checks(&self) -> Value {
        if let Some(check) = &self.health_check {
            check().await
        } else {
            Value::object([
                ("http_healthy".to_string(), Value::Bool(true)),
                ("checks".to_string(), Value::object([])),
            ])
        }
    }

    fn verdict_parts(verdict: &Value) -> (Value, Value) {
        let obj = verdict.as_object();
        let healthy = obj
            .and_then(|o| o.get("http_healthy"))
            .cloned()
            .unwrap_or(Value::Bool(true));
        let checks = obj
            .and_then(|o| o.get("checks"))
            .cloned()
            .unwrap_or(Value::object([]));
        (healthy, checks)
    }

    fn identity_head(&self) -> Vec<(String, Value)> {
        vec![
            ("code".to_string(), cfg_code(&self.config)),
            (
                "base_url".to_string(),
                self.config.get("base_url").cloned().unwrap_or(Value::Null),
            ),
            ("instance_id".to_string(), Value::string(get_instance_id())),
        ]
    }

    fn health_tail(&self, verdict: &Value) -> Vec<(String, Value)> {
        let (healthy, checks) = Self::verdict_parts(verdict);
        vec![
            ("http_healthy".to_string(), healthy),
            ("nats_connected".to_string(), Value::Bool(self.connected())),
            ("checks".to_string(), checks),
            ("pkg_name".to_string(), Value::string(&self.pkg_name)),
        ]
    }

    fn base_payload(&self, verdict: &Value) -> Value {
        let mut entries = self.identity_head();
        for key in [
            "service_version",
            "name",
            "description",
            "author",
            "github_repo_url",
            "is_behind_scaler",
            "icon",
            "icon_type",
        ] {
            if let Some(v) = cfg_get(&self.config, key) {
                entries.push((key.to_string(), v.clone()));
            }
        }
        entries.extend(self.health_tail(verdict));
        self.apply_identity_proof(Value::object(entries))
    }

    fn register_payload(&self, verdict: &Value) -> Value {
        let mut entries = self.identity_head();
        entries.push((
            "endpoints".to_string(),
            self.config
                .get("endpoints")
                .filter(|v| v.as_object().is_some_and(|o| o.iter().next().is_some()))
                .cloned()
                .unwrap_or(Value::object([])),
        ));
        entries.push((
            "part_of".to_string(),
            self.config.get("part_of").cloned().unwrap_or(Value::Null),
        ));
        for key in [
            "is_default",
            "label_key",
            "service_version",
            "name",
            "description",
            "author",
            "github_repo_url",
            "is_behind_scaler",
            "icon",
            "icon_type",
        ] {
            if let Some(v) = cfg_get(&self.config, key) {
                entries.push((key.to_string(), v.clone()));
            }
        }
        entries.extend(self.health_tail(verdict));
        if let Some(caps) = &self.capabilities {
            entries.push(("capabilities".to_string(), caps.clone()));
        }
        entries.push((
            "schemas".to_string(),
            self.config
                .get("schemas")
                .filter(|v| !matches!(v, Value::Null))
                .cloned()
                .unwrap_or(Value::Array(vec![])),
        ));
        if let Some(v) = cfg_get(&self.config, "code_source") {
            entries.push(("code_source".to_string(), v.clone()));
        }
        if let Some(v) = cfg_get(&self.config, "licensing") {
            entries.push(("licensing".to_string(), v.clone()));
        }
        self.apply_identity_proof(Value::object(entries))
    }

    /// Register through service.register request/reply, retrying forever
    /// until the BE acknowledges. A service that never registers does not
    /// exist to the platform, so this future intentionally never resolves
    /// on refusal.
    /// Wire the certification identity holder — mirrors the reference
    /// `identityProvider` callback: the holder may be empty while enrollment
    /// is in flight and the payload simply travels unsigned (observe-mode).
    pub fn set_identity_holder(
        &self,
        holder: Arc<crate::brick_runtime_identity::EnrollmentLoopHolder>,
    ) {
        *self.identity.lock().expect("identity lock") = Some(holder);
    }

    /// The proof seam shared by every service payload construction — the
    /// continuous credential covers registration AND heartbeat exactly like
    /// the reference: sign verbatim, attach certificate+signature; absent
    /// identity the payload travels unsigned (observe-mode).
    fn apply_identity_proof(&self, payload: Value) -> Value {
        let identity = self
            .identity
            .lock()
            .expect("identity lock")
            .clone()
            .and_then(|h| h.current());
        attach_proof(
            &payload,
            identity
                .as_ref()
                .map(|i| (i.seed.as_slice(), &i.certificate)),
        )
    }

    pub async fn register(&self) {
        let verdict = self.run_health_checks().await;
        let payload = self.register_payload(&verdict);
        let mut attempt = 1u64;
        loop {
            match self.attempt_register(&payload).await {
                AttemptOutcome::Acked => return,
                AttemptOutcome::Rejected(error) => {
                    eprintln!(
                        "service.register rejected by BE — {} — retrying in 5s",
                        error.as_deref().unwrap_or("no ack")
                    );
                }
                AttemptOutcome::Unreachable(error) => {
                    eprintln!("service.register attempt {} in 5s ({error})", attempt + 1);
                }
            }
            attempt += 1;
            tokio::time::sleep(std::time::Duration::from_secs(
                REGISTER_RETRY_BACKOFF_SECONDS,
            ))
            .await;
        }
    }

    async fn attempt_register(&self, payload: &Value) -> AttemptOutcome {
        match call_nats(
            &self.nc,
            &self.key_provider,
            SERVICE_SUBJECT_REGISTER,
            payload,
            REGISTER_REQUEST_TIMEOUT_MS,
        )
        .await
        {
            Ok(ack) => {
                let registered = ack
                    .as_object()
                    .and_then(|o| o.get("registered"))
                    .and_then(|v| match v {
                        Value::Bool(b) => Some(*b),
                        _ => None,
                    })
                    .unwrap_or(false);
                if registered {
                    AttemptOutcome::Acked
                } else {
                    let error = ack
                        .as_object()
                        .and_then(|o| o.get("error"))
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string());
                    AttemptOutcome::Rejected(error)
                }
            }
            Err(e) => AttemptOutcome::Unreachable(e),
        }
    }

    /// Periodic re-registration — the rendezvous-by-repetition mechanism
    /// (R.48, user-ratified over any durable beacon): every heartbeat
    /// interval tick re-fires one single-shot registration on the fixed
    /// service.register queue subject. A lost cycle is irrelevant by
    /// construction: the next tick converges. Success is silent; failure
    /// logs once per cycle like the heartbeat does.
    async fn periodic_reregister(&self) {
        if self
            .reregister_in_progress
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return;
        }
        let verdict = self.run_health_checks().await;
        let payload = self.register_payload(&verdict);
        match self.attempt_register(&payload).await {
            AttemptOutcome::Acked => {}
            AttemptOutcome::Rejected(error) => eprintln!(
                "periodic re-registration failed (rejected: {}) — next tick retries",
                error.as_deref().unwrap_or("unknown")
            ),
            AttemptOutcome::Unreachable(error) => {
                eprintln!(
                    "periodic re-registration failed (unreachable: {error}) — next tick retries"
                )
            }
        }
        self.reregister_in_progress.store(false, Ordering::SeqCst);
    }

    async fn send_heartbeat(&self) {
        let verdict = self.run_health_checks().await;
        let payload = self.base_payload(&verdict);
        if let Err(e) = publish_ephemeral_lossy(
            &self.nc,
            &self.key_provider,
            SERVICE_SUBJECT_HEARTBEAT,
            &payload,
        )
        .await
        {
            let code = cfg_code(&self.config);
            eprintln!("Heartbeat error for {}: {e}", code.as_str().unwrap_or("?"));
        }
    }

    /// Start heartbeat as a cancellable tokio task. The first emission is
    /// immediate by construction — the register ack already proved the BE
    /// listens. Every interval tick emits the heartbeat AND re-fires one
    /// single-shot registration; the first re-registration lands one full
    /// interval after boot — never on the immediate first heartbeat, which
    /// would duplicate the registration that just succeeded.
    pub async fn start_heartbeat(self: &Arc<Self>) {
        let mut guard = self.heartbeat.lock().expect("heartbeat lock poisoned");
        if let Some(task) = guard.as_ref()
            && !task.is_finished()
        {
            return;
        }
        let registrar = Arc::clone(self);
        *guard = Some(tokio::spawn(async move {
            registrar.send_heartbeat().await;
            loop {
                tokio::time::sleep(std::time::Duration::from_millis(
                    registrar.heartbeat_interval_ms(),
                ))
                .await;
                registrar.send_heartbeat().await;
                registrar.periodic_reregister().await;
            }
        }));
    }

    pub async fn stop_heartbeat(&self) {
        let task = self
            .heartbeat
            .lock()
            .expect("heartbeat lock poisoned")
            .take();
        if let Some(task) = task {
            task.abort();
            let _ = task.await;
        }
    }

    pub async fn unregister(&self) -> Result<(), String> {
        let mut entries = vec![
            ("code".to_string(), cfg_code(&self.config)),
            (
                "base_url".to_string(),
                self.config.get("base_url").cloned().unwrap_or(Value::Null),
            ),
            (
                "is_behind_scaler".to_string(),
                self.config
                    .get("is_behind_scaler")
                    .cloned()
                    .unwrap_or(Value::Null),
            ),
            ("pkg_name".to_string(), Value::string(&self.pkg_name)),
        ];
        if let Some(v) = cfg_get(&self.config, "service_version") {
            entries.push(("service_version".to_string(), v.clone()));
        }
        publish_ephemeral_lossy(
            &self.nc,
            &self.key_provider,
            SERVICE_SUBJECT_UNREGISTER,
            &Value::object(entries),
        )
        .await
    }
}
