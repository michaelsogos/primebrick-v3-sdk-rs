//! Shared config protocol — the fabric config-resolution contract, Rust
//! transcription of the reference (`primebrick_sdk/shared_config.py`).
//!
//! NATS `config.get` governed correlation-reply + `config.changed` broadcast,
//! exactly as the reference:
//!
//! - fetch_shared_config is TRI-STATE by contract (the evolved reference,
//!   security-lane tri-state ratification): a resolved object — even an
//!   empty one — is DOWNLOADED TRUTH; `None` is FAILURE (no responders,
//!   timeout, reply error, undecodable frame) and the caller must never
//!   treat it as configuration. Failure and empty truth can never collapse
//!   into the same shape: a failed reload leaves the last known-good
//!   snapshot untouched.
//! - config.changed is an unqueued fire-and-forget broadcast: every service
//!   instance must receive it.

use std::sync::{Arc, RwLock};

use futures_util::StreamExt;
use primebrick_core::{OrderedObject, Value};

use crate::message_key_provider::MessageKeyWindow;
use crate::service_registrar::{call_nats, decode_inbound_message};

pub const SHARED_CONFIG_SUBJECT: &str = "config.get";
pub const CONFIG_CHANGED_SUBJECT: &str = "config.changed";
pub const SHARED_CONFIG_TIMEOUT_MS: u64 = 5000;

/// Fetch the BE-owned shared config through the governed correlation —
/// the ONE canonical fetch, mirror of the reference `fetchSharedConfig`:
/// `Some` is downloaded truth (even an empty object), `None` is failure —
/// timeout, no responder, transport error, error envelope or a non-object
/// payload. A service must never crash because shared config is unavailable,
/// and it must never mistake failure for an empty configuration.
pub async fn fetch_shared_config(
    nc: &async_nats::Client,
    key_provider: &impl MessageKeyWindow,
) -> Option<Value> {
    let response = call_nats(
        nc,
        key_provider,
        SHARED_CONFIG_SUBJECT,
        &Value::object([]),
        SHARED_CONFIG_TIMEOUT_MS,
    )
    .await;
    match response {
        Ok(v) if v.as_object().is_some() => Some(v),
        _ => None,
    }
}

/// Guard of a live config.changed subscription. Dropping the guard aborts
/// the consumer task; the Subscriber inside is dropped, and async-nats sends
/// the unsubscribe command best-effort — teardown is automatic either way.
pub struct ConfigChangedSubscription {
    task: tokio::task::JoinHandle<()>,
}

impl ConfigChangedSubscription {
    /// Mirror of the reference `sub.unsubscribe()`: stop the consumer. The
    /// NATS-level unsubscribe rides on the Subscriber drop inside the task.
    pub async fn unsubscribe(self) {
        self.task.abort();
    }
}

impl Drop for ConfigChangedSubscription {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Subscribe to config.changed broadcasts — unqueued, every instance
/// receives. The frame must open through the fabric envelope; malformed or
/// unauthenticated traffic is a no-op, never a trigger.
pub async fn subscribe_config_changed<H, F, P>(
    nc: &async_nats::Client,
    key_provider: Arc<P>,
    handler: H,
) -> Result<ConfigChangedSubscription, String>
where
    H: Fn(Value) -> F + Send + Sync + 'static,
    F: std::future::Future<Output = ()> + Send + 'static,
    P: MessageKeyWindow + Send + Sync + 'static,
{
    let mut sub = nc
        .subscribe(CONFIG_CHANGED_SUBJECT)
        .await
        .map_err(|e| format!("subscribe {CONFIG_CHANGED_SUBJECT}: {e}"))?;
    let task = tokio::spawn(async move {
        while let Some(msg) = sub.next().await {
            // the CONSUMER span of the reference contract
            // (nats-client.ts:431): parent extracted from the wire
            // headers — the config broadcast joins the publisher's trace.
            let carrier = crate::service_registrar::nats_headers_carrier(msg.headers.as_ref());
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
                let payload = match decode_inbound_message(&key_provider, &msg.payload) {
                    Ok(v) => v,
                    Err(e) => {
                        eprintln!("config.changed frame rejected: {e}");
                        return Err(e);
                    }
                };
                if payload.as_object().is_some() {
                    handler(payload).await;
                } else {
                    handler(Value::object([])).await;
                }
                Ok(())
            };
            let outcome = match &span {
                crate::telemetry::PlatformSpan::Live(cx) => {
                    use opentelemetry::context::FutureExt as _;
                    process.with_context(cx.clone()).await
                }
                crate::telemetry::PlatformSpan::Nop => process.await,
            };
            if let Err(e) = &outcome {
                span.set_error(e);
            }
            span.end();
        }
    });
    Ok(ConfigChangedSubscription { task })
}

/// The in-process shared-config cache — the boot sequence fills this after
/// fetch; the traffic chain reads it on every auth-public request.
static SHARED_CONFIG_CACHE: RwLock<Option<OrderedObject>> = RwLock::new(None);

/// Populate the in-process shared-config cache.
pub fn set_shared_config(config: &Value) {
    let obj = config
        .as_object()
        .map(|o| {
            let mut copy = OrderedObject::new();
            for (k, v) in o.iter() {
                copy.insert(k, v.clone());
            }
            copy
        })
        .unwrap_or_default();
    *SHARED_CONFIG_CACHE
        .write()
        .expect("shared config cache lock poisoned") = Some(obj);
}

/// Mirror of the reference getSharedConfig: throws when uninitialized —
/// inside the traffic chain that throw is caught fail-open by construction.
pub fn get_shared_config() -> Result<Value, String> {
    let guard = SHARED_CONFIG_CACHE
        .read()
        .expect("shared config cache lock poisoned");
    match guard.as_ref() {
        Some(obj) => {
            let mut copy = OrderedObject::new();
            for (k, v) in obj.iter() {
                copy.insert(k, v.clone());
            }
            Ok(Value::Object(copy))
        }
        None => Err("Shared config cache is not initialized".to_string()),
    }
}

// ── boot/reload consumers (RS-P3) ───────────────────────────────────────────

/// Numeric coercion of `config_version` at the consumer boundary — the
/// security-lane bigint lesson: the ext-json wire carries integers in
/// representations the consumer must coerce ONCE, at the edge. Epoch-ms fits
/// exactly in f64 (2^53), so the numeric channel is lossless here.
pub fn config_version_of(config: &Value) -> Option<f64> {
    config
        .as_object()
        .and_then(|o| o.get("config_version"))
        .and_then(|v| match v {
            Value::Number(n) => Some(*n),
            // BigInt IS the wire shape of integer numerics — epoch-ms versions
            // arrive here, never in Number (the security-lane bigint lesson,
            // measured live 2026-12-29: the uncoerced read never converges).
            Value::BigInt(b) => b.to_string().parse::<f64>().ok(),
            Value::Str(s) => s.parse::<f64>().ok(),
            _ => None,
        })
}

/// The telemetry log_level extraction — `telemetry` is the nested block the
/// BE assembles from the config rows (never a top-level key).
/// Parse the telemetry block of the shared config — mirror of the
/// reference applyTelemetry shape (create-microservice.ts:639-652): the
/// block is the nested `telemetry` object; absent keys fall to the
/// disabled defaults exactly like the reference's `t?.enabled ?? false`.
/// The capture keys are NOT here — payload capture is the security
/// lane's journal surface, a later slice.
pub fn telemetry_block(config: &Value) -> crate::telemetry::TelemetryConfig {
    let block = config
        .as_object()
        .and_then(|o| o.get("telemetry"))
        .and_then(|t| t.as_object());
    let get = |key: &str| block.and_then(|b| b.get(key));
    let str_of = |v: Option<&Value>| v.and_then(|v| v.as_str()).map(|s| s.to_string());
    crate::telemetry::TelemetryConfig {
        enabled: get("enabled").and_then(|v| v.as_bool()).unwrap_or(false),
        otlp_endpoint: str_of(get("otlp_endpoint")),
        otlp_headers: get("otlp_headers").and_then(|v| v.as_object()).map(|obj| {
            obj.iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.to_string(), s.to_string())))
                .collect()
        }),
        sampler: str_of(get("sampler")),
        sampler_arg: get("sampler_arg").and_then(|v| v.as_number()),
    }
}

pub fn telemetry_log_level(config: &Value) -> Option<String> {
    config
        .as_object()
        .and_then(|o| o.get("telemetry"))
        .and_then(|t| t.as_object())
        .and_then(|t| t.get("log_level"))
        .and_then(|v| v.as_str().map(|s| s.to_string()))
}
