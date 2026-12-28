//! Shared config protocol — the fabric config-resolution contract, Rust
//! transcription of the reference (`primebrick_sdk/shared_config.py`).
//!
//! NATS `config.get` governed correlation-reply + `config.changed` broadcast,
//! exactly as the reference:
//!
//! - fetch_shared_config is best-effort BY CONSTRUCTION: any failure (no
//!   responders, timeout, reply error, undecodable frame) degrades to an
//!   empty object — a service must never crash because shared config is
//!   unavailable.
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

/// Fetch the BE-owned shared config through the governed correlation.
///
/// Best-effort: returns an empty object if the BE doesn't respond, times out
/// or the reply is an error envelope. The caller checks individual fields
/// rather than assuming the whole object is populated.
pub async fn fetch_shared_config(
    nc: &async_nats::Client,
    key_provider: &impl MessageKeyWindow,
) -> Value {
    let response = call_nats(
        nc,
        key_provider,
        SHARED_CONFIG_SUBJECT,
        &Value::object([]),
        SHARED_CONFIG_TIMEOUT_MS,
    )
    .await;
    match response {
        Ok(v) if v.as_object().is_some() => v,
        _ => Value::object([]),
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
    H: Fn(Value) -> F + Send + 'static,
    F: std::future::Future<Output = ()> + Send + 'static,
    P: MessageKeyWindow + Send + Sync + 'static,
{
    let mut sub = nc
        .subscribe(CONFIG_CHANGED_SUBJECT)
        .await
        .map_err(|e| format!("subscribe {CONFIG_CHANGED_SUBJECT}: {e}"))?;
    let task = tokio::spawn(async move {
        while let Some(msg) = sub.next().await {
            let payload = match decode_inbound_message(&key_provider, &msg.payload) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("config.changed frame rejected: {e}");
                    continue;
                }
            };
            if payload.as_object().is_some() {
                handler(payload).await;
            } else {
                handler(Value::object([])).await;
            }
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
