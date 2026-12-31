//! config plane wiring — the boot-time shared-config orchestration, rust port
//! of the reference create-microservice.ts block (lines 801-870): boot fetch
//! with race retry, live application of the telemetry block, the
//! config.changed convergence subscription and the adaptive reconcile loop.
//!
//! The module exists because the rust port carries runtime state the
//! reference holds in closure variables (in-flight flag, overlap target) —
//! organized here instead of inflating the factory. The behavior is the
//! reference's, never a redesign:
//!   - the fetch is TRI-STATE: failure never becomes configuration;
//!   - convergence is exact: retry the refresh until the applied snapshot's
//!     config_version covers the advertised write, bounded 20s / 350ms;
//!   - the reconcile heals loss-while-alive autonomously: 30s degraded,
//!     5min healthy, never holding the process open.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use primebrick_core::Value;

use crate::message_key_provider::MessageKeyProvider;
use crate::shared_config::{
    config_version_of, fetch_shared_config, get_shared_config, set_shared_config,
    subscribe_config_changed, telemetry_block, telemetry_log_level,
};

/// Convergence state — the reference closure variables as shared rust state:
/// one convergence runs at a time; a write landing mid-convergence merges its
/// version into the running target instead of dropping it.
struct RefreshState {
    in_flight: bool,
    overlap_target: Option<f64>,
}

/// One refresh cycle — re-fetch and apply. False on fetch failure: the last
/// known-good snapshot stays untouched (tri-state doctrine).
async fn refresh_config_planes(
    nc: &async_nats::Client,
    kp: &MessageKeyProvider,
    service_name: &str,
    service_version: &str,
) -> bool {
    match fetch_shared_config(nc, kp).await {
        Some(cfg) => {
            set_shared_config(&cfg);
            // the reference applyTelemetry ordering (create-microservice.ts
            // 639-656): the trace pipeline hot-swaps FIRST — absent keys mean
            // disabled, never "keep the old config" — then the log level.
            crate::telemetry::configure_telemetry(
                telemetry_block(&cfg),
                service_name,
                service_version,
            );
            // The level applies live, only when the row exists — a removal
            // never resets the floor silently (pilot-scope simplification of
            // the reference setLogOptions semantics, ledgered).
            if let Some(level) = telemetry_log_level(&cfg) {
                crate::logger::set_log_level(&level);
            }
            true
        }
        None => false,
    }
}

/// The config.changed convergence loop — byte-faithful state machine of the
/// reference handler: merge overlap, refresh, exact-version convergence proof,
/// bounded retries, then the loud outcome line either way.
async fn on_config_changed(
    payload: Value,
    nc: &async_nats::Client,
    kp: &MessageKeyProvider,
    state: Arc<Mutex<RefreshState>>,
    service_name: &str,
    service_version: &str,
) {
    let advertised = config_version_of(&payload);
    {
        let mut st = state.lock().expect("refresh state lock poisoned");
        if st.in_flight {
            if let Some(adv) = advertised {
                st.overlap_target = Some(st.overlap_target.map_or(adv, |t: f64| t.max(adv)));
            }
            return;
        }
        st.in_flight = true;
    }

    let baseline = get_shared_config().ok().and_then(|c| config_version_of(&c));
    let mut target = advertised.or_else(|| baseline.map(|b| b + 1.0));
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    let mut converged = false;
    while std::time::Instant::now() < deadline {
        {
            let mut st = state.lock().expect("refresh state lock poisoned");
            if let Some(ov) = st.overlap_target.take() {
                target = Some(target.map_or(ov, |t: f64| t.max(ov)));
            }
        }
        if !refresh_config_planes(nc, kp, service_name, service_version).await {
            crate::logger::warn("failed to apply config.changed");
        }
        let now = get_shared_config().ok().and_then(|c| config_version_of(&c));
        match target {
            Some(t) if now.is_some_and(|n| n >= t) => {
                converged = true;
                break;
            }
            // No version knowledge at all (legacy broadcast, no baseline yet):
            // the establishment of a versioned baseline is itself the sound
            // stop signal — the reference transition-fleet shape.
            None if now.is_some() => {
                converged = true;
                break;
            }
            _ => {}
        }
        tokio::time::sleep(Duration::from_millis(350)).await;
    }

    if converged {
        crate::logger::info("config.changed applied — fresh configuration converged");
    } else {
        crate::logger::warn(
            "config.changed convergence exhausted — the serve-side queue never answered fresh; relying on reconcile",
        );
    }
    state.lock().expect("refresh state lock poisoned").in_flight = false;
}

/// The adaptive reconcile loop — the healing channel independent of the lossy
/// broadcast (reference create-microservice.ts lines 1020+): degraded probes
/// fast (30s), healthy settles slow (5min). Spawned detached — the service
/// lifetime IS the loop's lifetime.
fn spawn_config_reconcile(
    nc: async_nats::Client,
    kp: Arc<MessageKeyProvider>,
    boot_degraded: bool,
    service_name: String,
    service_version: String,
) {
    tokio::spawn(async move {
        let mut degraded = boot_degraded;
        loop {
            let wait = if degraded { 30 } else { 300 };
            tokio::time::sleep(Duration::from_secs(wait)).await;
            let ok = refresh_config_planes(&nc, &kp, &service_name, &service_version).await;
            degraded = !ok;
        }
    });
}

/// Wire the whole plane — called once by the factory after NATS connect.
/// Tolerant exactly like the reference: no step here may fail the boot.
pub async fn wire_config_plane(
    nc: &async_nats::Client,
    provider: Arc<MessageKeyProvider>,
    service_name: &str,
    service_version: &str,
) {
    crate::logger::init_host_log(service_name, Some(service_version));

    // Boot fetch with the registration-race retry — the reference retries
    // while neither redis_url nor telemetry is present (a concurrent BE may
    // not have registered its responder yet), then degrades to no-config and
    // lets the reconcile heal it autonomously.
    let mut shared = fetch_shared_config(nc, &*provider).await;
    for _ in 0..4 {
        let populated = shared
            .as_ref()
            .and_then(|s| s.as_object())
            .is_some_and(|o| o.get("redis_url").is_some() || o.get("telemetry").is_some());
        if populated {
            break;
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
        shared = fetch_shared_config(nc, &*provider).await;
    }
    let boot_degraded = shared.is_none();
    let shared = shared.unwrap_or_else(|| Value::object([]));
    set_shared_config(&shared);

    let mut keys: Vec<&str> = Vec::new();
    if let Some(o) = shared.as_object() {
        if o.get("redis_url").is_some() {
            keys.push("redis_url");
        }
        if o.get("telemetry").is_some() {
            keys.push("telemetry");
        }
    }
    crate::logger::done(&format!(
        "Global configuration received from BE — {} keys found ({})",
        keys.len(),
        if keys.is_empty() {
            "none".to_string()
        } else {
            keys.join(", ")
        }
    ));
    // the boot application of the reference (create-microservice.ts:923 —
    // applyTelemetry on the freshEffective snapshot): the boot fetch does NOT
    // ride refresh_config_planes, so the pipeline swap must happen here too —
    // measured gap: without this line the boot NEVER lights telemetry even
    // when the config row carries it.
    crate::telemetry::configure_telemetry(telemetry_block(&shared), service_name, service_version);
    if let Some(level) = telemetry_log_level(&shared) {
        crate::logger::set_log_level(&level);
    }

    // The broadcast fast-path — tolerant: a subscription failure never fails
    // the boot, the reconcile carries the healing either way.
    let state = Arc::new(Mutex::new(RefreshState {
        in_flight: false,
        overlap_target: None,
    }));
    let nc_clone = nc.clone();
    let kp_clone = Arc::clone(&provider);
    let state_clone = Arc::clone(&state);
    // owned copies — the subscription closure is 'static by construction,
    // the borrowed boot parameters can never ride it.
    let service_name_owned = service_name.to_string();
    let service_version_owned = service_version.to_string();
    match subscribe_config_changed(nc, provider.clone(), move |payload: Value| {
        let nc = nc_clone.clone();
        let kp = Arc::clone(&kp_clone);
        let st = Arc::clone(&state_clone);
        let service_name = service_name_owned.clone();
        let service_version = service_version_owned.clone();
        async move {
            on_config_changed(payload, &nc, &kp, st, &service_name, &service_version).await;
        }
    })
    .await
    {
        Ok(guard) => {
            // The guard is intentionally leaked into the service lifetime:
            // dropping it would unsubscribe — the subscription must live as
            // long as the service. std::mem::forget is the honest spelling.
            std::mem::forget(guard);
        }
        Err(e) => crate::logger::warn(&format!("config.changed subscribe failed: {e}")),
    }

    spawn_config_reconcile(
        nc.clone(),
        provider,
        boot_degraded,
        service_name.to_string(),
        service_version.to_string(),
    );
}
