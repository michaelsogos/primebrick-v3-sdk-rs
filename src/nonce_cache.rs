//! Anti-replay nonce cache for internal HTTP provenance — port of the
//! reference `primebrick-v3-sdk/src/auth/nonce-cache.ts` through its python
//! mirror.
//!
//! Contract: the verifier asks `is_nonce_replay(service, nonce)` for every
//! WRITE-method internal request; the first occurrence registers the nonce
//! and returns false, a repeat within the skew window returns true and the
//! request dies with AUTH_REPLAY_DETECTED. GET/HEAD never consult it — the
//! replay of a read is inert by construction.
//!
//! Backend: in-memory sliding window — single-instance correct, and the
//! fail-closed doctrine is preserved by construction because the window
//! never errors. The window is the signature skew plus margin: a nonce that
//! expires can only be replayed together with a timestamp that is itself
//! already stale, so expiry never reopens the window.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::http_signing::SIGNATURE_SKEW_MS;

/// TTL = skew window + margin so expiry can never precede timestamp staleness.
pub const NONCE_TTL_MS: f64 = SIGNATURE_SKEW_MS + 15_000.0;

const KEY_PREFIX: &str = "pb:nonce:";

struct Store {
    entries: HashMap<String, f64>,
    last_sweep: f64,
}

static STORE: Mutex<Option<Store>> = Mutex::new(None);

fn now_ms() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64() * 1000.0)
        .unwrap_or(0.0)
}

/// Register-or-report the nonce. true = already seen (replay). false =
/// first sighting, now recorded.
pub fn is_nonce_replay(service: &str, nonce: &str) -> bool {
    let key = format!("{KEY_PREFIX}{service}:{nonce}");
    let now = now_ms();
    let mut guard = STORE.lock().expect("nonce cache lock");
    let store = guard.get_or_insert_with(|| Store {
        entries: HashMap::new(),
        last_sweep: 0.0,
    });
    if now - store.last_sweep > NONCE_TTL_MS {
        store.entries.retain(|_, at| now - *at <= NONCE_TTL_MS);
        store.last_sweep = now;
    }
    if store.entries.contains_key(&key) {
        return true;
    }
    store.entries.insert(key, now);
    false
}

/// Test-only hook — clears the in-memory store.
pub fn reset_nonce_cache_for_test() {
    let mut guard = STORE.lock().expect("nonce cache lock");
    *guard = None;
}
