//! Message key provider — rust port of the fabric split-key cache contract
//! (`primebrick-v3-sdk/src/nats/message-key-provider.ts`).
//!
//! Dual-control model: the encryption key requires TWO independent halves —
//! part_a compile-time constant in this artifact, part_b rotating material in
//! `system.config_entries` read via direct DAL (never NATS). The derivation
//! itself lives in core-rs (`derive_message_key`); this module is the runtime
//! machinery: reader port, atomic window swap, generation lookup, reactive
//! self-heal.
//!
//! Fidelity notes vs the reference:
//! - the reactive self-heal spawns on tokio when a runtime is present,
//!   silently skipping otherwise — the mirror of python's
//!   `asyncio.get_running_loop()` guard (sdk-py precedent, same contract).
//! - shared ownership is `Arc` by construction: the reactive task must mutate
//!   the same provider state the caller keeps using — the shape JS/Python get
//!   for free, expressed honestly in Rust ownership.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::{Duration, Instant};

use primebrick_core::derive_message_key;

/// parte_A — fleet-common derivation root. Not a credential: useless alone
/// without live access to parte_B in PG (posterity note in the reference —
/// do not remove without module certification in place).
pub const MESSAGE_KEY_PART_A: &str =
    "pb-mkroot-v1:8f3c2a91e47b4d06f1a593c7d28b4e05a6c1f902d7b3485e96a0c3d51f2e7b89";

/// Shape of the `service_message_key_material` row value in
/// system.config_entries: current generation + window of base64url part_b
/// per generation number (string-keyed on the wire, exactly like JSON).
pub struct MessageKeyMaterial {
    pub generation: i64,
    pub generations: Vec<(String, String)>,
}

/// Reader port — implemented by the boot wiring as a direct DAL read.
/// Injectable for tests and for the boot order: the provider never owns the
/// connection, only the derivation and the cache.
pub type MessageKeyMaterialReader =
    Box<dyn Fn() -> Pin<Box<dyn Future<Output = Option<MessageKeyMaterial>> + Send>> + Send + Sync>;

struct Inner {
    keys: HashMap<i64, [u8; 32]>,
    current_generation: Option<i64>,
}

pub struct MessageKeyProvider {
    reader: MessageKeyMaterialReader,
    part_a: String,
    refresh_debounce: Duration,
    state: RwLock<Inner>,
    last_refresh_at: Mutex<Option<Instant>>,
    refresh_in_flight: AtomicBool,
    weak_self: Weak<Self>,
}

impl MessageKeyProvider {
    pub fn new(
        reader: MessageKeyMaterialReader,
        part_a: &str,
        refresh_debounce: Duration,
    ) -> Arc<Self> {
        Arc::new_cyclic(|weak_self| Self {
            reader,
            part_a: part_a.to_string(),
            refresh_debounce,
            state: RwLock::new(Inner {
                keys: HashMap::new(),
                current_generation: None,
            }),
            last_refresh_at: Mutex::new(None),
            refresh_in_flight: AtomicBool::new(false),
            weak_self: weak_self.clone(),
        })
    }

    /// Reactive self-heal — fired when traffic meets a missing key. Debounced:
    /// unknown-generation junk can cost at most one small PG read per window
    /// per instance, and a refresh already running is never duplicated.
    /// Throttle on ATTEMPTS, not just successes — a failing reader must not be
    /// hammered by every message. Spawns on the ambient tokio runtime when one
    /// is present; outside a runtime it is a silent no-op (python mirror).
    fn refresh_reactive(&self) {
        if self.refresh_in_flight.load(Ordering::SeqCst) {
            return;
        }
        {
            let Ok(mut last) = self.last_refresh_at.lock() else {
                return;
            };
            if last.is_some_and(|t| t.elapsed() < self.refresh_debounce) {
                return;
            }
            *last = Some(Instant::now());
        }
        if tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        let Some(me) = self.weak_self.upgrade() else {
            return;
        };
        self.refresh_in_flight.store(true, Ordering::SeqCst);
        tokio::spawn(async move {
            let _ = me.refresh().await;
            me.refresh_in_flight.store(false, Ordering::SeqCst);
        });
    }

    /// Re-read the material row and re-derive the live generation window.
    /// The swap is atomic BY CONSTRUCTION: keys are derived into a fresh map
    /// and swapped in one write-lock assignment at the end — the old window
    /// keeps serving for the whole refresh. A null/failed read changes
    /// nothing — transient vault outages never wipe keys whose retention
    /// window is days wide by design.
    pub async fn refresh(&self) {
        let material = (self.reader)().await;
        let Some(material) = material else { return };
        let mut next: HashMap<i64, [u8; 32]> = HashMap::new();
        for (gen_key, part_b) in &material.generations {
            if let Ok(g) = gen_key.parse::<i64>()
                && !part_b.is_empty()
            {
                next.insert(g, derive_message_key(&self.part_a, part_b, g));
            }
        }
        let current = if next.contains_key(&material.generation) {
            Some(material.generation)
        } else {
            None
        };
        let Ok(mut state) = self.state.write() else {
            return;
        };
        state.keys = next;
        state.current_generation = current;
    }

    pub fn ready(&self) -> bool {
        self.state
            .read()
            .map(|s| s.current_generation.is_some())
            .unwrap_or(false)
    }

    /// Publishers seal ONLY with the current generation.
    pub fn current_key(&self) -> Option<([u8; 32], i64)> {
        let generation = self.state.read().ok()?.current_generation;
        match generation {
            None => {
                self.refresh_reactive();
                None
            }
            Some(g) => {
                let key = self.state.read().ok()?.keys.get(&g).copied();
                key.map(|k| (k, g))
            }
        }
    }

    /// Consumers open with whatever generation the message was sealed with —
    /// any generation inside the retained window.
    pub fn key_for_generation(&self, generation: i64) -> Option<[u8; 32]> {
        let key = self.state.read().ok()?.keys.get(&generation).copied();
        if key.is_none() {
            self.refresh_reactive();
        }
        key
    }
}

/// HTTP-signing key-source adaptation (RS-W44 — the missing wiring the wave
/// measured: the trait existed, nothing implemented it, so every properly
/// signed internal request would have failed key derivation on the rust
/// brick and no rust process could emit one). Same vault-backed material,
/// same fabric-wide generation window — array-to-vec adaptation only.
/// Inherent methods take resolution priority inside, so no recursion exists.
impl crate::http_signing::MessageKeySource for MessageKeyProvider {
    fn key_for_generation(&self, generation: i64) -> Option<Vec<u8>> {
        MessageKeyProvider::key_for_generation(self, generation).map(|k| k.to_vec())
    }
    fn current_key(&self) -> Option<(Vec<u8>, i64)> {
        MessageKeyProvider::current_key(self).map(|(k, g)| (k.to_vec(), g))
    }
}

/// Read-side window view — the minimal surface the wire codec (seal/open)
/// consumes. Both provider implementations satisfy it: the faithful
/// reader-fed provider of this module (boot-wired, reference shape) and the
/// directly-fed derivation cache in nats_events (fixture/driver side, fed
/// material in hand). The trait exists so the codec never cares which
/// management machinery produced the window — convergence without
/// behavioral change on either side.
pub trait MessageKeyWindow {
    fn window_current_key(&self) -> Option<([u8; 32], i64)>;
    fn window_key_for_generation(&self, generation: i64) -> Option<[u8; 32]>;
}

impl MessageKeyWindow for MessageKeyProvider {
    fn window_current_key(&self) -> Option<([u8; 32], i64)> {
        self.current_key()
    }
    fn window_key_for_generation(&self, generation: i64) -> Option<[u8; 32]> {
        self.key_for_generation(generation)
    }
}

impl MessageKeyWindow for crate::nats_events::MessageKeyProvider {
    fn window_current_key(&self) -> Option<([u8; 32], i64)> {
        self.current_key()
    }
    fn window_key_for_generation(&self, generation: i64) -> Option<[u8; 32]> {
        self.key_for_generation(generation).map(|k| {
            let mut out = [0u8; 32];
            out.copy_from_slice(&k[..32]);
            out
        })
    }
}

/// Blanket Arc passthrough — call sites holding `Arc<P>` for either provider
/// satisfy the codec signatures unchanged.
impl<T: MessageKeyWindow + ?Sized> MessageKeyWindow for std::sync::Arc<T> {
    fn window_current_key(&self) -> Option<([u8; 32], i64)> {
        (**self).window_current_key()
    }
    fn window_key_for_generation(&self, generation: i64) -> Option<[u8; 32]> {
        (**self).window_key_for_generation(generation)
    }
}
