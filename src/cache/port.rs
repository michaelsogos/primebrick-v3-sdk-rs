//! port — the cache abstraction used by the cache plane, rust mirror of
//! primebrick-v3-sdk `src/cache/cache-port.ts`. Implementations MUST be
//! best-effort safe in the plane's terms: the plane wraps every call in
//! its own error handling, but implementations never throw on common
//! conditions (key not found → Ok(None), never an error).

use primebrick_core::{OrderedObject, Value};

/// The error of a cache operation — infrastructure failures only, never
/// domain outcomes. The Display text lands in the warns channel after the
/// byte-contractual `[cache] <verb> failed for <entity>` prefix; the tail
/// itself is engine-scoped (the harness normalizes it on both sides per
/// the ratified W-CACHE.1 amendment).
#[derive(Debug)]
pub struct CacheError(pub String);

impl std::fmt::Display for CacheError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for CacheError {}

/// The cache port — mirror of the reference CachePort interface.
/// `ttl` is milliseconds; `None` means no expiry (immutable data only).
pub trait CachePort {
    fn get(
        &self,
        key: &str,
    ) -> impl std::future::Future<Output = Result<Option<Value>, CacheError>> + Send;
    fn set(
        &self,
        key: &str,
        value: &Value,
        ttl_ms: Option<u64>,
    ) -> impl std::future::Future<Output = Result<(), CacheError>> + Send;
    fn del(&self, key: &str) -> impl std::future::Future<Output = Result<(), CacheError>> + Send;
    fn del_by_prefix(
        &self,
        prefix: &str,
    ) -> impl std::future::Future<Output = Result<(), CacheError>> + Send;
    fn ping(&self) -> impl std::future::Future<Output = bool> + Send;
}

/// The per-entity cache facts — the rust answer to the reference's
/// class-level `@Cached(ttl)` / `@CacheKey()` decorator metadata. In the
/// reference these live in an SDK-owned WeakMap keyed by the constructor;
/// rust carries them as construction-injected facts, exactly like every
/// other behavioral plane of the lane (the composition wires them).
#[derive(Debug, Clone)]
pub struct CacheEntityFacts {
    /// The entity class name — carried verbatim into the byte-contractual
    /// warn strings (`[cache] get failed for CacheItemEntity …`).
    pub entity_name: String,
    /// Time-to-live in milliseconds. `None` = no expiry (immutable data only).
    pub ttl_ms: Option<u64>,
    /// The explicit cache-key property (the `@CacheKey()` mirror). `None`
    /// falls back to `uuid`, then to the key column.
    pub cache_key_property: Option<String>,
}

impl CacheEntityFacts {
    /// RS-H6 item 3 — the zero-wiring derivation: the facts build from the
    /// macro meta, never hand-assembled by the composition. `None` means the
    /// entity carries no cache facet — it is simply absent from the plane.
    /// The bare `cached` flag (the reference `@Cached()` form) maps to
    /// `ttl_ms: None` — cached without expiry, immutable data only.
    /// The cache-key property resolves to the single `#[cache_key]` column
    /// SQL name — the row-level lookup reads result rows, whose keys are
    /// the wire names.
    pub fn from_entity_meta(entity: &primebrick_dal_pg::meta::EntityMeta) -> Option<Self> {
        let cache = entity.cache?;
        Some(Self {
            entity_name: entity.entity_class.to_string(),
            ttl_ms: cache.ttl_ms.map(u64::from),
            cache_key_property: entity
                .columns
                .iter()
                .find(|c| c.cache_key)
                .map(|c| c.name.to_string()),
        })
    }
}

/// The composition helper — one call wires the plane from the brick's
/// registered entities: entities without the cache facet are absent,
/// entities with it derive their facts from the macro meta. Keyed by table
/// name, exactly like the plane lookup (`facts.get(&meta.table)`).
pub fn collect_cache_facts(
    entities: &[&primebrick_dal_pg::meta::EntityMeta],
) -> std::collections::HashMap<String, CacheEntityFacts> {
    entities
        .iter()
        .filter_map(|e| CacheEntityFacts::from_entity_meta(e).map(|f| (e.table.to_string(), f)))
        .collect()
}

/// Mirror of CacheKeyBuilder.forEntity — `dal:{table}:` where table is the
/// snake_case DB table name. In the reference the table name travels via
/// Reflect metadata written by the DAL's @Entity decorator; in rust the
/// write meta already carries it — same fact, honest channel.
pub fn for_entity(table: &str) -> String {
    format!("dal:{table}:")
}

/// Mirror of CacheKeyBuilder.forRowFromMeta — the key is always derived
/// from the RESULT ROW, never the input. Resolution order (contract):
///   1. the explicit cache-key property → `dal:{table}:{row[prop]}`
///   2. `row.uuid`
///   3. the key-column value (the @Key mirror — meta carries the fact)
///   4. None → the row is not entity-shaped (aggregate/projection) → the
///      caller skips caching silently.
///
/// The reference throws when the class has NO key source at all; in rust
/// every platform entity carries uuid by construction, and the key column
/// is a meta fact — the misconfiguration class the throw guards against is
/// unrepresentable at construction.
///
/// What remains is the row-level silent skip, mirrored exactly.
pub fn for_row_from_meta(
    facts: &CacheEntityFacts,
    table: &str,
    key_column: Option<&str>,
    row: &OrderedObject,
) -> Option<String> {
    let prefix = for_entity(table);
    let scalar = |v: &Value| -> Option<String> {
        match v {
            Value::Str(s) => Some(s.clone()),
            Value::BigInt(b) => Some(b.to_string()),
            Value::Number(n) => Some(ryu_js::Buffer::new().format(*n).to_string()),
            _ => None,
        }
    };
    if let Some(prop) = facts.cache_key_property.as_deref()
        && let Some(v) = row.get(prop).and_then(scalar)
    {
        return Some(format!("{prefix}{v}"));
    }
    if let Some(v) = row.get("uuid").and_then(scalar) {
        return Some(format!("{prefix}{v}"));
    }
    if let Some(key_col) = key_column
        && let Some(v) = row.get(key_col).and_then(scalar)
    {
        return Some(format!("{prefix}{v}"));
    }
    None
}
