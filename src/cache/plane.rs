//! plane — the rust mirror of `withCache` (primebrick-v3-sdk
//! `src/cache/cached-repository.ts`): best-effort Redis caching over the
//! DAL single-row finders and write methods. Rust has no monkeypatching —
//! the plane is the wrapper object the composition uses in place of the
//! bare executor calls; the architectural role is identical (the python
//! mirror documents the same semantic ownership).
//!
//! Byte-contractual semantics (cached-repository.ts:13-41):
//! 1. writes go to the DB first, always — invalidation after success,
//!    redis errors swallowed into the warns channel;
//! 2. reads fall through on any cache failure — get error → warn + DB,
//!    miss → DB, set after miss swallowing errors as warn;
//! 3. `add` NEVER invalidates — an INSERT creates a row that was never
//!    cached and does not modify any cached row;
//! 4. a failed guarded write (ERR01/ERR03) proves the cached row stale —
//!    surgical single-key evict when the payload carries the uuid, prefix
//!    fallback otherwise; best-effort, then the original error rethrows.

use std::collections::HashMap;
use std::sync::Arc;

use primebrick_core::{OrderedObject, Value};
use primebrick_dal_pg::executor::{
    DalError, WriteEntityMeta, execute_add, execute_find_by_uuid, execute_update,
};

use super::etag::wrap_cache_entry;
use super::port::{CacheEntityFacts, CachePort, for_entity, for_row_from_meta};

/// The warn sink — the mirror of the reference's logger port. The cache
/// plane never fails the caller; its failures land here verbatim.
pub type WarnSink = Arc<dyn Fn(String) + Send + Sync>;

pub struct CachePlane<P: CachePort> {
    port: P,
    /// Cache facts keyed by table name — entities absent from the map are
    /// NOT cached and pass through untouched (the isEntityCached mirror).
    facts: HashMap<String, CacheEntityFacts>,
    warn: WarnSink,
}

impl<P: CachePort> CachePlane<P> {
    pub fn new(port: P, facts: HashMap<String, CacheEntityFacts>, warn: WarnSink) -> Self {
        Self { port, facts, warn }
    }

    fn warn(&self, message: String) {
        (self.warn)(message);
    }

    fn key_column_of(meta: &WriteEntityMeta) -> Option<&str> {
        meta.columns.iter().find(|c| c.key).map(|c| c.name.as_str())
    }

    /// The miss-path populate — mirror of the shared primitive the python
    /// mirror factored out (service_integration.populate_cache_row): errors
    /// land in the warns channel, never in the caller; non-entity-shaped
    /// rows skip silently.
    async fn populate(
        &self,
        meta: &WriteEntityMeta,
        facts: &CacheEntityFacts,
        row: &OrderedObject,
    ) {
        let Some(key) = for_row_from_meta(facts, &meta.table, Self::key_column_of(meta), row)
        else {
            return; // non-entity-shaped row → skip cache silently
        };
        let entry = wrap_cache_entry(&Value::Object(row.clone()), None);
        if let Err(e) = self.port.set(&key, &entry, facts.ttl_ms).await {
            self.warn(format!("[cache] set failed for {}: {e}", facts.entity_name));
        }
    }

    async fn invalidate(&self, meta: &WriteEntityMeta, facts: &CacheEntityFacts) {
        if let Err(e) = self.port.del_by_prefix(&for_entity(&meta.table)).await {
            self.warn(format!(
                "[cache] invalidate failed for {}: {e}",
                facts.entity_name
            ));
        }
    }

    async fn evict_on_conflict(
        &self,
        meta: &WriteEntityMeta,
        facts: &CacheEntityFacts,
        uuid_value: Option<&str>,
    ) {
        let result = match uuid_value {
            Some(u) => {
                self.port
                    .del(&format!("{}{}", for_entity(&meta.table), u))
                    .await
            }
            None => self.port.del_by_prefix(&for_entity(&meta.table)).await,
        };
        if let Err(e) = result {
            self.warn(format!(
                "[cache] conflict-evict failed for {}: {e}",
                facts.entity_name
            ));
        }
    }

    /// findByUUID mirror — the input IS the uuid, so the pre-DB cache
    /// lookup is allowed when the cache key is the uuid property (an
    /// explicit cache_key on another field degrades to DB-first exactly
    /// like the reference). Hits unwrap the CacheEntry — callers see the
    /// raw row verbatim, degraded types included (the contract).
    pub async fn find_by_uuid(
        &self,
        conn: &tokio_postgres::Client,
        meta: &WriteEntityMeta,
        uuid_value: &str,
        throw_if_not_found: bool,
        deleted_records: Option<&str>,
    ) -> Result<Option<OrderedObject>, DalError> {
        let Some(facts) = self.facts.get(&meta.table) else {
            return execute_find_by_uuid(
                conn,
                meta,
                uuid_value,
                throw_if_not_found,
                deleted_records,
            )
            .await;
        };
        let key_is_uuid = facts
            .cache_key_property
            .as_deref()
            .is_none_or(|p| p == "uuid");
        if key_is_uuid {
            let key = format!("{}{}", for_entity(&meta.table), uuid_value);
            match self.port.get(&key).await {
                Ok(Some(cached)) => {
                    // unwrap CacheEntry — legacy raw entries pass through,
                    // mirroring cached-repository.ts:145-150.
                    if let Value::Object(obj) = &cached {
                        let has_wrapper = obj.get("data").is_some() && obj.get("etag").is_some();
                        if has_wrapper {
                            if let Some(Value::Object(data)) = obj.get("data") {
                                return Ok(Some(data.clone()));
                            }
                            return Ok(None);
                        }
                    }
                    if let Value::Object(obj) = cached {
                        return Ok(Some(obj));
                    }
                    return Ok(None);
                }
                Ok(None) => { /* miss — fall through to the DB */ }
                Err(e) => self.warn(format!(
                    "[cache] get failed for {} uuid={uuid_value}: {e}",
                    facts.entity_name
                )),
            }
        }
        let row = execute_find_by_uuid(conn, meta, uuid_value, throw_if_not_found, deleted_records)
            .await?;
        if let Some(row) = row.as_ref() {
            self.populate(meta, facts, row).await;
        }
        Ok(row)
    }

    /// add mirror — DB write straight through, NEVER any invalidation:
    /// an INSERT creates a row that was never cached and does not modify
    /// existing cached rows (cached-repository.ts:204-215).
    pub async fn add(
        &self,
        conn: &tokio_postgres::Client,
        meta: &WriteEntityMeta,
        payload: &OrderedObject,
        actor: &str,
        fle_custody: Option<&dyn primebrick_dal_pg::field_write_path::FieldKeyCustody>,
    ) -> Result<OrderedObject, DalError> {
        execute_add(conn, meta, payload, actor, fle_custody).await
    }

    /// update mirror — DB first; prefix invalidation after success;
    /// ERR01/ERR03 conflict → surgical evict then rethrow.
    pub async fn update(
        &self,
        conn: &tokio_postgres::Client,
        meta: &WriteEntityMeta,
        payload: &OrderedObject,
        actor: &str,
        fle_custody: Option<&dyn primebrick_dal_pg::field_write_path::FieldKeyCustody>,
    ) -> Result<OrderedObject, DalError> {
        match execute_update(conn, meta, payload, actor, fle_custody).await {
            Ok(result) => {
                if let Some(facts) = self.facts.get(&meta.table) {
                    self.invalidate(meta, facts).await;
                }
                Ok(result)
            }
            Err(e) => {
                // A failed guarded write proves the cached row is stale:
                // ERR01 someone else wrote after our read, ERR03 the row
                // vanished. Evicting is always safe — and self-heals
                // out-of-band staleness. Then the original error rethrows.
                if matches!(e.code, Some("ERR01") | Some("ERR03"))
                    && let Some(facts) = self.facts.get(&meta.table)
                {
                    let uuid_value = payload.get("uuid").and_then(|v| v.as_str());
                    self.evict_on_conflict(meta, facts, uuid_value).await;
                }
                Err(e)
            }
        }
    }
}
