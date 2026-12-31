//! cache_facts_derivation — RS-H6 item 3 spec (batch B).
//!
//! The end-user contract measured here: the brick author declares the cache
//! facet ONCE in the macro — `#[entity(cached = <ms>)]` and `#[cache_key]` on
//! the single key column — and the composition wires the cache plane with
//! ZERO hand-assembled facts. Before this surface, every brick hand-built
//! `CacheEntityFacts` in its composition root: the declaration and the wiring
//! could drift silently (a renamed cache key column, a ttl edited in one
//! place only). The derivation makes the macro meta the single source.
//!
//! Measured end-user truths:
//!   1. `cached = <ms>` derives facts with the authored ttl;
//!   2. the bare `cached` flag derives the no-expiry form (ttl None — the
//!      reference `@Cached()` immutable-data contract);
//!   3. `#[cache_key]` resolves the cache-key property to the column wire
//!      name — the row-level lookup reads result rows keyed by wire names;
//!   4. entities without the facet are absent from the collected map — the
//!      plane never caches what was never declared;
//!   5. the collected map is keyed by table name — exactly like the plane
//!      lookup (`facts.get(&meta.table)`).

use primebrick_core::{OrderedObject, Value};
use primebrick_dal_pg::entity;
use primebrick_dal_pg::meta::PrimebrickEntity;
use primebrick_sdk::cache::port::{CacheEntityFacts, collect_cache_facts, for_row_from_meta};

#[allow(dead_code)]
#[entity(table = "h6_cache_items", cached = 300000)]
struct CachedItemEntity {
    #[key]
    #[column(pg_type = "uuid")]
    pub uuid: String,
    #[cache_key]
    #[column(nullable = false)]
    pub code: String,
}

#[allow(dead_code)]
#[entity(table = "h6_cache_dicts", cached)]
struct BareCachedDictEntity {
    #[key]
    #[column(pg_type = "uuid")]
    pub uuid: String,
    #[column(nullable = false)]
    pub label: String,
}

#[allow(dead_code)]
#[entity(table = "h6_cache_none")]
struct UncachedEntity {
    #[key]
    #[column(pg_type = "uuid")]
    pub uuid: String,
    #[column(nullable = false)]
    pub name: String,
}

#[test]
fn cached_ttl_entity_derives_facts_with_the_authored_ttl() {
    let facts = CacheEntityFacts::from_entity_meta(&CachedItemEntity::META)
        .expect("the cache facet derives facts");
    assert_eq!(facts.ttl_ms, Some(300_000));
    assert_eq!(facts.entity_name, "CachedItemEntity");
    assert_eq!(
        facts.cache_key_property.as_deref(),
        Some("code"),
        "the single #[cache_key] column resolves — the wire name, not the property"
    );
}

#[test]
fn bare_cached_entity_derives_the_no_expiry_form() {
    let facts = CacheEntityFacts::from_entity_meta(&BareCachedDictEntity::META)
        .expect("the bare cached flag derives facts");
    assert_eq!(
        facts.ttl_ms, None,
        "bare cached = no expiry — the reference @Cached() immutable-data contract"
    );
    assert_eq!(
        facts.cache_key_property, None,
        "no cache_key mark — the port fallback chain (uuid then key column) applies"
    );
}

#[test]
fn uncached_entity_derives_nothing() {
    assert!(
        CacheEntityFacts::from_entity_meta(&UncachedEntity::META).is_none(),
        "no facet — no facts; the plane never caches what was never declared"
    );
}

#[test]
fn collect_cache_facts_wires_the_plane_map_keyed_by_table() {
    let map = collect_cache_facts(&[
        &CachedItemEntity::META,
        &BareCachedDictEntity::META,
        &UncachedEntity::META,
    ]);
    assert_eq!(map.len(), 2, "the uncached entity is absent");
    assert!(
        map.contains_key("h6_cache_items") && map.contains_key("h6_cache_dicts"),
        "keyed by table name — exactly like the plane lookup facts.get(&meta.table)"
    );
}

#[test]
fn derived_facts_drive_the_row_key_resolution_end_to_end() {
    // the behavioral proof: the facts derived from the macro produce the
    // cache key the plane would write — the explicit cache-key property wins
    // over the uuid fallback, exactly like the reference resolution order.
    let facts = CacheEntityFacts::from_entity_meta(&CachedItemEntity::META).expect("facts derive");
    let mut row = OrderedObject::new();
    row.insert("uuid", Value::string("018f-uuid"));
    row.insert("code", Value::string("CODE-42"));
    let key = for_row_from_meta(&facts, "h6_cache_items", Some("uuid"), &row)
        .expect("entity-shaped row resolves a key");
    assert_eq!(
        key, "dal:h6_cache_items:CODE-42",
        "the cache-key property wins — the byte the plane writes into the cache"
    );

    // and the bare-cached entity without a mark falls back to uuid
    let bare_facts =
        CacheEntityFacts::from_entity_meta(&BareCachedDictEntity::META).expect("bare facts derive");
    let key2 = for_row_from_meta(&bare_facts, "h6_cache_dicts", Some("uuid"), &row)
        .expect("fallback resolves");
    assert_eq!(
        key2, "dal:h6_cache_dicts:018f-uuid",
        "no mark — the uuid fallback, the reference resolution order verbatim"
    );
}
