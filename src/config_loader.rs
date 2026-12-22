//! ConfigLoader — the fabric config-resolution contract, Rust transcription
//! of the reference (`primebrick_sdk/config_loader.py`, `config_loader.ts`).
//!
//! Load once at startup into an in-memory cache, get() on the hot path with
//! zero DB hits, fail-closed vocabulary identical to the reference — the
//! error strings ARE the cross-language contract. The repository port is
//! injected: the loader never knows which DAL backs it.

use std::collections::HashMap;

/// One config row as the repository port returns it: key plus nullable value.
pub struct ConfigRow {
    pub key: String,
    pub value: Option<String>,
}

/// Minimal port for reading config rows — same shape as the reference
/// contract. Static dispatch: the loader is generic over the port, the
/// in-memory test double and the DAL-backed implementation both satisfy it.
pub trait ConfigRepositoryPort {
    /// Return all config rows. Failure means the repository is unreachable —
    /// callers decide whether boot survives.
    fn find_all(&self) -> impl std::future::Future<Output = Result<Vec<ConfigRow>, String>> + Send;
}

/// Dictionary-style config loader backed by a config table.
///
/// Load once at startup → cache in memory → get(key) on hot path.
/// invalidate() forces a reload on next load() — the unit-level semantic the
/// config.changed hot-reload builds on. The cache preserves row insertion
/// order because get_all() ordering is part of the wire-verdict surface.
pub struct ConfigLoader<P: ConfigRepositoryPort> {
    repo: P,
    /// insertion-ordered cache: keys in row order, index for O(1) lookup.
    cache: Option<OrderedCache>,
}

struct OrderedCache {
    order: Vec<String>,
    values: HashMap<String, Option<String>>,
}

impl OrderedCache {
    fn get(&self, key: &str) -> Option<&Option<String>> {
        self.values.get(key)
    }

    fn entries_in_order(&self) -> impl Iterator<Item = (&str, &Option<String>)> {
        self.order
            .iter()
            .map(move |k| (k.as_str(), &self.values[k]))
    }
}

impl<P: ConfigRepositoryPort> ConfigLoader<P> {
    pub fn new(repo: P) -> Self {
        Self { repo, cache: None }
    }

    /// Load all config rows into the in-memory cache. Throws if the
    /// repository is unreachable — callers decide whether boot survives.
    pub async fn load(&mut self) -> Result<Vec<(String, Option<String>)>, String> {
        let rows = self.repo.find_all().await?;
        let mut order = Vec::with_capacity(rows.len());
        let mut values = HashMap::with_capacity(rows.len());
        for row in rows {
            if !values.contains_key(&row.key) {
                order.push(row.key.clone());
            }
            values.insert(row.key, row.value);
        }
        self.cache = Some(OrderedCache { order, values });
        Ok(self
            .cache
            .as_ref()
            .expect("cache just populated")
            .entries_in_order()
            .map(|(k, v)| (k.to_string(), v.clone()))
            .collect())
    }

    fn cache(&self) -> Result<&OrderedCache, String> {
        self.cache
            .as_ref()
            .ok_or_else(|| "ConfigLoader.load() must be called before get()".to_string())
    }

    /// Config value from cache — None if key missing or value null.
    /// Throws if load() has not been called.
    pub fn get(&self, key: &str) -> Result<Option<String>, String> {
        Ok(self.cache()?.get(key).cloned().flatten())
    }

    /// Config value, throwing if missing, null or empty.
    pub fn require(&self, key: &str) -> Result<String, String> {
        let value = self.get(key)?;
        match value {
            Some(v) if !v.is_empty() => Ok(v),
            _ => Err(format!("Missing required config key: {key}")),
        }
    }

    /// Typed config value via converter — None if the key is missing or the
    /// stored value is null.
    pub fn get_typed<T>(
        &self,
        key: &str,
        converter: impl Fn(&str) -> T,
    ) -> Result<Option<T>, String> {
        match self.get(key)? {
            None => Ok(None),
            Some(v) => Ok(Some(converter(&v))),
        }
    }

    /// Typed config value, throwing if missing.
    pub fn require_typed<T>(&self, key: &str, converter: impl Fn(&str) -> T) -> Result<T, String> {
        Ok(converter(&self.require(key)?))
    }

    /// All config as an insertion-ordered vector — null values preserved.
    pub fn get_all(&self) -> Result<Vec<(String, Option<String>)>, String> {
        let cache = self
            .cache
            .as_ref()
            .ok_or_else(|| "ConfigLoader.load() must be called before getAll()".to_string())?;
        Ok(cache
            .entries_in_order()
            .map(|(k, v)| (k.to_string(), v.clone()))
            .collect())
    }

    /// Drop the cache — the next read throws until load() runs again.
    pub fn invalidate(&mut self) {
        self.cache = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MemoryPort {
        rows: Vec<ConfigRow>,
    }

    impl ConfigRepositoryPort for MemoryPort {
        async fn find_all(&self) -> Result<Vec<ConfigRow>, String> {
            Ok(self
                .rows
                .iter()
                .map(|r| ConfigRow {
                    key: r.key.clone(),
                    value: r.value.clone(),
                })
                .collect())
        }
    }

    fn row(key: &str, value: Option<&str>) -> ConfigRow {
        ConfigRow {
            key: key.to_string(),
            value: value.map(str::to_string),
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn contract_surface() {
        let port = MemoryPort {
            rows: vec![
                row("nats_url", Some("nats://127.0.0.1:4229")),
                row("nullable_key", None),
                row("empty_key", Some("")),
            ],
        };
        let mut loader = ConfigLoader::new(port);

        // preload error verbatim
        assert_eq!(
            loader.get("any_key").unwrap_err(),
            "ConfigLoader.load() must be called before get()"
        );

        loader.load().await.expect("load");
        assert_eq!(
            loader.get("nats_url").unwrap(),
            Some("nats://127.0.0.1:4229".to_string())
        );
        assert_eq!(loader.get("nullable_key").unwrap(), None);
        assert_eq!(loader.get("absent_key").unwrap(), None);

        // require: missing/null/empty all fail verbatim
        for key in ["absent_key", "nullable_key", "empty_key"] {
            assert_eq!(
                loader.require(key).unwrap_err(),
                format!("Missing required config key: {key}")
            );
        }
        assert_eq!(loader.require("nats_url").unwrap(), "nats://127.0.0.1:4229");

        // typed converters
        let to_int = |v: &str| v.parse::<i64>().expect("fixture ints parse");
        assert_eq!(loader.get_typed("absent_key", to_int).unwrap(), None);
        assert_eq!(
            loader.require_typed("nats_url", |v| v.len()).unwrap(),
            "nats://127.0.0.1:4229".len()
        );

        // get_all preserves row insertion order
        let all = loader.get_all().unwrap();
        let keys: Vec<&str> = all.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(keys, ["nats_url", "nullable_key", "empty_key"]);

        // invalidate: reads throw until load() runs again
        loader.invalidate();
        assert_eq!(
            loader.get("nats_url").unwrap_err(),
            "ConfigLoader.load() must be called before get()"
        );
        loader.load().await.expect("reload");
        assert_eq!(
            loader.get("nats_url").unwrap(),
            Some("nats://127.0.0.1:4229".to_string())
        );
    }
}
