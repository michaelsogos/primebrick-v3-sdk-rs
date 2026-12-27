//! redis_port — the Redis implementation of the cache port, rust mirror of
//! primebrick-v3-sdk `src/cache/redis-cache-port.ts` through its python
//! mirror. Serialization is the canonical ext-json codec; SET PX carries
//! the ttl in milliseconds; del_by_prefix is SCAN MATCH + batched DEL,
//! never KEYS (the reference doctrine: SCAN does not block the server).
//!
//! Connection lifecycle mirrors the reference failure semantics: the client
//! object exists before any connection, and every command surfaces its own
//! connection error on first use (the cache-down fixture contract — a port
//! to a dead address must fail per-command, never at construction). The
//! multiplexed connection is therefore established lazily and retried on
//! every command until it succeeds once; a drop after success surfaces as
//! the command error exactly like the reference's closed-client mode.

use primebrick_core::{Value, ext_json_parse, ext_json_stringify};
use tokio::sync::Mutex;

use super::port::{CacheError, CachePort};

pub struct RedisCachePort {
    client: redis::Client,
    conn: Mutex<Option<redis::aio::MultiplexedConnection>>,
}

impl RedisCachePort {
    /// Wrap an already-built redis client — the composition owns the client
    /// singleton (the cache plane consumes the same client the mesh
    /// rendezvous uses, never a second connection — python mirror doctrine).
    pub fn new(client: redis::Client) -> Self {
        Self {
            client,
            conn: Mutex::new(None),
        }
    }

    async fn connection(&self) -> Result<redis::aio::MultiplexedConnection, CacheError> {
        let mut guard = self.conn.lock().await;
        if let Some(c) = guard.as_ref() {
            return Ok(c.clone());
        }
        let established = self
            .client
            .get_multiplexed_async_connection()
            .await
            .map_err(|e| CacheError(e.to_string()))?;
        *guard = Some(established.clone());
        Ok(established)
    }
}

fn cmd_error(e: redis::RedisError) -> CacheError {
    CacheError(e.to_string())
}

impl CachePort for RedisCachePort {
    async fn get(&self, key: &str) -> Result<Option<Value>, CacheError> {
        let mut conn = self.connection().await?;
        let raw: Option<String> = redis::AsyncCommands::get(&mut conn, key)
            .await
            .map_err(cmd_error)?;
        match raw {
            None => Ok(None),
            Some(text) => ext_json_parse(&text)
                .map(Some)
                .map_err(|e| CacheError(format!("ext-json parse of cached entry failed: {e}"))),
        }
    }

    async fn set(&self, key: &str, value: &Value, ttl_ms: Option<u64>) -> Result<(), CacheError> {
        let raw = ext_json_stringify(value, None);
        let mut conn = self.connection().await?;
        match ttl_ms {
            // PX = milliseconds (Redis SET command option) — the reference contract.
            Some(ttl) if ttl > 0 => {
                let _: () = redis::AsyncCommands::set_options(
                    &mut conn,
                    key,
                    raw,
                    redis::SetOptions::default().with_expiration(redis::SetExpiry::PX(ttl)),
                )
                .await
                .map_err(cmd_error)?;
            }
            // No TTL — immutable data only; the caller owns the immutability
            // guarantee, otherwise stale reads are unbounded (reference doctrine).
            _ => {
                let _: () = redis::AsyncCommands::set(&mut conn, key, raw)
                    .await
                    .map_err(cmd_error)?;
            }
        }
        Ok(())
    }

    async fn del(&self, key: &str) -> Result<(), CacheError> {
        let mut conn = self.connection().await?;
        let _: usize = redis::AsyncCommands::del(&mut conn, key)
            .await
            .map_err(cmd_error)?;
        Ok(())
    }

    async fn del_by_prefix(&self, prefix: &str) -> Result<(), CacheError> {
        let mut conn = self.connection().await?;
        // SCAN (never KEYS) with batched DEL — the reference doctrine; the
        // empty-batch guard mirrors the node-redis v6 note verbatim (DEL
        // with zero arguments is a redis error). The scan iterator borrows
        // its own CLONE of the multiplexed connection (cheap — the same
        // underlying mux), so batched deletes can fly on the original.
        let pattern = format!("{prefix}*");
        let mut scan_conn = conn.clone();
        let mut iter = scan_conn
            .scan_match::<&str, String>(&pattern)
            .await
            .map_err(cmd_error)?;
        let mut batch: Vec<String> = Vec::new();
        use redis::AsyncCommands;
        while let Some(key) = futures_util::TryStreamExt::try_next(&mut iter)
            .await
            .map_err(cmd_error)?
        {
            batch.push(key);
            if batch.len() >= 100 {
                let _: usize = AsyncCommands::del(&mut conn, &batch)
                    .await
                    .map_err(cmd_error)?;
                batch.clear();
            }
        }
        if !batch.is_empty() {
            let _: usize = AsyncCommands::del(&mut conn, &batch)
                .await
                .map_err(cmd_error)?;
        }
        Ok(())
    }

    async fn ping(&self) -> bool {
        // Never throws — the health contract: false on any error.
        let Ok(mut conn) = self.connection().await else {
            return false;
        };
        let result: Result<String, _> = redis::AsyncCommands::ping(&mut conn).await;
        matches!(result, Ok(ref s) if s == "PONG")
    }
}
