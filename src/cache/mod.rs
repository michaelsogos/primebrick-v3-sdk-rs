//! cache — the rust mirror of the SDK cache plane (primebrick-v3-sdk
//! `src/cache/`): the higher-order wrapper adding best-effort Redis caching
//! to DAL single-row reads, ported through the byte-proven python mirror
//! (primebrick-v3-sdk-py cache/, green 8/8 on the same golden).
//!
//! Contract (critical, cached-repository.ts:13-41):
//! 1. Writes go to the DB first, always. Cache invalidation happens after a
//!    successful DB write, Redis errors swallowed as warn — the caller never
//!    sees a cache error.
//! 2. Reads fall through on any cache failure — get throws → warn + DB;
//!    miss → DB; set after a miss swallows errors into the warns channel.
//! 3. The cache key derives from the RESULT ROW. find_by_uuid can try the
//!    cache before the DB (the input IS the uuid) when the key property is
//!    uuid; the other single-row finders go DB-first.
//!
//! The DAL is never involved: the plane consumes the executor functions as
//! a client, exactly like the reference consumes the Repository. `add`
//! never invalidates — an INSERT creates a row that was never cached.

pub mod etag;
pub mod plane;
pub mod port;
pub mod redis_port;
