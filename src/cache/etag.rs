//! etag — rust port of primebrick-v3-sdk `src/cache/etag.ts` through its
//! python mirror: the content hash riding every cache entry. Shape is
//! contract: the first 16 hex chars of the sha256 over the ext-json
//! serialization, double-quoted.

use primebrick_core::{Value, ext_json_stringify};
use sha2::Digest;

/// Mirror of computeETag — `"` + sha256hex(extJsonStringify(value))[0:16] + `"`.
pub fn compute_etag(value: &Value) -> String {
    let json_text = ext_json_stringify(value, None);
    let digest = sha2::Sha256::digest(json_text.as_bytes());
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    format!("\"{}\"", &hex[..16])
}

/// Mirror of computeVersionETag — `"v<version>"`.
pub fn compute_version_etag(version: &str) -> String {
    format!("\"v{version}\"")
}

/// Mirror of wrapCacheEntry — `{data, etag, cached_at}` with cached_at in
/// milliseconds. Key insertion order is contract: data first, etag second,
/// cached_at third (the reference object literal order).
pub fn wrap_cache_entry(data: &Value, etag: Option<String>) -> Value {
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);
    Value::object([
        ("data".to_string(), data.clone()),
        (
            "etag".to_string(),
            Value::string(etag.unwrap_or_else(|| compute_etag(data))),
        ),
        ("cached_at".to_string(), Value::bigint(now_ms)),
    ])
}

/// Mirror of etagMatches — weak prefix `W/` stripped before comparison.
pub fn etag_matches(request_etag: Option<&str>, cached_etag: &str) -> bool {
    let Some(req) = request_etag else {
        return false;
    };
    let normalize = |e: &str| e.strip_prefix("W/").unwrap_or(e).trim().to_string();
    normalize(req) == normalize(cached_etag)
}
