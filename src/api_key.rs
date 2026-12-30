//! API key verification — machine-to-machine auth with RBAC. Rust port of
//! the reference contract measured by golden/route-apikey-auth.
//!
//! API keys are first-class auth credentials mapped to permissions. Keys are
//! never stored in plaintext: lookup is by SHA-256 hex of the presented key.
//!
//! Header contract:
//!   - `Authorization: ApiKey <key>`
//!   - `Authorization: Bearer <key>` — ONLY when the key starts with "pbk_"
//!
//! Ordered taxonomy (the order IS the contract):
//!   missing header / wrong format / empty  → AUTH_API_KEY_MISSING
//!   unknown hash                           → AUTH_API_KEY_INVALID
//!   is_active false                        → AUTH_API_KEY_INACTIVE
//!   expires_at in the past                 → AUTH_API_KEY_EXPIRED

use std::sync::Arc;

use futures_util::future::BoxFuture;
use primebrick_core::{OrderedObject, Value};
use sha2::{Digest, Sha256};

use crate::auth_gateway::AuthError;

/// SHA-256 hex of the key — exactly the reference semantics.
pub fn hash_api_key(key: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(key.as_bytes());
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Port for looking up API keys by hash — fixture-injected in the
/// conformance harness; the NATS/Redis transport behind it is a different
/// lane, never this module's concern. Input: the hex hash; output: the
/// record Value or Null when unknown.
pub type ApiKeyPort = Arc<dyn Fn(String) -> BoxFuture<'static, Value> + Send + Sync>;

fn header_get(headers: &std::collections::HashMap<String, String>, name: &str) -> Option<String> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.clone())
}

fn record_bool(record: &Value, key: &str) -> bool {
    record
        .as_object()
        .and_then(|o| o.get(key))
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
}

fn record_str<'a>(record: &'a Value, key: &str) -> Option<&'a str> {
    record
        .as_object()
        .and_then(|o| o.get(key))
        .and_then(|v| v.as_str())
}

/// Verify an API key from headers and return the resolved user — snake_case
/// inside the implementation, exactly like the gateway-resolved user.
pub async fn verify_api_key(
    headers: &std::collections::HashMap<String, String>,
    api_key_port: &ApiKeyPort,
) -> Result<Value, AuthError> {
    let auth_header = header_get(headers, "authorization").unwrap_or_default();
    if auth_header.is_empty() {
        return Err(AuthError {
            internal_code: "AUTH_API_KEY_MISSING".to_string(),
            message: "Missing Authorization header".to_string(),
        });
    }

    let lower = auth_header.to_lowercase();
    let key = if lower.starts_with("apikey ")
        || (lower.starts_with("bearer ") && auth_header[7..].trim().starts_with("pbk_"))
    {
        auth_header[7..].trim().to_string()
    } else {
        return Err(AuthError {
            internal_code: "AUTH_API_KEY_MISSING".to_string(),
            message: "Missing API key in Authorization header".to_string(),
        });
    };

    if key.is_empty() {
        return Err(AuthError {
            internal_code: "AUTH_API_KEY_MISSING".to_string(),
            message: "Empty API key".to_string(),
        });
    }

    let record = api_key_port(hash_api_key(&key)).await;
    if matches!(record, Value::Null) || record.as_object().is_none() {
        return Err(AuthError {
            internal_code: "AUTH_API_KEY_INVALID".to_string(),
            message: "Invalid API key".to_string(),
        });
    }

    if !record_bool(&record, "is_active") {
        return Err(AuthError {
            internal_code: "AUTH_API_KEY_INACTIVE".to_string(),
            message: "API key is inactive".to_string(),
        });
    }

    let expires_at = record.as_object().and_then(|o| o.get("expires_at"));
    if let Some(exp) = expires_at
        && !matches!(exp, Value::Null)
    {
        // expires_at arrives as unix seconds — the comparison is against
        // now, exactly the reference semantics.
        if let Value::Number(ts) = exp {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs_f64())
                .unwrap_or(0.0);
            if *ts < now {
                return Err(AuthError {
                    internal_code: "AUTH_API_KEY_EXPIRED".to_string(),
                    message: "API key has expired".to_string(),
                });
            }
        }
    }

    let uuid = record_str(&record, "uuid").unwrap_or("");
    let name = record_str(&record, "name").unwrap_or("");

    if record_bool(&record, "is_system") {
        let mut user = OrderedObject::new();
        user.insert("id", Value::string(format!("machine:{uuid}")));
        user.insert("idp_code", Value::string(format!("machine:{uuid}")));
        user.insert("email", Value::Null);
        user.insert("name", Value::string(name));
        user.insert("roles", Value::Array(vec![]));
        user.insert("permissions", Value::Array(vec![Value::string("*")]));
        user.insert("is_admin", Value::Bool(false));
        user.insert("is_system", Value::Bool(true));
        user.insert("idp_org", Value::Null);
        user.insert("idp_username", Value::Null);
        return Ok(Value::Object(user));
    }

    let permissions = record
        .as_object()
        .and_then(|o| o.get("permissions"))
        .and_then(|v| v.as_array())
        .map(|slice| slice.to_vec())
        .unwrap_or_default();
    let mut user = OrderedObject::new();
    user.insert("id", Value::string(format!("machine:{uuid}")));
    user.insert("idp_code", Value::string(format!("machine:{uuid}")));
    user.insert("email", Value::Null);
    user.insert("name", Value::string(name));
    user.insert("roles", Value::Array(vec![]));
    user.insert("permissions", Value::Array(permissions));
    user.insert("is_admin", Value::Bool(false));
    user.insert("is_system", Value::Bool(false));
    user.insert("idp_org", Value::Null);
    user.insert("idp_username", Value::Null);
    Ok(Value::Object(user))
}
