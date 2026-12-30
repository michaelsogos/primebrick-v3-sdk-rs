//! Auth gateway identity — the fabric auth-gateway-identity contract.
//!
//! Three units mirroring the reference layering:
//!
//! 1. the cached auth configuration loader (boot step 4) — the port is
//!    injected at startup, the config is loaded once into memory and reused
//!    on the hot path with zero config-store hits. The error strings ARE the
//!    contract — the golden vectors pin them verbatim.
//! 2. AuthUser serialization/deserialization for GATEWAY-RESOLVED mode — the
//!    BE resolves the full AuthUser and serializes it into headers;
//!    microservices deserialize it back with zero DB access. The header wire
//!    format — exact names, join separators, presence/absence rules, boolean
//!    encoding — IS the polyglot contract.
//! 3. gateway-resolved verification — an absent identity is an authentication
//!    failure, never a confused-deputy empty user flowing downstream.
//!
//! Anti-spoofing honesty: no secret rides these headers. Provenance is
//! proof-of-possession verified at the transport edge — a different surface.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use futures_util::future::BoxFuture;
use primebrick_core::{OrderedObject, Value};

// ── 1. auth-config cache ────────────────────────────────────────────────────

/// Port for loading auth configuration — microservices implement it reading
/// their own config table via the ConfigLoader.
pub type AuthConfigPort = Arc<dyn Fn() -> BoxFuture<'static, Value> + Send + Sync>;

static AUTH_CONFIG_PORT: RwLock<Option<AuthConfigPort>> = RwLock::new(None);
static AUTH_CONFIG_CACHE: RwLock<Option<Value>> = RwLock::new(None);

/// Initialize the auth config with a port implementation — once at startup.
pub fn init_auth_config(port: AuthConfigPort) {
    *AUTH_CONFIG_PORT.write().expect("auth config port lock") = Some(port);
}

/// Load auth config from the port into the in-memory cache. Throws if the
/// port is not initialized or the store is unreachable.
pub async fn load_auth_config() -> Result<Value, String> {
    let port = AUTH_CONFIG_PORT
        .read()
        .expect("auth config port lock")
        .clone();
    let Some(port) = port else {
        return Err("AuthConfigPort not initialized. Call initAuthConfig() first.".to_string());
    };
    let config = port().await;
    *AUTH_CONFIG_CACHE.write().expect("auth config cache lock") = Some(config.clone());
    Ok(config)
}

/// The cached config — throws if not loaded yet. Never touches the store.
pub fn get_auth_config() -> Result<Value, String> {
    match AUTH_CONFIG_CACHE
        .read()
        .expect("auth config cache lock")
        .as_ref()
    {
        Some(c) => Ok(c.clone()),
        None => {
            Err("Auth configuration is not loaded. Call loadAuthConfig() at startup.".to_string())
        }
    }
}

/// The cached config or None — never throws.
pub fn get_loaded_auth_config() -> Option<Value> {
    AUTH_CONFIG_CACHE
        .read()
        .expect("auth config cache lock")
        .clone()
}

/// Drop the cache — the next read throws until load_auth_config() runs.
pub fn invalidate_auth_config() {
    *AUTH_CONFIG_CACHE.write().expect("auth config cache lock") = None;
}

// ── 2. user serialization/deserialization ───────────────────────────────────

const HEADER_FIELDS: [&str; 13] = [
    "user_id",
    "email",
    "name",
    "roles",
    "idp_code",
    "idp_org",
    "org_uuid",
    "team_uuids",
    "idp_username",
    "permissions",
    "is_admin",
    "is_system",
    "locale",
];

fn default_header_name(field: &str) -> &'static str {
    match field {
        "user_id" => "x-user-id",
        "email" => "x-user-email",
        "name" => "x-user-name",
        "roles" => "x-user-roles",
        "idp_code" => "x-user-idp-code",
        "idp_org" => "x-user-idp-org",
        "org_uuid" => "x-user-org-uuid",
        "team_uuids" => "x-user-team-uuids",
        "idp_username" => "x-user-idp-username",
        "permissions" => "x-user-permissions",
        "is_admin" => "x-user-is-admin",
        "is_system" => "x-user-is-system",
        "locale" => "x-user-locale",
        _ => unreachable!("unknown auth header field"),
    }
}

/// Resolve header names from the auth config — per-field overrides in
/// `config.gateway.headers` falling back to the wire defaults.
fn header_names(config: &Value) -> HashMap<String, String> {
    let overrides = config
        .as_object()
        .and_then(|o| o.get("gateway"))
        .and_then(|g| g.as_object())
        .and_then(|g| g.get("headers"))
        .and_then(|h| h.as_object());
    let mut out = HashMap::new();
    for field in HEADER_FIELDS {
        let resolved = overrides
            .and_then(|o| o.get(field))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| default_header_name(field).to_string());
        out.insert(field.to_string(), resolved);
    }
    out
}

fn user_get<'a>(user: &'a Value, key: &str) -> Option<&'a Value> {
    user.as_object().and_then(|o| o.get(key))
}

fn truthy_string(v: Option<&Value>) -> Option<String> {
    match v {
        Some(Value::Str(s)) if !s.is_empty() => Some(s.clone()),
        _ => None,
    }
}

/// Serialize a fully resolved user into a headers object for forwarding to
/// microservices. Presence rules are contract: id/roles/idp_code/permissions/
/// is_admin/is_system are ALWAYS emitted (empty string when empty); optional
/// null/absent fields produce NO header, never an empty-string one. Booleans
/// ride as the exact strings "true"/"false".
pub fn serialize_auth_user_to_headers(user: &Value, config: &Value) -> Value {
    let names = header_names(config);
    let mut headers = OrderedObject::new();

    let name_of = |field: &str| names.get(field).expect("header field").clone();

    let id = user_get(user, "id").and_then(|v| v.as_str()).unwrap_or("");
    headers.insert(name_of("user_id"), Value::string(id));
    if let Some(email) = truthy_string(user_get(user, "email")) {
        headers.insert(name_of("email"), Value::string(email));
    }
    if let Some(name) = truthy_string(user_get(user, "name")) {
        headers.insert(name_of("name"), Value::string(name));
    }
    let roles = match user_get(user, "roles") {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|v| v.as_str())
            .collect::<Vec<_>>()
            .join(","),
        _ => String::new(),
    };
    headers.insert(name_of("roles"), Value::string(roles));
    let idp_code = user_get(user, "idp_code")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    headers.insert(name_of("idp_code"), Value::string(idp_code));
    if let Some(org) = truthy_string(user_get(user, "idp_org")) {
        headers.insert(name_of("idp_org"), Value::string(org));
    }
    if let Some(org_uuid) = truthy_string(user_get(user, "org_uuid")) {
        headers.insert(name_of("org_uuid"), Value::string(org_uuid));
    }
    // length-based emission exactly like the reference: a non-empty array
    // always emits the joined header, an absent or empty one never does.
    if let Some(Value::Array(items)) = user_get(user, "team_uuids")
        && !items.is_empty()
    {
        let joined = items
            .iter()
            .map(|v| v.as_str().unwrap_or(""))
            .collect::<Vec<_>>()
            .join(",");
        headers.insert(name_of("team_uuids"), Value::string(joined));
    }
    if let Some(username) = truthy_string(user_get(user, "idp_username")) {
        headers.insert(name_of("idp_username"), Value::string(username));
    }
    let permissions = match user_get(user, "permissions") {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|v| v.as_str())
            .collect::<Vec<_>>()
            .join(","),
        _ => String::new(),
    };
    headers.insert(name_of("permissions"), Value::string(permissions));
    let is_admin = matches!(user_get(user, "is_admin"), Some(Value::Bool(true)));
    headers.insert(
        name_of("is_admin"),
        Value::string(if is_admin { "true" } else { "false" }),
    );
    let is_system = matches!(user_get(user, "is_system"), Some(Value::Bool(true)));
    headers.insert(
        name_of("is_system"),
        Value::string(if is_system { "true" } else { "false" }),
    );
    if let Some(locale) = truthy_string(user_get(user, "locale")) {
        headers.insert(name_of("locale"), Value::string(locale));
    }

    Value::Object(headers)
}

fn header_get<'a>(headers: &'a Value, name: &str) -> Option<&'a str> {
    headers
        .as_object()
        .and_then(|o| o.get(name))
        .and_then(|v| v.as_str())
}

/// Deserialize a user from headers — microservice side, GATEWAY-RESOLVED.
/// Missing headers decode to empty strings/empty lists/false flags/None —
/// never an exception here; the empty-identity rejection lives in the
/// verification step. Header keys are matched exactly — framework adapters
/// lowercase HTTP header names before they reach this unit.
pub fn deserialize_auth_user_from_headers(headers: &Value, config: &Value) -> Value {
    let names = header_names(config);
    let name_of = |field: &str| names.get(field).expect("header field").clone();

    let get = |field: &str| header_get(headers, &name_of(field));

    let roles_str = get("roles").unwrap_or("");
    let perms_str = get("permissions").unwrap_or("");

    let roles: Vec<Value> = if roles_str.is_empty() {
        Vec::new()
    } else {
        roles_str
            .split(',')
            .filter(|r| !r.is_empty())
            .map(Value::string)
            .collect()
    };
    // insertion-ordered duplicate-free — the wire join order is contract
    let mut seen = std::collections::HashSet::new();
    let permissions: Vec<Value> = if perms_str.is_empty() {
        Vec::new()
    } else {
        perms_str
            .split(',')
            .filter(|p| !p.is_empty())
            .filter(|p| seen.insert(p.to_string()))
            .map(Value::string)
            .collect()
    };

    let mut user = OrderedObject::new();
    user.insert("id", Value::string(get("user_id").unwrap_or("")));
    user.insert("idp_code", Value::string(get("idp_code").unwrap_or("")));
    match get("email") {
        Some(v) => user.insert("email", Value::string(v)),
        None => user.insert("email", Value::Null),
    }
    match get("name") {
        Some(v) => user.insert("name", Value::string(v)),
        None => user.insert("name", Value::Null),
    }
    user.insert("roles", Value::Array(roles));
    user.insert("permissions", Value::Array(permissions));
    user.insert("is_admin", Value::Bool(get("is_admin") == Some("true")));
    user.insert("is_system", Value::Bool(get("is_system") == Some("true")));
    match get("idp_org") {
        Some(v) => user.insert("idp_org", Value::string(v)),
        None => user.insert("idp_org", Value::Null),
    }
    // org_uuid/team_uuids are always present in the decoded user — null and
    // empty-list when the wire does not carry them, never absent keys.
    match get("org_uuid") {
        Some(v) => user.insert("org_uuid", Value::string(v)),
        None => user.insert("org_uuid", Value::Null),
    }
    let team_str = get("team_uuids").unwrap_or("");
    let team_uuids: Vec<Value> = if team_str.is_empty() {
        Vec::new()
    } else {
        team_str
            .split(',')
            .filter(|t| !t.is_empty())
            .map(Value::string)
            .collect()
    };
    user.insert("team_uuids", Value::Array(team_uuids));
    match get("idp_username") {
        Some(v) => user.insert("idp_username", Value::string(v)),
        None => user.insert("idp_username", Value::Null),
    }
    if let Some(locale) = get("locale") {
        user.insert("locale", Value::string(locale));
    }

    Value::Object(user)
}

// ── 3. verification ─────────────────────────────────────────────────────────

/// Auth failure carrying the machine-readable internal code — the code is
/// contract exactly like the message.
#[derive(Debug, Clone)]
pub struct AuthError {
    pub internal_code: String,
    pub message: String,
}

/// Verify auth in GATEWAY-RESOLVED mode (microservices). No ports needed.
/// A completely absent identity is a 401 authentication failure — the empty
/// user must never flow downstream as a confused deputy.
pub async fn verify_auth_gateway_resolved(
    headers: &Value,
    config: &Value,
) -> Result<Value, AuthError> {
    let user = deserialize_auth_user_from_headers(headers, config);
    let empty_id = user
        .as_object()
        .and_then(|o| o.get("id"))
        .and_then(|v| v.as_str())
        .map(|s| s.is_empty())
        .unwrap_or(true);
    if empty_id {
        return Err(AuthError {
            internal_code: "AUTH_USER_CONTEXT_MISSING".to_string(),
            message:
                "No user identity in the verified request — user context is required on this route"
                    .to_string(),
        });
    }
    Ok(user)
}
