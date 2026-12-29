//! entity_router.rs — the serving-assembly half of the entity-meta chain:
//! the Rust port of the reference `entity-router.ts` meta machinery,
//! transcribed through the python mirror (primebrick-v3-sdk-py
//! entity_router.py — byte-measured by the entity-meta surface).
//!
//! The served meta is DERIVED, never declared: actions exist because the
//! router registered their routes (permission-derived), the chrome is the
//! semantic default validated once at construction, and the collaboration
//! section is the service's audit-trail fact — never an authored copy.
//!
//! Insertion order is byte contract everywhere below: op, permissions,
//! sentinel?, enabled, then replacer/override/semantic-defaults (each
//! appending only when absent — the `setdefault` spread semantics of the
//! reference).

use primebrick_core::{OrderedObject, Value};

/// The action vocabulary — registration order of the reference
/// (entity-router.ts). `duplicate` sits between create and the bulk family.
pub const ENTITY_ACTIONS: [&str; 14] = [
    "meta",
    "list",
    "export",
    "create",
    "duplicate",
    "bulkDelete",
    "bulkRestore",
    "bulkUpdate",
    "get",
    "update",
    "delete",
    "purge",
    "restore",
    "audit",
];

/// action → served op name.
fn action_to_op(action: &str) -> &'static str {
    match action {
        "meta" => "meta",
        "list" => "list",
        "export" => "export",
        "get" => "get",
        "create" => "create.single",
        "update" => "update.single",
        "delete" => "delete.single",
        "purge" => "purge.single",
        "restore" => "restore.single",
        "audit" => "read.audit",
        "duplicate" => "duplicate.bulk",
        "bulkDelete" => "delete.bulk",
        "bulkRestore" => "restore.bulk",
        "bulkUpdate" => "update.bulk",
        _ => "unknown",
    }
}

/// The served actions array order — byte contract (entity-router.ts).
pub const STANDARD_OPS: [&str; 14] = [
    "list",
    "meta",
    "get",
    "create.single",
    "update.single",
    "delete.single",
    "purge.single",
    "restore.single",
    "read.audit",
    "export",
    "delete.bulk",
    "restore.bulk",
    "duplicate.bulk",
    "update.bulk",
];

/// Bulk actions fall back to their single-op parent permission declaration.
fn bulk_parent(action: &str) -> Option<&'static str> {
    match action {
        "bulkDelete" => Some("delete"),
        "bulkRestore" => Some("restore"),
        "bulkUpdate" => Some("update"),
        _ => None,
    }
}

pub const ACTION_COLORS: [&str; 7] = [
    "neutral",
    "primary",
    "info",
    "success",
    "warning",
    "destructive",
    "violet",
];
pub const ACTION_VARIANTS: [&str; 2] = ["default", "outline"];

fn semantic_icon_color(icon: &str) -> Option<&'static str> {
    match icon {
        "exec-start" => Some("success"),
        "exec-stop" => Some("destructive"),
        _ => None,
    }
}

/// validateActionChrome — the resolved icon/color/variant triple is validated
/// once so a divergent pair can never exist. Returns the error text (the
/// reference message verbatim) or None.
pub fn validate_action_chrome(
    icon: Option<&str>,
    color: Option<&str>,
    variant: Option<&str>,
) -> Option<String> {
    if let Some(c) = color
        && !ACTION_COLORS.contains(&c)
    {
        return Some(format!(
            "color \"{c}\" is not an ActionColor — allowed: {}",
            ACTION_COLORS.join("|")
        ));
    }
    if let Some(v) = variant
        && !ACTION_VARIANTS.contains(&v)
    {
        return Some(format!(
            "variant \"{v}\" is not an ActionVariant — allowed: {}",
            ACTION_VARIANTS.join("|")
        ));
    }
    if variant == Some("outline") && (color.is_none() || color == Some("neutral")) {
        return Some(
            "variant \"outline\" requires an explicit non-neutral \"color\" — outline has no defined look without one"
                .to_string(),
        );
    }
    if let Some(i) = icon
        && let Some(bound) = semantic_icon_color(i)
        && color.is_some()
        && color != Some(bound)
    {
        return Some(format!(
            "semantic icon \"{i}\" binds to color \"{bound}\", got \"{}\" — icon and label can never diverge",
            color.unwrap_or("")
        ));
    }
    None
}

/// resolveDisplayTemplate — authored display_name wins; otherwise the
/// display_field interpolates as `${field}`; absent both, no template.
pub fn resolve_display_template(meta: &Value) -> Option<String> {
    let obj = meta.as_object()?;
    if let Some(dn) = obj.get("display_name").and_then(Value::as_str) {
        return Some(dn.to_string());
    }
    if let Some(df) = obj.get("display_field").and_then(Value::as_str)
        && !df.is_empty()
    {
        return Some(format!("${{{df}}}"));
    }
    None
}

/// The router declaration the brick author writes — the Rust mirror of the
/// py/ts config dict, typed where the reference is dynamic-but-shaped.
/// `permissions` maps action name → declared permission list; an action
/// absent from the map is undeclared (no route); `cloneable`/`auditable` are
/// the service capability facts the assembly reads.
pub struct RouterConfig {
    pub entity_name: String,
    pub service_auditable: bool,
    pub service_clonable: bool,
    /// action → permissions; `None` values mean explicitly disabled
    /// (`false` in the reference — never a route).
    pub permissions: Vec<(String, Option<Vec<String>>)>,
    /// cfg.duplicate === false kills the duplicate plane entirely.
    pub duplicate_disabled: bool,
    /// The merged wire meta (post with_column_constraints).
    pub meta: Value,
    /// custom entity_ops declarations — empty for the measured family,
    /// carried for the surfaces that own them.
    pub custom_ops: Vec<CustomOp>,
    /// dict/relation facets — conditional spreads of the assembly.
    pub dict_facet: Option<Value>,
    pub relation_facet: Option<Value>,
    /// export behaviour declaration — column allowlist, template overrides,
    /// label/pattern resolution. Requires permissions.export + meta (the
    /// construction error fires when either is missing).
    pub export: Option<crate::entity_export::EntityExportDecl>,
}

/// A custom entity_op declaration — the shape the brick author writes.
#[derive(Clone)]
pub struct CustomOp {
    pub op: String,
    pub method: String,
    pub path: String,
    pub permissions: Vec<String>,
    pub crud_action: Option<String>,
    pub label_key: Option<String>,
    pub icon: Option<String>,
    pub color: Option<String>,
    pub variant: Option<String>,
    pub confirm_key: Option<String>,
    pub busy_key: Option<String>,
    pub irreversible: bool,
    pub result_sheet: Option<String>,
}

impl RouterConfig {
    fn declared_perms(&self, action: &str) -> Option<&Option<Vec<String>>> {
        self.permissions
            .iter()
            .find(|(a, _)| a == action)
            .map(|(_, p)| p)
    }
}

fn is_sentinel(perm: &str) -> bool {
    matches!(
        perm,
        "_public" | "_authenticated_user" | "_authenticated_admin"
    )
}

/// opPermissions — the permission derivation every route registration and
/// the actions assembly share: declared false → None (no route, ever);
/// duplicate requires the clonable service fact; undeclared bulk falls back
/// to the parent declaration. None means NEVER registered.
pub fn op_permissions(cfg: &RouterConfig, action: &str) -> Option<Vec<String>> {
    let declared = cfg.declared_perms(action);
    if let Some(None) = declared {
        return None;
    }
    if action == "duplicate" {
        if cfg.duplicate_disabled || !cfg.service_clonable {
            return None;
        }
        return match declared {
            Some(Some(perms)) => Some(perms.clone()),
            _ => Some(vec![format!("{}.duplicate.bulk", cfg.entity_name)]),
        };
    }
    if let Some(Some(perms)) = declared {
        return Some(perms.clone());
    }
    if let Some(parent) = bulk_parent(action) {
        return match cfg.declared_perms(parent) {
            Some(Some(perms)) => Some(perms.clone()),
            _ => None,
        };
    }
    None
}

fn str_of(v: Option<&Value>) -> Option<&str> {
    v.and_then(Value::as_str)
}

/// deriveActions — the served actions array. Insertion order is byte
/// contract: op, permissions, sentinel?, enabled, then replacer/override
/// keys, then semantic served defaults (setdefault — append only if absent).
pub fn derive_actions(cfg: &RouterConfig, registered: &[String]) -> Result<Value, String> {
    let empty_obj = OrderedObject::new();
    let meta_obj = cfg.meta.as_object();
    let overrides = meta_obj
        .and_then(|m| m.get("actions_overrides"))
        .and_then(Value::as_object);

    let mut out: Vec<Value> = Vec::new();
    for op in STANDARD_OPS {
        let action = ENTITY_ACTIONS
            .iter()
            .find(|a| action_to_op(a) == op)
            .copied();
        let has_route = action
            .map(|a| registered.iter().any(|r| r == a))
            .unwrap_or(false);
        let perms = action
            .map(|a| op_permissions(cfg, a).unwrap_or_default())
            .unwrap_or_default();
        let sentinel = perms.iter().find(|p| is_sentinel(p)).cloned();

        let mut entry = OrderedObject::new();
        entry.insert("op", Value::string(op));
        entry.insert(
            "permissions",
            Value::Array(
                perms
                    .iter()
                    .filter(|p| !is_sentinel(p))
                    .map(|p| Value::string(p.clone()))
                    .collect(),
            ),
        );
        if let Some(s) = sentinel {
            entry.insert("sentinel", Value::string(s));
        }
        let override_obj = overrides.and_then(|o| o.get(op)).and_then(Value::as_object);
        let override_disabled = override_obj
            .and_then(|o| o.get("enabled"))
            .and_then(Value::as_bool)
            == Some(false);
        entry.insert("enabled", Value::Bool(has_route && !override_disabled));

        // custom-op replacer — a declared entity_op replacing this crud action
        if let Some(replacer) = cfg
            .custom_ops
            .iter()
            .find(|c| c.crud_action.as_deref() == Some(op))
        {
            entry.insert(
                "endpoint",
                Value::object([
                    ("method".to_string(), Value::string(replacer.method.clone())),
                    ("path".to_string(), Value::string(replacer.path.clone())),
                ]),
            );
            for (key, val) in [
                ("label_key", &replacer.label_key),
                ("icon", &replacer.icon),
                ("color", &replacer.color),
                ("confirm_key", &replacer.confirm_key),
                ("busy_key", &replacer.busy_key),
            ] {
                if let Some(v) = val {
                    entry.insert(key, Value::string(v.clone()));
                }
            }
            if let Some(rs) = &replacer.result_sheet {
                entry.insert("result_sheet", Value::string(rs.clone()));
            }
            if !replacer.permissions.is_empty() {
                entry.insert(
                    "permissions",
                    Value::Array(
                        replacer
                            .permissions
                            .iter()
                            .filter(|p| !is_sentinel(p))
                            .map(|p| Value::string(p.clone()))
                            .collect(),
                    ),
                );
            }
            // The override's own permissions gate the op even when the
            // standard entity route was disabled — the RPC is now the
            // backing route.
            entry.insert("enabled", Value::Bool(true));
        }
        // authored actions_overrides win over everything below
        if let Some(ov) = override_obj {
            for key in [
                "label_key",
                "icon",
                "color",
                "variant",
                "confirm_key",
                "busy_key",
            ] {
                if let Some(v) = ov.get(key).and_then(Value::as_str) {
                    entry.insert(key, Value::string(v));
                }
            }
        }
        // semantic served defaults — override always wins; append if absent
        if op == "update.single" && entry.get("color").is_none() {
            entry.insert("color", Value::string("primary"));
        }
        if op == "duplicate.bulk" {
            if entry.get("color").is_none() {
                entry.insert("color", Value::string("violet"));
            }
            if entry.get("icon").is_none() {
                entry.insert("icon", Value::string("copy"));
            }
        }
        if op == "update.bulk" {
            if entry.get("color").is_none() {
                entry.insert("color", Value::string("primary"));
            }
            if entry.get("icon").is_none() {
                entry.insert("icon", Value::string("pencil"));
            }
            if entry.get("confirm_key").is_none() {
                entry.insert(
                    "confirm_key",
                    Value::string("app.common.update_entities_confirm"),
                );
            }
        }
        if op == "export" {
            if entry.get("color").is_none() {
                entry.insert("color", Value::string("primary"));
            }
            if entry.get("variant").is_none() {
                entry.insert("variant", Value::string("outline"));
            }
        }
        if let Some(chrome_err) = validate_action_chrome(
            str_of(entry.get("icon")),
            str_of(entry.get("color")),
            str_of(entry.get("variant")),
        ) {
            return Err(format!(
                "entity \"{}\" action \"{op}\": {chrome_err}",
                cfg.entity_name
            ));
        }
        out.push(Value::Object(entry));
    }

    // non-replacing custom ops append after the standard family — reference
    // key order op/permissions/[sentinel]/enabled/endpoint then conditional
    // chrome; sentinel permissions hoist to their own key, never stay in
    // the permissions array.
    for custom in cfg.custom_ops.iter().filter(|c| c.crud_action.is_none()) {
        let mut entry = OrderedObject::new();
        entry.insert("op", Value::string(custom.op.clone()));
        entry.insert(
            "permissions",
            Value::Array(
                custom
                    .permissions
                    .iter()
                    .filter(|p| !is_sentinel(p))
                    .map(|p| Value::string(p.clone()))
                    .collect(),
            ),
        );
        if let Some(sentinel) = custom.permissions.iter().find(|p| is_sentinel(p)) {
            entry.insert("sentinel", Value::string(sentinel.clone()));
        }
        let override_disabled = overrides
            .and_then(|ov| ov.get(&custom.op))
            .and_then(Value::as_object)
            .and_then(|o| o.get("enabled"))
            .and_then(|v| v.as_bool())
            == Some(false);
        entry.insert("enabled", Value::Bool(!override_disabled));
        entry.insert(
            "endpoint",
            Value::object([
                ("method".to_string(), Value::string(custom.method.clone())),
                ("path".to_string(), Value::string(custom.path.clone())),
            ]),
        );
        for (key, val) in [
            ("label_key", &custom.label_key),
            ("icon", &custom.icon),
            ("color", &custom.color),
            ("variant", &custom.variant),
            ("confirm_key", &custom.confirm_key),
        ] {
            if let Some(v) = val {
                entry.insert(key, Value::string(v.clone()));
            }
        }
        if custom.irreversible {
            entry.insert("irreversible", Value::Bool(true));
        }
        if let Some(v) = &custom.busy_key {
            entry.insert("busy_key", Value::string(v.clone()));
        }
        if let Some(v) = &custom.result_sheet {
            entry.insert("result_sheet", Value::string(v.clone()));
        }
        out.push(Value::Object(entry));
    }
    let _ = empty_obj;
    Ok(Value::Array(out))
}

/// assembleMeta — the served entity meta: the merged wire meta plus the
/// derived sections in spread order: display_name, collaboration, actions,
/// then the conditional dict/relation facets. Authored key positions are
/// preserved; derived keys append.
pub fn assemble_meta(cfg: &RouterConfig, registered: &[String]) -> Result<Value, String> {
    let meta_obj = cfg
        .meta
        .as_object()
        .ok_or_else(|| "router config meta is not an object".to_string())?;
    let mut out = meta_obj.clone();
    // wire projection — the reference merge object carries the auto-derived
    // column literal positions present-with-undefined; JSON.stringify strips
    // undefined, so the served wire meta never carries them. The rs merge
    // mirrors the object faithfully with explicit nulls (the meta-merge
    // surface's describeValue projection serves exactly those); the serving
    // assembly strips them here — null-valued entries in the five positions
    // are absent on the wire, genuine values untouched.
    if let Some(Value::Array(columns)) = out.get("columns") {
        const WIRE_ABSENT_POSITIONS: [&str; 5] = [
            "sticky",
            "audited",
            "searchable",
            "sortable",
            "options_source",
        ];
        let projected: Vec<Value> = columns
            .iter()
            .map(|col| {
                if let Value::Object(obj) = col {
                    let mut rebuilt = OrderedObject::new();
                    for (k, v) in obj.iter() {
                        if WIRE_ABSENT_POSITIONS.contains(&k) && matches!(v, Value::Null) {
                            continue;
                        }
                        rebuilt.insert(k, v.clone());
                    }
                    Value::Object(rebuilt)
                } else {
                    col.clone()
                }
            })
            .collect();
        out.insert("columns", Value::Array(projected));
    }
    // the reference spreads display_name: resolveDisplayTemplate(meta)
    // unconditionally — the key is ALWAYS served, null when neither
    // display_name nor display_field authored anything.
    let template = resolve_display_template(&cfg.meta);
    out.insert(
        "display_name",
        template.map(Value::string).unwrap_or(Value::Null),
    );
    out.insert(
        "collaboration",
        Value::object([
            ("enabled".to_string(), Value::Bool(cfg.service_auditable)),
            ("expose_editing_value".to_string(), Value::Bool(true)),
        ]),
    );
    out.insert("actions", derive_actions(cfg, registered)?);
    if let Some(dict) = &cfg.dict_facet {
        out.insert("dict", dict.clone());
    }
    if let Some(relation) = &cfg.relation_facet {
        out.insert("relation", relation.clone());
    }
    Ok(Value::Object(out))
}

/// The registered-action computation the router factory runs at
/// construction: an action is registered iff op_permissions is non-None —
/// the same computation the meta assembly consumes.
pub fn registered_actions(cfg: &RouterConfig) -> Vec<String> {
    ENTITY_ACTIONS
        .iter()
        .filter(|a| op_permissions(cfg, a).is_some())
        .map(|a| (*a).to_string())
        .collect()
}

// ─── Bracket-notation query parser ──────────────────────────────────────────
// filters[0][field]=x → { filters: [{field:"x"}] }; search_in[]=a&search_in[]=b
// → arrays; repeated flat keys → arrays. Same surface Express `qs` produces —
// positional assignment ported clause-for-clause from the reference.

fn is_index_segment(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_ascii_digit())
}

fn want_array(next: Option<&String>) -> bool {
    match next {
        Some(s) => s.is_empty() || is_index_segment(s),
        None => false,
    }
}

/// Descend into `node` (already the correctly-shaped container) consuming
/// segments[i..] — the reference `_assign_bracket_path` loop made recursive:
/// list nodes index/push positionally with null padding, object nodes key by
/// the verbatim segment. The non-numeric segment in a list position is outside
/// the measured contract (the reference raises ValueError mid-parse); index 0
/// is the survival choice, never contract.
fn bracket_descend(node: Value, segments: &[String], i: usize, value: &str) -> Value {
    let seg = &segments[i];
    let last = i == segments.len() - 1;
    match node {
        Value::Array(mut arr) => {
            let idx = if seg.is_empty() {
                arr.len()
            } else {
                seg.parse::<usize>().unwrap_or(0)
            };
            while arr.len() <= idx {
                arr.push(Value::Null);
            }
            if last {
                arr[idx] = Value::string(value);
            } else {
                let child = std::mem::replace(&mut arr[idx], Value::Null);
                let child = if matches!(child, Value::Object(_) | Value::Array(_)) {
                    child
                } else if want_array(segments.get(i + 1)) {
                    Value::Array(Vec::new())
                } else {
                    Value::object([])
                };
                arr[idx] = bracket_descend(child, segments, i + 1, value);
            }
            Value::Array(arr)
        }
        Value::Object(mut obj) => {
            if last {
                if seg.is_empty() || is_index_segment(seg) {
                    let child = obj.get(seg).cloned().unwrap_or(Value::Array(Vec::new()));
                    let mut arr = match child {
                        Value::Array(a) => a,
                        _ => Vec::new(),
                    };
                    if seg.is_empty() {
                        arr.push(Value::string(value));
                    } else {
                        let idx = seg.parse::<usize>().unwrap_or(0);
                        if idx >= arr.len() {
                            arr.push(Value::string(value));
                        } else {
                            arr[idx] = Value::string(value);
                        }
                    }
                    obj.insert(seg.clone(), Value::Array(arr));
                } else {
                    obj.insert(seg.clone(), Value::string(value));
                }
                return Value::Object(obj);
            }
            let child = obj.get(seg).cloned();
            let child = match child {
                Some(c @ (Value::Object(_) | Value::Array(_))) => c,
                _ => {
                    if want_array(segments.get(i + 1)) {
                        Value::Array(Vec::new())
                    } else {
                        Value::object([])
                    }
                }
            };
            let child = bracket_descend(child, segments, i + 1, value);
            obj.insert(seg.clone(), child);
            Value::Object(obj)
        }
        other => other,
    }
}

/// parseBracketQuery — the input is the ordered (key, value) pair list
/// (repetition is contractual: repeated keys collapse into arrays). Insertion
/// order is byte contract — the echo surfaces the parse verbatim.
pub fn parse_bracket_query(pairs: &[(String, String)]) -> Value {
    let mut root = OrderedObject::new();
    for (key, value) in pairs {
        // BRACKET_RE — base is the run before the first bracket, segments are
        // the bracket contents in order. Keys without a match never parse.
        let (base, bracket_part) = match key.find('[') {
            Some(pos) => (&key[..pos], &key[pos..]),
            None => (key.as_str(), ""),
        };
        let mut segments: Vec<String> = Vec::new();
        let mut rest = bracket_part;
        let mut valid = !base.is_empty() && !base.contains(['[', ']']);
        while valid && !rest.is_empty() {
            if let Some(close) = rest.find(']') {
                if !rest.starts_with('[') {
                    valid = false;
                    break;
                }
                let inner = &rest[1..close];
                if inner.contains(['[', ']']) {
                    valid = false;
                    break;
                }
                segments.push(inner.to_string());
                rest = &rest[close + 1..];
            } else {
                valid = false;
            }
        }
        if !valid {
            continue;
        }
        if segments.is_empty() {
            if let Some(prev) = root.get(base).cloned() {
                match prev {
                    Value::Array(mut arr) => {
                        arr.push(Value::string(value));
                        root.insert(base, Value::Array(arr));
                    }
                    other => {
                        root.insert(base, Value::Array(vec![other, Value::string(value)]));
                    }
                }
            } else {
                root.insert(base, Value::string(value));
            }
            continue;
        }
        if !matches!(
            root.get(base),
            Some(Value::Object(_)) | Some(Value::Array(_))
        ) {
            root.insert(
                base,
                if want_array(segments.first()) {
                    Value::Array(Vec::new())
                } else {
                    Value::object([])
                },
            );
        }
        if let Some(node) = root.get(base).cloned() {
            let node = bracket_descend(node, &segments, 0, value);
            root.insert(base, node);
        }
    }
    Value::Object(root)
}

// ─── Query coercion ─────────────────────────────────────────────────────────

use crate::rpc_router::{RouterError, ValidationError, ValidatorThrow};

fn validation_error(message: impl Into<String>, internal_code: &str) -> RouterError {
    RouterError::Validation(ValidationError {
        message: message.into(),
        internal_code: internal_code.to_string(),
        extra: None,
    })
}

/// requireVersion — the write guard: int >= 0, never absent, never fractional.
pub fn require_version(
    query: &std::collections::HashMap<String, String>,
) -> Result<i64, RouterError> {
    let parsed: Option<f64> = query.get("version").and_then(|raw| {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        trimmed.parse::<f64>().ok()
    });
    match parsed {
        Some(n) if n.fract() == 0.0 && n >= 0.0 => Ok(n as i64),
        _ => Err(validation_error(
            "Query param 'version' (int) is required for this write",
            "VERSION_REQUIRED",
        )),
    }
}

/// parseReasons — first-class reason keys `reasons[label_key]=verbatim` from
/// the ordered query pairs; empty values are malformed, never absent.
pub fn parse_reasons(pairs: &[(String, String)]) -> Result<Option<OrderedObject>, RouterError> {
    let mut out = OrderedObject::new();
    let mut seen = false;
    for (key, value) in pairs {
        if !key.starts_with("reasons[") || !key.ends_with(']') {
            continue;
        }
        let label = &key["reasons[".len()..key.len() - 1];
        if label.is_empty() || label.contains(['[', ']']) {
            continue;
        }
        seen = true;
        if value.is_empty() {
            return Err(validation_error(
                format!(
                    "Query param '{key}' must be a non-empty string — the reason label_key verbatim"
                ),
                "REASON_MALFORMED",
            ));
        }
        out.insert(label, Value::string(value));
    }
    Ok(if seen { Some(out) } else { None })
}

/// UUID path-param guard — the wire uuid format or nothing.
pub fn require_uuid_param(value: Option<&str>) -> Result<String, RouterError> {
    let valid = value.map(|v| {
        let hex = |c: char| c.is_ascii_hexdigit();
        let parts: Vec<&str> = v.split('-').collect();
        parts.len() == 5
            && parts[0].len() == 8
            && parts[1].len() == 4
            && parts[2].len() == 4
            && parts[3].len() == 4
            && parts[4].len() == 12
            && parts.iter().all(|p| p.chars().all(hex))
    });
    match (value, valid) {
        (Some(v), Some(true)) => Ok(v.to_string()),
        _ => Err(validation_error(
            "Request validation failed",
            "VALIDATION_ERROR",
        )),
    }
}

// ─── the entity service contract ────────────────────────────────────────────

use futures_util::future::BoxFuture;
use std::sync::Arc;

type OpResult = Result<Value, RouterError>;
/// Service closure invocation shape: positional args as they arrive in the
/// reference invocation order, the future is the service's own.
type ServiceClosure<A> = Arc<dyn Fn(A) -> BoxFuture<'static, OpResult> + Send + Sync>;

/// The native mirror of the reference duck-typed entity service. Every op is
/// optional exactly like the python attribute: capability-derived routes
/// register on permission derivation, and calling a missing op fails the
/// request — never a construction error (the reference would AttributeError
/// the same way). Capability facts (clonable/auditable) and facets are the
/// service's own, read by the meta assembly.
#[derive(Clone, Default)]
pub struct EntityService {
    pub list: Option<ServiceClosure<Value>>,
    pub get: Option<ServiceClosure<String>>,
    pub create: Option<ServiceClosure<Value>>,
    pub update: Option<ServiceClosure<(String, Value)>>,
    pub delete: Option<ServiceClosure<(String, i64, Option<Value>)>>,
    pub restore: Option<ServiceClosure<(String, i64, Option<Value>)>>,
    pub purge: Option<ServiceClosure<(String, i64)>>,
    pub duplicate: Option<ServiceClosure<Value>>,
    pub bulk_delete: Option<ServiceClosure<(Value, Option<Value>)>>,
    pub bulk_restore: Option<ServiceClosure<(Value, Option<Value>)>>,
    pub bulk_update: Option<ServiceClosure<Value>>,
    pub audit: Option<ServiceClosure<(String, i64, i64)>>,
    pub audit_actors: Option<ServiceClosure<Value>>,
    pub check_exists: Option<ServiceClosure<Value>>,
    pub stream: Option<ServiceClosure<Value>>,
    pub clonable: bool,
    pub auditable: bool,
    pub dict_facet: Option<Value>,
    pub relation_facet: Option<Value>,
}

fn missing_op(entity: &str, op: &str) -> RouterError {
    RouterError::Other(crate::http_server::PipelineError::generic(&format!(
        "entity service for {entity} does not implement {op} — the route exists by permission derivation, the method does not"
    )))
}

// ─── bulk body validators ───────────────────────────────────────────────────

fn as_version(v: Option<&Value>) -> Option<i64> {
    match v {
        Some(Value::Number(n)) if n.fract() == 0.0 && *n >= 0.0 => Some(*n as i64),
        Some(Value::BigInt(b)) => i64::try_from(b).ok().filter(|v| *v >= 0),
        _ => None,
    }
}

fn valid_uuid(s: &str) -> bool {
    let hex = |c: char| c.is_ascii_hexdigit();
    let parts: Vec<&str> = s.split('-').collect();
    parts.len() == 5
        && parts[0].len() == 8
        && parts[1].len() == 4
        && parts[2].len() == 4
        && parts[3].len() == 4
        && parts[4].len() == 12
        && parts.iter().all(|p| p.chars().all(hex))
}

/// parseBulkItems — { items: [{ uuid, version }] }, 1..100 rows, every uuid
/// wire-valid and every version a non-negative integer.
pub fn parse_bulk_items(body: &Value) -> Result<Value, ValidatorThrow> {
    let items = body.as_object().and_then(|o| o.get("items"));
    let mut parsed: Vec<Value> = Vec::new();
    let mut valid_rows = true;
    if let Some(Value::Array(rows)) = items {
        for row in rows {
            let obj = row.as_object();
            let uuid = obj
                .and_then(|o| o.get("uuid"))
                .and_then(Value::as_str)
                .map(|s| s.to_string());
            let version = as_version(obj.and_then(|o| o.get("version")));
            match (&uuid, version) {
                (Some(u), Some(v)) if valid_uuid(u) => {
                    let mut row_out = OrderedObject::new();
                    row_out.insert("uuid", Value::string(u.clone()));
                    row_out.insert("version", Value::Number(v as f64));
                    parsed.push(Value::Object(row_out));
                }
                _ => valid_rows = false,
            }
        }
    }
    let valid = valid_rows && !parsed.is_empty() && parsed.len() <= 100;
    if !valid {
        return Err(ValidatorThrow {
            message: "Body must be { items: [{ uuid, version }] } — 1..100 items".to_string(),
            issues: None,
            preformed: None,
        });
    }
    Ok(Value::Array(parsed))
}

fn throw_validation(message: impl Into<String>) -> ValidatorThrow {
    ValidatorThrow {
        message: message.into(),
        issues: None,
        preformed: None,
    }
}

/// parseBulkUpdate — bulk items plus a non-empty set object constrained to
/// the bulk-editable allowlist when meta carries columns.
pub fn parse_bulk_update(
    body: &Value,
    allowlist: Option<&std::collections::HashSet<String>>,
) -> Result<Value, ValidatorThrow> {
    let normalized_items = parse_bulk_items(body)?;
    let setobj = body.as_object().and_then(|o| o.get("set"));
    let set_keys: Vec<String> = match setobj.and_then(Value::as_object) {
        Some(o) if !o.is_empty() => o.keys().map(|k| k.to_string()).collect(),
        _ => {
            return Err(throw_validation(
                "Body must carry a non-empty { set: { col: value } } object",
            ));
        }
    };
    if let Some(allow) = allowlist {
        for k in &set_keys {
            if !allow.contains(k) {
                return Err(throw_validation(format!(
                    "set.{k} is not a bulk-editable column (audited/managed/immutable/calculated, uid or version are excluded)"
                )));
            }
        }
    }
    let mut out = OrderedObject::new();
    out.insert("items", normalized_items);
    out.insert("set", setobj.cloned().unwrap_or(Value::Null));
    Ok(Value::Object(out))
}

/// defaultDuplicateBody — { uuids: string[] }, 1..100 wire-valid uuids.
pub fn default_duplicate_body(body: &Value) -> Result<Value, ValidatorThrow> {
    let uuids = body.as_object().and_then(|o| o.get("uuids"));
    let valid = match uuids {
        Some(Value::Array(items)) => {
            !items.is_empty()
                && items.len() <= 100
                && items
                    .iter()
                    .all(|u| u.as_str().map(valid_uuid).unwrap_or(false))
        }
        _ => false,
    };
    if !valid {
        return Err(throw_validation(
            "Body must be { uuids: string[] } — 1..100 uuids",
        ));
    }
    let mut out = OrderedObject::new();
    out.insert("uuids", uuids.cloned().unwrap_or(Value::Array(vec![])));
    Ok(Value::Object(out))
}

// ─── check-exists machinery ─────────────────────────────────────────────────

/// deriveCheckExistsGroups — unique-group key sets from the meta columns.
pub fn derive_check_exists_groups(meta: &Value) -> Vec<std::collections::BTreeSet<String>> {
    let mut groups: Vec<(String, std::collections::BTreeSet<String>)> = Vec::new();
    if let Some(Value::Array(cols)) = meta.as_object().and_then(|o| o.get("columns")) {
        for col in cols {
            let key = col
                .as_object()
                .and_then(|c| c.get("key"))
                .and_then(Value::as_str);
            if let Some(Value::Array(uniques)) = col.as_object().and_then(|c| c.get("uniques")) {
                for u in uniques {
                    if let (Some(g), Some(k)) = (u.as_str(), key) {
                        if let Some((_, set)) = groups.iter_mut().find(|(name, _)| name == g) {
                            set.insert(k.to_string());
                        } else {
                            let mut set = std::collections::BTreeSet::new();
                            set.insert(k.to_string());
                            groups.push((g.to_string(), set));
                        }
                    }
                }
            }
        }
    }
    groups.into_iter().map(|(_, set)| set).collect()
}

/// python truthiness over the closed Value model — `not exists` in the
/// reference inverts the service boolean; every non-empty/nonzero value is
/// truthy exactly like python.
fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => *n != 0.0,
        // in-range zero is exactly zero; out-of-range is nonzero by
        // construction — the try_from idiom already used in this file.
        Value::BigInt(b) => i64::try_from(b).ok() != Some(0),
        Value::Str(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
        _ => true,
    }
}

/// validateCheckExistsFilters — the availability-probe contract: a nonempty
/// filters array of {field, op, value} rows; the uid column admitted only as
/// the self-exclusion of an update surface (operator !=, at most one); every
/// member filter exact-match only; the member field set must equal one
/// unique group of the served meta exactly. Byte-exact denial messages.
pub fn validate_check_exists_filters(
    meta: &Value,
    filters: Option<&Value>,
) -> Result<Value, RouterError> {
    let rows = match filters {
        Some(Value::Array(rows)) if !rows.is_empty() => rows,
        _ => {
            return Err(RouterError::Validation(ValidationError {
                message: "check-exists requires filters[i][field]/[op]/[value] — the equality set must match a unique group".to_string(),
                internal_code: "VALIDATION_ERROR".to_string(),
                extra: None,
            }));
        }
    };
    let uid = meta
        .as_object()
        .and_then(|m| m.get("uid"))
        .and_then(Value::as_str)
        .unwrap_or("uuid")
        .to_string();
    let validation = |message: String| {
        RouterError::Validation(ValidationError {
            message,
            internal_code: "VALIDATION_ERROR".to_string(),
            extra: None,
        })
    };
    let mut members: Vec<String> = Vec::new();
    let mut out_rows: Vec<Value> = Vec::new();
    let mut uid_exclusions = 0;
    for raw in rows {
        let obj = raw.as_object();
        let field = obj.and_then(|o| o.get("field")).and_then(Value::as_str);
        let field = match field {
            Some(f) => f.to_string(),
            None => {
                return Err(validation(
                    "check-exists filters must be { field, op, value } objects".to_string(),
                ));
            }
        };
        let op = match obj.and_then(|o| o.get("op")).and_then(Value::as_str) {
            Some(o) if !o.is_empty() => o.to_string(),
            _ => "=".to_string(),
        };
        let value = obj
            .and_then(|o| o.get("value"))
            .cloned()
            .unwrap_or(Value::Null);
        if field == uid {
            if op != "!=" {
                return Err(validation(format!(
                    "check-exists: the uid filter \"{uid}\" is the self-exclusion of an update surface — operator must be \"!=\", never \"{op}\""
                )));
            }
            uid_exclusions += 1;
            if uid_exclusions > 1 {
                return Err(validation(
                    "check-exists: at most one uid self-exclusion filter is allowed".to_string(),
                ));
            }
            let mut row = OrderedObject::new();
            row.insert("field", Value::string(field));
            row.insert("op", Value::string(op));
            row.insert("value", value);
            out_rows.push(Value::Object(row));
            continue;
        }
        if op != "=" {
            return Err(validation(format!(
                "check-exists: member filter \"{field}\" uses \"{op}\" — an availability probe is exact-match only (\"=\")"
            )));
        }
        members.push(field.clone());
        let mut row = OrderedObject::new();
        row.insert("field", Value::string(field));
        row.insert("op", Value::string(op));
        row.insert("value", value);
        out_rows.push(Value::Object(row));
    }
    let field_set: std::collections::BTreeSet<String> = members.iter().cloned().collect();
    if field_set.len() != members.len() {
        return Err(validation(
            "check-exists: duplicate member filters — each group column appears exactly once"
                .to_string(),
        ));
    }
    let groups = derive_check_exists_groups(meta);
    for participants in &groups {
        if *participants == field_set {
            return Ok(Value::Array(out_rows));
        }
    }
    let known: Vec<String> = groups
        .iter()
        .map(|g| format!("{{{}}}", g.iter().cloned().collect::<Vec<_>>().join(", ")))
        .collect();
    let suffix = if known.is_empty() {
        " — this entity serves no uniques groups".to_string()
    } else {
        format!(" — one of {} is required", known.join(", "))
    };
    let sorted: Vec<String> = field_set.iter().cloned().collect();
    Err(validation(format!(
        "check-exists: the equality field set {{{}}} matches no unique group{suffix}",
        sorted.join(", ")
    )))
}

// ─── the factory ────────────────────────────────────────────────────────────

use crate::rpc_router::{RpcContext, RpcRoute, make_rpc_router_with_deps};

fn handler_fn(
    f: impl Fn(RpcContext) -> BoxFuture<'static, OpResult> + Send + Sync + 'static,
) -> crate::rpc_router::RpcHandlerFn {
    Arc::new(f)
}

fn param_lookup(ctx: &RpcContext, name: &str) -> Option<String> {
    ctx.params
        .iter()
        .find(|(n, _)| n == name)
        .and_then(|(_, v)| v.clone())
}

/// The schema validators the declaration may carry — custom parses run BEFORE
/// the envelope/shape guards exactly like the reference; None means the raw
/// body passes through.
#[derive(Clone, Default)]
pub struct EntitySchemas {
    pub list_query: Option<crate::rpc_router::BodyValidatorFn>,
    pub export_query: Option<crate::rpc_router::BodyValidatorFn>,
    pub create_body: Option<crate::rpc_router::BodyValidatorFn>,
    pub update_body: Option<crate::rpc_router::BodyValidatorFn>,
}

/// makeEntityRouter — builds the CRUD routes whose registration is
/// permission-derived, composed onto the real rpc router. Construction-time
/// fail-fast on invalid declarations — a misconfigured entity router never
/// exists at runtime.
pub fn make_entity_router(
    cfg: &RouterConfig,
    service: EntityService,
    schemas: EntitySchemas,
) -> Result<crate::http_server::RouteHandler, crate::rpc_router::ConstructionError> {
    let entity_name = cfg.entity_name.clone();
    let base = format!("/api/v1/entities/{entity_name}");

    let perms_present =
        |action: &str| -> bool { matches!(cfg.declared_perms(action), Some(Some(_))) };
    let construction_error = |message: String| crate::rpc_router::ConstructionError {
        type_name: "Error".to_string(),
        message,
    };

    // export requires meta — the columns derive from it.
    if perms_present("export") && !cfg.meta.as_object().is_some_and(|o| !o.is_empty()) {
        return Err(construction_error(format!(
            "entity-router[{entity_name}]: permissions.export requires \"meta\" — export columns derive from it"
        )));
    }
    // authored chrome validated once at construction — overrides and customs.
    if let Some(ov) = cfg
        .meta
        .as_object()
        .and_then(|m| m.get("actions_overrides"))
        .and_then(Value::as_object)
    {
        for (op, o) in ov.iter() {
            let obj = o.as_object();
            if let Some(err) = validate_action_chrome(
                obj.and_then(|x| x.get("icon")).and_then(Value::as_str),
                obj.and_then(|x| x.get("color")).and_then(Value::as_str),
                obj.and_then(|x| x.get("variant")).and_then(Value::as_str),
            ) {
                return Err(construction_error(format!(
                    "entity-router[{entity_name}] actions_overrides[\"{op}\"]: {err}"
                )));
            }
        }
    }
    for c in &cfg.custom_ops {
        if let Some(err) =
            validate_action_chrome(c.icon.as_deref(), c.color.as_deref(), c.variant.as_deref())
        {
            return Err(construction_error(format!(
                "entity-router[{entity_name}] custom_op \"{}\": {err}",
                c.op
            )));
        }
    }
    // duplicate requires the clonable service fact.
    let duplicate_configured = perms_present("duplicate");
    if !service.clonable && duplicate_configured {
        return Err(construction_error(format!(
            "entity-router[{entity_name}]: duplicate configured but the service is not clonable — add the Clonable mixin to the entity class (or remove the duplicate config)"
        )));
    }

    let service = Arc::new(service);
    let mut registered: Vec<String> = Vec::new();
    let mut routes: Vec<RpcRoute> = Vec::new();

    // push — permission-derived registration. None means never a route.
    macro_rules! push {
        ($action:expr, $method:expr, $path:expr, $handler:expr) => {{
            if let Some(perms) = op_permissions(cfg, $action) {
                registered.push($action.to_string());
                let route = RpcRoute::new($method, $path, handler_fn($handler))
                    .and_then(|r| r.auth("user"))
                    .map_err(|e| construction_error(e.message))?
                    .permissions(perms);
                routes.push(route);
            }
        }};
    }
    macro_rules! push_with_body {
        ($action:expr, $method:expr, $path:expr, $handler:expr, $validator:expr) => {{
            if let Some(perms) = op_permissions(cfg, $action) {
                registered.push($action.to_string());
                let route = RpcRoute::new($method, $path, handler_fn($handler))
                    .and_then(|r| r.auth("user"))
                    .map_err(|e| construction_error(e.message))?
                    .permissions(perms)
                    .body($validator);
                routes.push(route);
            }
        }};
    }

    // meta — the serving assembly derives from the ACTUAL registrations. The
    // registered set is finalized after every push below, before the router
    // composes: the share indirection lets the handler observe the final set
    // at request time, never a construction-time snapshot.
    let registered_share = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    if cfg.meta.as_object().is_some() {
        let assembly_cfg = RouterConfig {
            entity_name: cfg.entity_name.clone(),
            service_auditable: service.auditable,
            service_clonable: service.clonable,
            permissions: cfg.permissions.clone(),
            duplicate_disabled: cfg.duplicate_disabled,
            meta: cfg.meta.clone(),
            custom_ops: clone_custom_ops(cfg),
            dict_facet: service.dict_facet.clone(),
            relation_facet: service.relation_facet.clone(),
            export: cfg.export.clone(),
        };
        let rs = registered_share.clone();
        let ac = std::sync::Arc::new(assembly_cfg);
        push!("meta", "GET", &format!("{base}/meta"), move |_ctx| {
            let ac = ac.clone();
            let rs = rs.clone();
            Box::pin(async move {
                let registered = rs.lock().expect("registered share").clone();
                assemble_meta(&ac, &registered)
                    .map_err(|e| RouterError::Other(crate::http_server::PipelineError::generic(&e)))
            }) as BoxFuture<'static, OpResult>
        });
    }

    // list — bracket-notation query parse, echo-verbatim.
    {
        let svc = service.clone();
        let entity = entity_name.clone();
        let list_query_schema = schemas.list_query.clone();
        push!("list", "GET", &format!("{base}/list"), move |ctx| {
            let svc = svc.clone();
            let entity = entity.clone();
            let list_query_schema = list_query_schema.clone();
            Box::pin(async move {
                let parsed = parse_bracket_query(&ctx.query_pairs);
                let q = match &list_query_schema {
                    Some(v) => v(parsed).map_err(|t| {
                        RouterError::Validation(crate::rpc_router::to_validation_error(t))
                    })?,
                    None => parsed,
                };
                match &svc.list {
                    Some(op) => op(q).await,
                    None => Err(missing_op(&entity, "list")),
                }
            }) as BoxFuture<'static, OpResult>
        });
    }

    // export — the binary download surface. The handler validates file_type
    // (400), filters secured columns per the fieldsecurity leaf (the piece
    // 8.5 export guard), streams rows through the service, and composes the
    // file through the entity_export pipeline — depositing raw bytes into the
    // response channel, never the JSON envelope.
    {
        let svc = service.clone();
        let entity = entity_name.clone();
        let meta_for_export = cfg.meta.clone();
        let export_decl = cfg.export.clone();
        push!("export", "GET", &format!("{base}/export"), move |ctx| {
            let svc = svc.clone();
            let entity = entity.clone();
            let meta_for_export = meta_for_export.clone();
            let export_decl = export_decl.clone();
            Box::pin(async move {
                let parsed = parse_bracket_query(&ctx.query_pairs);
                let file_type = parsed
                    .as_object()
                    .and_then(|o| o.get("file_type"))
                    .and_then(Value::as_str);
                if !matches!(file_type, Some("csv") | Some("xlsx") | Some("html")) {
                    return Err(RouterError::Validation(ValidationError {
                        message: "Query param 'file_type' must be csv|xlsx|html".to_string(),
                        internal_code: "VALIDATION_ERROR".to_string(),
                        extra: None,
                    }));
                }

                // piece 8.5 export guard: secured columns the caller is not
                // granted for are absent ENTIRELY — never a header, never a
                // cell. The leaf is fieldsecurity.{entity}.{col}.export —
                // DATA ACCESS in the export channel, orthogonal to .read.
                let raw_perms: Vec<String> = ctx
                    .user
                    .as_ref()
                    .and_then(|u| u.as_object())
                    .and_then(|o| o.get("permissions"))
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(|v| v.as_str().map(|s| s.to_string()))
                            .filter(|pp| pp != "*")
                            .collect()
                    })
                    .unwrap_or_default();
                let filtered_meta = match meta_for_export.as_object() {
                    Some(meta_obj) => {
                        let mut m = meta_obj.clone();
                        if let Some(cols) = m.get("columns").and_then(Value::as_array) {
                            let filtered: Vec<Value> = cols
                                .iter()
                                .filter(|c| {
                                    let secured = c
                                        .as_object()
                                        .and_then(|o| o.get("secured"))
                                        .and_then(Value::as_bool)
                                        .unwrap_or(false);
                                    if !secured {
                                        return true;
                                    }
                                    let key = c
                                        .as_object()
                                        .and_then(|o| o.get("key"))
                                        .and_then(Value::as_str)
                                        .unwrap_or("");
                                    crate::rbac::is_permission_granted(
                                        &raw_perms,
                                        &format!("fieldsecurity.{entity}.{key}.export"),
                                    )
                                })
                                .cloned()
                                .collect();
                            m.insert("columns", Value::Array(filtered));
                        }
                        Value::Object(m)
                    }
                    None => meta_for_export.clone(),
                };

                // rows through the service stream — the same filter contract
                // as list. The native mirror collapses the async iterable to
                // the array result; the engine iterates in order.
                let stream_value = match &svc.stream {
                    Some(op) => op(parsed.clone()).await?,
                    None => return Err(missing_op(&entity, "export-stream")),
                };
                let rows: Vec<Value> = stream_value
                    .as_array()
                    .map(<[Value]>::to_vec)
                    .unwrap_or_default();

                let decl = export_decl.clone().unwrap_or_default();
                match crate::entity_export::run_entity_export(
                    &entity,
                    &filtered_meta,
                    &decl,
                    &ctx.query_pairs,
                    &rows,
                ) {
                    Ok(outcome) => {
                        let raw = crate::rpc_router::RawResponse {
                            status: 200,
                            headers: vec![
                                ("content-type".to_string(), outcome.content_type.to_string()),
                                (
                                    "content-disposition".to_string(),
                                    format!("attachment; filename=\"{}\"", outcome.filename),
                                ),
                            ],
                            body: outcome.bytes,
                        };
                        *ctx.raw_response.lock().expect("raw response lock") = Some(raw);
                        Ok(Value::Null)
                    }
                    Err(message) => Err(RouterError::Other(
                        crate::http_server::PipelineError::generic(&message),
                    )),
                }
            }) as BoxFuture<'static, OpResult>
        });
    }

    // audit — capability-gated read of the audit trail.
    {
        let svc = service.clone();
        let entity = entity_name.clone();
        push!("audit", "GET", &format!("{base}/:uuid/audit"), move |ctx| {
            let svc = svc.clone();
            let entity = entity.clone();
            Box::pin(async move {
                let uuid = require_uuid_param(param_lookup(&ctx, "uuid").as_deref())?;
                let parsed = parse_bracket_query(&ctx.query_pairs);
                let num = |key: &str| -> Option<f64> {
                    parsed
                        .as_object()
                        .and_then(|o| o.get(key))
                        .and_then(Value::as_str)
                        .and_then(|s| s.parse::<f64>().ok())
                };
                let page = num("page")
                    .map(|p| p as i64)
                    .filter(|p| *p >= 1)
                    .unwrap_or(1);
                // reference: min(50, max(1, int(raw) if raw else 50)) — falsy
                // zero/absent is the 50 default, but a negative value is
                // truthy and clamps to 1, never to the default.
                let limit = match num("limit") {
                    Some(raw) if raw != 0.0 => (raw as i64).clamp(1, 50),
                    _ => 50,
                };
                match &svc.audit {
                    Some(op) => op((uuid, page, limit)).await,
                    None => Err(missing_op(&entity, "audit")),
                }
            }) as BoxFuture<'static, OpResult>
        });
    }

    // get — single by uuid.
    {
        let svc = service.clone();
        let entity = entity_name.clone();
        // audit-actors — capability-derived registration (the service exposes it
        // only when audit columns exist), gated on the list permission raw —
        // never the op_permissions derivation. MUST precede /:uuid.
        let list_perms_raw = match cfg.declared_perms("list") {
            Some(Some(perms)) if !perms.is_empty() => Some(perms.clone()),
            _ => None,
        };
        if let Some(perms) = list_perms_raw.clone()
            && service.audit_actors.is_some()
        {
            registered.push("audit_actors".to_string());
            let svc = service.clone();
            let handler = move |ctx: RpcContext| {
                let svc = svc.clone();
                Box::pin(async move {
                    let parsed = parse_bracket_query(&ctx.query_pairs);
                    let num = |key: &str| -> Option<f64> {
                        parsed
                            .as_object()
                            .and_then(|o| o.get(key))
                            .and_then(Value::as_str)
                            .and_then(|s| s.parse::<f64>().ok())
                    };
                    let mut q = OrderedObject::new();
                    let page = num("page").map(|p| (p as i64).max(1)).unwrap_or(1);
                    q.insert("page", Value::Number(page as f64));
                    // reference: `if size_raw` — truthy nonzero only, then int().
                    if let Some(size) = num("page_size")
                        && size != 0.0
                    {
                        q.insert("page_size", Value::Number((size as i64) as f64));
                    }
                    if let Some(search) = parsed
                        .as_object()
                        .and_then(|o| o.get("search"))
                        .and_then(Value::as_str)
                    {
                        q.insert("search", Value::string(search));
                    }
                    match &svc.audit_actors {
                        Some(op) => {
                            let result = op(Value::Object(q)).await?;
                            if result.is_null() {
                                let mut def = OrderedObject::new();
                                def.insert("items", Value::Array(vec![]));
                                def.insert("page", Value::Number(1.0));
                                def.insert("page_size", Value::Number(100.0));
                                def.insert("total", Value::Number(0.0));
                                Ok(Value::Object(def))
                            } else {
                                Ok(result)
                            }
                        }
                        None => Err(RouterError::Validation(ValidationError {
                            message: "Request validation failed".to_string(),
                            internal_code: "VALIDATION_ERROR".to_string(),
                            extra: None,
                        })),
                    }
                }) as BoxFuture<'static, OpResult>
            };
            let route = RpcRoute::new("GET", &format!("{base}/audit-actors"), handler_fn(handler))
                .and_then(|r| r.auth("user"))
                .map_err(|e| construction_error(e.message))?
                .permissions(perms);
            routes.push(route);
        }

        // check-exists — derived unique-probe: registers iff the service
        // implements it AND served meta carries at least one uniques group.
        // Gated on list, literal before /:uuid.
        if let Some(perms) = list_perms_raw.clone()
            && cfg.meta.as_object().is_some()
            && service.check_exists.is_some()
            && !derive_check_exists_groups(&cfg.meta).is_empty()
        {
            registered.push("check_exists".to_string());
            let svc = service.clone();
            let meta_for_validation = cfg.meta.clone();
            let handler = move |ctx: RpcContext| {
                let svc = svc.clone();
                let meta = meta_for_validation.clone();
                Box::pin(async move {
                    let parsed = parse_bracket_query(&ctx.query_pairs);
                    let filters_raw = parsed.as_object().and_then(|o| o.get("filters"));
                    let filters = validate_check_exists_filters(&meta, filters_raw)?;
                    match &svc.check_exists {
                        Some(op) => {
                            let exists = op(filters).await?;
                            let mut out = OrderedObject::new();
                            out.insert("available", Value::Bool(!truthy(&exists)));
                            Ok(Value::Object(out))
                        }
                        None => Err(RouterError::Validation(ValidationError {
                            message: "Request validation failed".to_string(),
                            internal_code: "VALIDATION_ERROR".to_string(),
                            extra: None,
                        })),
                    }
                }) as BoxFuture<'static, OpResult>
            };
            let route = RpcRoute::new("GET", &format!("{base}/check-exists"), handler_fn(handler))
                .and_then(|r| r.auth("user"))
                .map_err(|e| construction_error(e.message))?
                .permissions(perms);
            routes.push(route);
        }

        push!("get", "GET", &format!("{base}/:uuid"), move |ctx| {
            let svc = svc.clone();
            let entity = entity.clone();
            Box::pin(async move {
                let uuid = require_uuid_param(param_lookup(&ctx, "uuid").as_deref())?;
                match &svc.get {
                    Some(op) => op(uuid).await,
                    None => Err(missing_op(&entity, "get")),
                }
            }) as BoxFuture<'static, OpResult>
        });
    }

    // create — 201 with the created body verbatim, never the success envelope.
    // The validation composition mirrors entity-router.js:743-770/875-900
    // exactly: a hand schema wins shape, the meta-derived validator is the
    // fallback when no schema is declared, and meta-derived invariants run
    // on the RAW wire entity even when a schema exists — the entity contract
    // can never be bypassed by declaring one.
    let meta_for_validation = cfg.meta.clone();
    let envelope_validator = |schema: Option<crate::rpc_router::BodyValidatorFn>,
                              partial: bool|
     -> crate::rpc_router::BodyValidatorFn {
        let meta = meta_for_validation.clone();
        let has_meta = meta.as_object().and_then(|m| m.get("columns")).is_some();
        let meta_fallback = meta.clone();
        Arc::new(move |raw: Value| {
            let validated = match &schema {
                Some(v) => v(raw.clone())?,
                None if has_meta => {
                    match crate::entity_field_validator::validate_write_body(
                        &meta_fallback,
                        &raw,
                        partial,
                    ) {
                        Ok(v) => v,
                        Err(ve) => {
                            return Err(ValidatorThrow {
                                message: ve.message.clone(),
                                issues: None,
                                preformed: Some(Box::new(ve)),
                            });
                        }
                    }
                }
                None => raw.clone(),
            };
            let has_entity = validated
                .as_object()
                .map(|o| o.get("entity").is_some())
                .unwrap_or(false);
            if !has_entity {
                return Err(ValidatorThrow::plain(
                    "Body must be the { entity } envelope".to_string(),
                ));
            }
            if schema.is_some() && has_meta {
                let raw_entity = raw.as_object().and_then(|o| o.get("entity"));
                if let Some(entity_obj) = raw_entity.and_then(Value::as_object)
                    && let Err(ve) = crate::entity_field_validator::assert_derived_entity_fields(
                        &meta, entity_obj, partial,
                    )
                {
                    return Err(ValidatorThrow {
                        message: ve.message.clone(),
                        issues: None,
                        preformed: Some(Box::new(ve)),
                    });
                }
            }
            Ok(validated)
        })
    };

    {
        let svc = service.clone();
        let entity = entity_name.clone();
        push_with_body!(
            "create",
            "POST",
            &base,
            move |ctx| {
                let svc = svc.clone();
                let entity = entity.clone();
                Box::pin(async move {
                    let body_entity = ctx
                        .body
                        .as_object()
                        .and_then(|o| o.get("entity"))
                        .cloned()
                        .unwrap_or(Value::Null);
                    match &svc.create {
                        Some(op) => {
                            let created = op(body_entity).await?;
                            // the reference writes res directly: 201 + the created
                            // json — the control-response shape is the byte-exact
                            // wire mirror, never the success envelope.
                            Ok(Value::object([
                                ("_control".to_string(), Value::string("response")),
                                ("status".to_string(), Value::Number(201.0)),
                                ("body".to_string(), created),
                            ]))
                        }
                        None => Err(missing_op(&entity, "create")),
                    }
                }) as BoxFuture<'static, OpResult>
            },
            envelope_validator(schemas.create_body.clone(), false)
        );
    }

    // update — envelope-validated entity replacement.
    {
        let svc = service.clone();
        let entity = entity_name.clone();
        push_with_body!(
            "update",
            "PUT",
            &format!("{base}/:uuid"),
            move |ctx| {
                let svc = svc.clone();
                let entity = entity.clone();
                Box::pin(async move {
                    let uuid = require_uuid_param(param_lookup(&ctx, "uuid").as_deref())?;
                    let body_entity = ctx
                        .body
                        .as_object()
                        .and_then(|o| o.get("entity"))
                        .cloned()
                        .unwrap_or(Value::Null);
                    match &svc.update {
                        Some(op) => op((uuid, body_entity)).await,
                        None => Err(missing_op(&entity, "update")),
                    }
                }) as BoxFuture<'static, OpResult>
            },
            envelope_validator(schemas.update_body.clone(), true)
        );
    }

    // delete — version-guarded with first-class reasons.
    {
        let svc = service.clone();
        let entity = entity_name.clone();
        push!("delete", "DELETE", &format!("{base}/:uuid"), move |ctx| {
            let svc = svc.clone();
            let entity = entity.clone();
            Box::pin(async move {
                let uuid = require_uuid_param(param_lookup(&ctx, "uuid").as_deref())?;
                let version = require_version(&ctx.query)?;
                let reasons = parse_reasons(&ctx.query_pairs)?.map(Value::Object);
                match &svc.delete {
                    Some(op) => op((uuid, version, reasons)).await,
                    None => Err(missing_op(&entity, "delete")),
                }
            }) as BoxFuture<'static, OpResult>
        });
    }

    // restore — same guard shape as delete.
    {
        let svc = service.clone();
        let entity = entity_name.clone();
        push!(
            "restore",
            "POST",
            &format!("{base}/:uuid/restore"),
            move |ctx| {
                let svc = svc.clone();
                let entity = entity.clone();
                Box::pin(async move {
                    let uuid = require_uuid_param(param_lookup(&ctx, "uuid").as_deref())?;
                    let version = require_version(&ctx.query)?;
                    let reasons = parse_reasons(&ctx.query_pairs)?.map(Value::Object);
                    match &svc.restore {
                        Some(op) => op((uuid, version, reasons)).await,
                        None => Err(missing_op(&entity, "restore")),
                    }
                }) as BoxFuture<'static, OpResult>
            }
        );
    }

    // purge — the hard delete, version-guarded, never reasoned.
    {
        let svc = service.clone();
        let entity = entity_name.clone();
        push!(
            "purge",
            "DELETE",
            &format!("{base}/:uuid/purge"),
            move |ctx| {
                let svc = svc.clone();
                let entity = entity.clone();
                Box::pin(async move {
                    let uuid = require_uuid_param(param_lookup(&ctx, "uuid").as_deref())?;
                    let version = require_version(&ctx.query)?;
                    match &svc.purge {
                        Some(op) => op((uuid, version)).await,
                        None => Err(missing_op(&entity, "purge")),
                    }
                }) as BoxFuture<'static, OpResult>
            }
        );
    }

    // duplicate/bulk planes — registered by permission derivation exactly like
    // the reference; the deep validation is ported, the echo fixture never
    // exercises it here.
    {
        let svc = service.clone();
        let entity = entity_name.clone();
        push_with_body!(
            "duplicate",
            "POST",
            &format!("{base}/duplicate"),
            move |ctx| {
                let svc = svc.clone();
                let entity = entity.clone();
                Box::pin(async move {
                    let uuids = ctx
                        .body
                        .as_object()
                        .and_then(|o| o.get("uuids"))
                        .cloned()
                        .unwrap_or(Value::Null);
                    match &svc.duplicate {
                        Some(op) => op(uuids).await,
                        None => Err(missing_op(&entity, "duplicate")),
                    }
                }) as BoxFuture<'static, OpResult>
            },
            Arc::new(|raw: Value| default_duplicate_body(&raw))
                as crate::rpc_router::BodyValidatorFn
        );
    }
    {
        let svc = service.clone();
        let entity = entity_name.clone();
        push_with_body!(
            "bulkDelete",
            "POST",
            &format!("{base}/bulk-delete"),
            move |ctx| {
                let svc = svc.clone();
                let entity = entity.clone();
                Box::pin(async move {
                    let reasons = parse_reasons(&ctx.query_pairs)?.map(Value::Object);
                    match &svc.bulk_delete {
                        Some(op) => op((ctx.body.clone(), reasons)).await,
                        None => Err(missing_op(&entity, "bulk_delete")),
                    }
                }) as BoxFuture<'static, OpResult>
            },
            Arc::new(|raw: Value| parse_bulk_items(&raw)) as crate::rpc_router::BodyValidatorFn
        );
    }
    {
        let svc = service.clone();
        let entity = entity_name.clone();
        push_with_body!(
            "bulkRestore",
            "POST",
            &format!("{base}/bulk-restore"),
            move |ctx| {
                let svc = svc.clone();
                let entity = entity.clone();
                Box::pin(async move {
                    let reasons = parse_reasons(&ctx.query_pairs)?.map(Value::Object);
                    match &svc.bulk_restore {
                        Some(op) => op((ctx.body.clone(), reasons)).await,
                        None => Err(missing_op(&entity, "bulk_restore")),
                    }
                }) as BoxFuture<'static, OpResult>
            },
            Arc::new(|raw: Value| parse_bulk_items(&raw)) as crate::rpc_router::BodyValidatorFn
        );
    }
    {
        let svc = service.clone();
        let entity = entity_name.clone();
        let allowlist: Option<std::collections::HashSet<String>> = cfg
            .meta
            .as_object()
            .and_then(|m| m.get("columns"))
            .and_then(|c| match c {
                Value::Array(cols) => Some(cols),
                _ => None,
            })
            .map(|cols| {
                let uid = cfg
                    .meta
                    .as_object()
                    .and_then(|m| m.get("uid"))
                    .and_then(Value::as_str)
                    .unwrap_or("uuid");
                cols.iter()
                    .filter_map(|c| {
                        let obj = c.as_object()?;
                        let key = obj.get("key").and_then(Value::as_str)?;
                        let excluded = obj.get("audited").and_then(Value::as_bool) == Some(true)
                            || obj.get("managed").and_then(Value::as_bool) == Some(true)
                            || obj.get("immutable").and_then(Value::as_bool) == Some(true)
                            || obj.get("kind").is_some_and(|k| !matches!(k, Value::Null))
                            || key == uid
                            || key == "version";
                        if excluded {
                            None
                        } else {
                            Some(key.to_string())
                        }
                    })
                    .collect()
            });
        push_with_body!(
            "bulkUpdate",
            "POST",
            &format!("{base}/bulk-update"),
            move |ctx| {
                let svc = svc.clone();
                let entity = entity.clone();
                Box::pin(async move {
                    let items = ctx
                        .body
                        .as_object()
                        .and_then(|o| o.get("items"))
                        .cloned()
                        .unwrap_or(Value::Array(vec![]));
                    let setobj = ctx
                        .body
                        .as_object()
                        .and_then(|o| o.get("set"))
                        .cloned()
                        .unwrap_or(Value::object([]));
                    let merged = if let (Value::Array(rows), Value::Object(set)) = (&items, &setobj)
                    {
                        Value::Array(
                            rows.iter()
                                .map(|row| {
                                    if let Value::Object(r) = row {
                                        let mut m = r.clone();
                                        for (k, v) in set.iter() {
                                            m.insert(k, v.clone());
                                        }
                                        Value::Object(m)
                                    } else {
                                        row.clone()
                                    }
                                })
                                .collect(),
                        )
                    } else {
                        items
                    };
                    match &svc.bulk_update {
                        Some(op) => op(merged).await,
                        None => Err(missing_op(&entity, "bulk_update")),
                    }
                }) as BoxFuture<'static, OpResult>
            },
            {
                let meta_bulk = cfg.meta.clone();
                let has_meta_bulk = meta_bulk
                    .as_object()
                    .and_then(|m| m.get("columns"))
                    .is_some();
                Arc::new(move |raw: Value| {
                    let validated = parse_bulk_update(&raw, allowlist.as_ref())?;
                    if has_meta_bulk {
                        let set = validated
                            .as_object()
                            .and_then(|o| o.get("set"))
                            .and_then(Value::as_object);
                        if let Some(set_obj) = set
                            && let Err(ve) =
                                crate::entity_field_validator::assert_derived_entity_fields(
                                    &meta_bulk, set_obj, true,
                                )
                        {
                            return Err(ValidatorThrow {
                                message: ve.message.clone(),
                                issues: None,
                                preformed: Some(Box::new(ve)),
                            });
                        }
                    }
                    Ok(validated)
                }) as crate::rpc_router::BodyValidatorFn
            } as crate::rpc_router::BodyValidatorFn
        );
    }

    // finalize the meta registration snapshot before composing — every push
    // above has already run; no request can arrive before the router exists.
    *registered_share.lock().expect("registered share") = registered.clone();

    make_rpc_router_with_deps(routes, None).map_err(|e| construction_error(e.message))
}

fn clone_custom_ops(cfg: &RouterConfig) -> Vec<CustomOp> {
    cfg.custom_ops.clone()
}
