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
}

/// A custom entity_op declaration — the shape the brick author writes.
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

    // non-replacing custom ops append after the standard family
    for custom in cfg.custom_ops.iter().filter(|c| c.crud_action.is_none()) {
        let mut entry = OrderedObject::new();
        entry.insert("op", Value::string(custom.op.clone()));
        entry.insert(
            "permissions",
            Value::Array(
                custom
                    .permissions
                    .iter()
                    .map(|p| Value::string(p.clone()))
                    .collect(),
            ),
        );
        entry.insert("enabled", Value::Bool(true));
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
            ("busy_key", &custom.busy_key),
        ] {
            if let Some(v) = val {
                entry.insert(key, Value::string(v.clone()));
            }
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
    if let Some(template) = resolve_display_template(&cfg.meta) {
        out.insert("display_name", Value::string(template));
    }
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
