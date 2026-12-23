//! nav_derivation — the facade wire: the SAME entity declarations that build
//! the routes also derive the module's navigation leaves, so an entity can
//! never be served-but-invisible again.
//!
//! Rust mirror of `@primebrick/sdk` `http/derive-entity-nav.ts` (299 lines),
//! consuming the snake_case wire-shaped documents natively — the same honest
//! reading the python mirror performs (the camelCase mapping exists only in
//! the TS executor, never in the derivation).
//!
//! Fidelity rules that are contract, not style:
//! - object key insertion order mirrors the TS object-literal order
//!   byte-for-byte (the conformance comparison is key-order sensitive)
//! - error messages are byte-exact the reference text — they are measured
//!   golden output, em-dashes included

use primebrick_core::nav_tree::{UpsertNavLeafOpts, upsert_nav_leaf};
use primebrick_core::{OrderedObject, Value};

fn obj_get<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    v.as_object().and_then(|o| o.get(key))
}

fn obj_str<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    obj_get(v, key).and_then(Value::as_str)
}

fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Str(s)) => !s.is_empty(),
        Some(_) => true,
    }
}

/// The structural group-label conventions — the ONLY labels the derivation
/// may invent, because they belong to structure, never to entities: settings
/// is module-namespaced, enumerators/operational_area are shared platform
/// keys, authored custom groups follow the `<module>.nav.groups.<id>`
/// convention. Key insertion order mirrors the reference literal exactly
/// (kind, id, label_key, icon?, children).
pub fn make_derived_group(module_ns: &str, group_id: &str) -> Value {
    let mut group = OrderedObject::new();
    group.insert("kind", Value::string("group"));
    group.insert("id", Value::string(group_id));
    let label_key = match group_id {
        "settings" => format!("{module_ns}.settings.nav.label"),
        "enumerators" => "app.nav.enumerators".to_string(),
        "operational_area" => "app.nav.groups.operational_area".to_string(),
        other => format!("{module_ns}.nav.groups.{other}"),
    };
    group.insert("label_key", Value::string(label_key));
    match group_id {
        "settings" => group.insert("icon", Value::string("settings")),
        "enumerators" => group.insert("icon", Value::string("tables-dictionary")),
        _ => {}
    }
    group.insert("children", Value::Array(Vec::new()));
    Value::Object(group)
}

/// The cosmetic merge policy (user-ratified 2026-11-27): the DERIVED leaf
/// owns structure — id, href, sidebar semantics; the AUTHored leaf
/// contributes ONLY cosmetics — label_key/icon/order/default. Insertion
/// order mirrors the reference spread semantics: incoming keys first,
/// overrides replace in place or append in declaration order.
pub fn cosmetic_nav_merge(existing: &Value, incoming: &Value) -> Value {
    let mut merged = incoming.as_object().cloned().unwrap_or_default();
    for key in ["label_key", "icon", "order", "default"] {
        if let Some(v) = obj_get(existing, key) {
            // label_key/icon ride the reference truthiness; order/default
            // test `!== undefined` — key presence in the wire world.
            let present = match key {
                "order" | "default" => true,
                _ => truthy(Some(v)),
            };
            if present {
                merged.insert(key, v.clone());
            }
        }
    }
    Value::Object(merged)
}

/// `order` coercion — integer wire numerics arrive as BigInt in the closed
/// value model; the reference reads plain JS numbers. TS `?? 0` semantics.
fn numeric_of(v: Option<&Value>) -> f64 {
    match v {
        Some(Value::Number(n)) => *n,
        Some(Value::BigInt(b)) => b.to_string().parse::<f64>().unwrap_or(0.0),
        _ => 0.0,
    }
}

/// Columns editable on a create surface — class-derived semantics decide:
/// audit stamps, DB-filled keys, read-only materializations and hidden
/// columns are never client-supplied; uid and version never edit. Ordered
/// by the column's meta `order`.
fn create_form_fields(decl: &Value) -> Vec<Value> {
    let empty = Vec::new();
    let columns = obj_get(decl, "meta")
        .and_then(|m| obj_get(m, "columns"))
        .and_then(Value::as_array)
        .unwrap_or(&empty);
    if columns.is_empty() {
        return Vec::new();
    }
    let uid = obj_get(decl, "meta").and_then(|m| obj_str(m, "uid"));
    let mut editable: Vec<&Value> = columns
        .iter()
        .filter(|c| {
            !truthy(obj_get(c, "audited"))
                && !truthy(obj_get(c, "managed"))
                && !truthy(obj_get(c, "kind"))
                && !truthy(obj_get(c, "hidden"))
                && uid.is_none_or(|u| obj_str(c, "key") != Some(u))
                && obj_str(c, "key") != Some("version")
        })
        .collect();
    editable.sort_by(|a, b| {
        let oa = numeric_of(obj_get(a, "order"));
        let ob = numeric_of(obj_get(b, "order"));
        oa.partial_cmp(&ob).unwrap_or(std::cmp::Ordering::Equal)
    });
    editable
        .iter()
        .filter_map(|c| obj_str(c, "key"))
        .map(|k| {
            let mut o = OrderedObject::new();
            o.insert("key", Value::string(k));
            Value::Object(o)
        })
        .collect()
}

/// Mirror of deriveEntityNav (derive-entity-nav.ts:177). `nav` is the authored
/// module nav declaration (Null encodes the absent declaration — derivation
/// passes through); decls are the snake_case wire-shaped entity route decls.
pub fn derive_entity_nav(decls: &[Value], nav: &Value, opts: &Value) -> Result<Value, String> {
    if nav.is_null() || decls.is_empty() {
        return Ok(nav.clone());
    }
    let primary = obj_get(nav, "route_prefixes")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .and_then(Value::as_str)
        .map(str::to_string);
    let Some(primary) = primary else {
        return Ok(nav.clone());
    };
    let module_code = obj_str(opts, "module_code").unwrap_or("").to_string();
    let empty_suppress = Vec::new();
    let suppressed: &[Value] = obj_get(opts, "suppress_entities")
        .and_then(Value::as_array)
        .unwrap_or(&empty_suppress);
    // Self-rooted ⟺ the collapsed single-segment primary prefix.
    let self_rooted = primary == format!("/{module_code}");

    let mut tree: Vec<Value> = obj_get(nav, "nav")
        .and_then(Value::as_array)
        .map(<[Value]>::to_vec)
        .unwrap_or_default();
    let mut routes: Vec<Value> = obj_get(nav, "routes")
        .and_then(Value::as_array)
        .map(<[Value]>::to_vec)
        .unwrap_or_default();

    let operational_path = |meta_path: Option<Vec<String>>| -> Vec<String> {
        if let Some(mp) = meta_path
            && !mp.is_empty()
        {
            return mp;
        }
        if let Some(dog) = obj_str(nav, "default_operational_group") {
            return vec![dog.to_string()];
        }
        if self_rooted {
            vec!["operational_area".to_string()]
        } else {
            Vec::new()
        }
    };

    for decl in decls {
        // opt-out: nav:false — the entity keeps its routes but contributes
        // no leaf (the ONLY escape hatch; absence must be chosen).
        if matches!(obj_get(decl, "nav"), Some(Value::Bool(false))) {
            continue;
        }
        let entity_name = obj_str(decl, "entity_name").unwrap_or("");
        if suppressed.iter().any(|s| s.as_str() == Some(entity_name)) {
            continue;
        }
        let svc = obj_get(decl, "service").cloned().unwrap_or(Value::Null);
        if obj_get(&svc, "relation_facet").is_some() {
            continue;
        }
        let table = obj_str(&svc, "table_name").map(str::to_string);
        let Some(table) = table else {
            return Err(format!(
                "deriveEntityNav: entity \"{entity_name}\" exposes no service.tableName — \
                 the nav derivation builds leaf paths from it. Expose the getter (dal-pg DomainService does) \
                 or opt out explicitly with nav:false on the decl"
            ));
        };
        let is_dict = obj_get(&svc, "dict_facet").is_some();
        let meta_group_path: Option<Vec<String>> = obj_get(decl, "meta")
            .and_then(|m| obj_get(m, "navigation"))
            .and_then(|n| obj_get(n, "group_path"))
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            });

        let merge_fn = |existing: &Value, incoming: &Value| cosmetic_nav_merge(existing, incoming);
        let make_group = |id: &str, _path: &[String]| make_derived_group(&module_code, id);

        if is_dict {
            let settings_prefix = format!("{primary}/settings");
            // `@ReasonOf` companions get the VERTICAL path by construction
            // (TIC-26, user-ratified): owner → field → kind, never a monster
            // flat slug; non-companions never get a vertical one.
            let companion = obj_get(&svc, "reason_companion_facet");
            let href = match companion {
                Some(rcf) if !rcf.is_null() => {
                    let kind_leaf = if obj_str(rcf, "kind") == Some("vocab") {
                        "reasons"
                    } else {
                        "reason_graphs"
                    };
                    format!(
                        "{settings_prefix}/{}/{}/{}",
                        obj_str(rcf, "owner_table").unwrap_or(""),
                        obj_str(rcf, "parent_field").unwrap_or(""),
                        kind_leaf
                    )
                }
                _ => format!("{settings_prefix}/{table}"),
            };
            let label_key = format!("{module_code}.{table}.nav");
            let mut leaf = OrderedObject::new();
            leaf.insert("id", Value::string(table.clone()));
            leaf.insert("label_key", Value::string(label_key.clone()));
            leaf.insert("href", Value::string(href.clone()));
            let placement = match meta_group_path {
                Some(mp) if !mp.is_empty() => mp,
                _ => vec!["settings".to_string(), "enumerators".to_string()],
            };
            tree = upsert_nav_leaf(
                &tree,
                &Value::Object(leaf),
                &UpsertNavLeafOpts {
                    group_path: placement,
                    make_group: Some(&make_group),
                    merge: Some(&merge_fn),
                },
            )?;
            if !routes
                .iter()
                .any(|r| obj_str(r, "route") == Some(href.as_str()))
            {
                let mut route = OrderedObject::new();
                route.insert("route", Value::string(href.clone()));
                route.insert("kind", Value::string("dict"));
                route.insert("entity", Value::string(entity_name));
                route.insert("label_key", Value::string(label_key));
                routes.push(Value::Object(route));
            }
            continue;
        }

        // Standard entity — list leaf in the operational placement; create
        // when the permission is declared.
        let permissions = obj_get(decl, "permissions").cloned().unwrap_or(Value::Null);
        if !truthy(obj_get(&permissions, "list")) {
            continue;
        }
        let label_key = format!("{module_code}.{table}.nav");
        let list_href = format!("{primary}/{table}");
        let placement = operational_path(meta_group_path);
        let mut leaf = OrderedObject::new();
        leaf.insert("id", Value::string(table.clone()));
        leaf.insert("label_key", Value::string(label_key.clone()));
        leaf.insert("href", Value::string(list_href.clone()));
        let merge_fn = |existing: &Value, incoming: &Value| cosmetic_nav_merge(existing, incoming);
        let make_group = |id: &str, _path: &[String]| make_derived_group(&module_code, id);
        tree = upsert_nav_leaf(
            &tree,
            &Value::Object(leaf),
            &UpsertNavLeafOpts {
                group_path: placement.clone(),
                make_group: Some(&make_group),
                merge: Some(&merge_fn),
            },
        )?;
        let has_create = truthy(obj_get(&permissions, "create"));
        if has_create {
            // The create leaf ALWAYS follows the route's fate — placement
            // POPOVER-ONLY: `sidebar:false` is derived structure, never
            // authored-overridable.
            let create_href = format!("{list_href}/create");
            let mut cleaf = OrderedObject::new();
            cleaf.insert("id", Value::string(format!("{table}-create")));
            cleaf.insert(
                "label_key",
                Value::string(format!("{module_code}.{table}.nav.create")),
            );
            cleaf.insert("href", Value::string(create_href.clone()));
            cleaf.insert("sidebar", Value::Bool(false));
            tree = upsert_nav_leaf(
                &tree,
                &Value::Object(cleaf),
                &UpsertNavLeafOpts {
                    group_path: placement.clone(),
                    make_group: Some(&make_group),
                    merge: Some(&merge_fn),
                },
            )?;
        }
        if !routes
            .iter()
            .any(|r| obj_str(r, "route") == Some(list_href.as_str()))
        {
            let mut route = OrderedObject::new();
            route.insert("route", Value::string(list_href.clone()));
            route.insert("kind", Value::string("list"));
            route.insert("entity", Value::string(entity_name));
            route.insert("label_key", Value::string(label_key.clone()));
            routes.push(Value::Object(route));
        }
        if has_create {
            let create_href = format!("{list_href}/create");
            if !routes
                .iter()
                .any(|r| obj_str(r, "route") == Some(create_href.as_str()))
            {
                let fields = create_form_fields(decl);
                let mut form = OrderedObject::new();
                form.insert("fields", Value::Array(fields));
                let mut page_props = OrderedObject::new();
                page_props.insert("form", Value::Object(form));
                let mut route = OrderedObject::new();
                route.insert("route", Value::string(create_href));
                route.insert("kind", Value::string("create"));
                route.insert("entity", Value::string(entity_name));
                route.insert(
                    "label_key",
                    Value::string(format!("{module_code}.{table}.nav.create")),
                );
                route.insert("page_props", Value::Object(page_props));
                routes.push(Value::Object(route));
            }
        }
    }

    // spread semantics: the authored declaration's key order is preserved;
    // nav/routes overwrite in place when present, append otherwise.
    let mut result = nav.as_object().cloned().unwrap_or_default();
    result.insert("nav", Value::Array(tree));
    result.insert("routes", Value::Array(routes));
    Ok(Value::Object(result))
}
