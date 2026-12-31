//! Service routes factory — ONE declaration produces BOTH the request
//! routers and the `/api/v1/openapi.json` spec handler.
//!
//! Byte-faithful port of primebrick-v3-sdk/src/http/service-routes.ts — the
//! construction guards, the CTA synthesis and the spec derivation are
//! contractual (service-routes-composition golden). Why this exists: the
//! entity's `permissions`/`meta`/`duplicate` fields ARE the spec input —
//! every op listed in the spec is the op the router registered, by
//! construction.
//!
//! Builtin seam note: the reference resolves platform builtin decls through
//! a `Symbol.for`-keyed global registry populated by dal-pg as a side effect
//! of import. The rs provider seam lands with the dal-rs waves; here the
//! builtin set is the empty list — exactly like the reference when no
//! provider is loaded (which is the fixture's state, and every measured
//! case's).

use std::sync::Arc;

use primebrick_core::{OrderedObject, Value};

use crate::entity_router::{
    CustomOp, EntitySchemas, EntityService, RouterConfig, make_entity_router,
    validate_action_chrome,
};
use crate::http_server::{HttpResponse, PipelineError, RouteHandler};
use crate::openapi::{
    EntityCrudSpecOpts, OpenApiRouteDoc, OpenApiSpecInput, build_openapi_spec, entity_crud_spec,
    make_openapi_handler, rpc_spec,
};
use crate::rpc_router::{ConstructionError, EntityOpCta, RpcRoute, make_rpc_router};

fn construction_error(message: String) -> ConstructionError {
    ConstructionError {
        type_name: "Error".to_string(),
        message,
    }
}

/// Entity declaration for `make_service_routes`. `spec` only shapes the
/// generated OpenAPI block — the router ignores it. Operation set is
/// derived from `permissions`/`meta`/`duplicate`, never restated.
pub struct EntityRouteDecl {
    pub entity_name: String,
    pub service: EntityService,
    /// action → permissions; `None` values mean explicitly disabled.
    pub permissions: Vec<(String, Option<Vec<String>>)>,
    pub duplicate_disabled: bool,
    pub meta: Option<Value>,
    pub spec: Option<EntitySpecDecl>,
}

pub struct EntitySpecDecl {
    /// OpenAPI tag grouping (default `<entity>s`).
    pub tag: Option<String>,
    /// Human label in summaries (default = entityName).
    pub label: Option<String>,
    /// Response schema for the list op.
    pub list_response: Option<Value>,
}

pub struct ServiceRoutesInput {
    /// OpenAPI document info — title is required, version recommended.
    pub title: String,
    pub version: String,
    pub description: Option<String>,
    /// The service's declared schema list (code const — [0] = owned schema).
    pub schemas: Vec<String>,
    /// Emitted as `servers[0].url` when present.
    pub server_url: Option<String>,
    /// Extra top-level OpenAPI tags.
    pub tags: Vec<(String, Option<String>)>,
    /// Entity CRUD routers — routes AND spec derived from one config.
    pub entities: Vec<EntityRouteDecl>,
    /// RPC route tables — one make_rpc_router per entry; `openapi` metadata
    /// on each route feeds `rpc_spec`.
    pub rpc: Vec<Vec<RpcRoute>>,
}

/// The composed route handler returned by `make_service_routes` — carries
/// the built OpenAPI document so docs-pack builds can embed `spec` without
/// a second spec declaration.
pub struct ServiceRoutesHandler {
    pub handler: RouteHandler,
    pub spec: Value,
}

// Router registration semantics (mirrored from entity-router.ts):
//   enabled(a) = permissions[a] — for `duplicate`, presence is implied by
//   `duplicate !== false` AND the derived `service.clonable` capability.
//   `meta` additionally requires `cfg.meta`.
const OP_ORDER: [&str; 14] = [
    "meta",
    "list",
    "export",
    "get",
    "create",
    "update",
    "delete",
    "purge",
    "restore",
    "audit",
    "duplicate",
    "bulkDelete",
    "bulkRestore",
    "bulkUpdate",
];

fn action_to_spec_op(action: &str) -> &str {
    match action {
        "bulkDelete" => "bulk_delete",
        "bulkRestore" => "bulk_restore",
        "bulkUpdate" => "bulk_update",
        other => other,
    }
}

fn spec_ops_for(cfg: &RouterConfig) -> Vec<String> {
    let mut ops = Vec::new();
    for action in OP_ORDER {
        if action == "meta" && cfg.meta.as_object().is_none_or(|o| o.is_empty()) {
            continue;
        }
        if crate::entity_router::op_permissions(cfg, action).is_none() {
            continue;
        }
        ops.push(action_to_spec_op(action).to_string());
    }
    ops
}

/// composeRouteHandlers — try each handler in registration order; the first
/// one reporting `handled` wins. Composition order is contractual: entity
/// routers, then rpc routers, then the openapi handler last.
pub fn compose_route_handlers(handlers: Vec<RouteHandler>) -> RouteHandler {
    Arc::new(move |req, res| {
        let handlers = handlers.clone();
        Box::pin(async move {
            let mut res: HttpResponse = res;
            for handler in handlers.iter() {
                match handler(req.clone(), res).await {
                    Ok((returned, handled)) => {
                        res = returned;
                        if handled {
                            return Ok((res, true));
                        }
                    }
                    Err(e) => return Err(e),
                }
            }
            Ok((res, false))
        })
            as futures_util::future::BoxFuture<'static, Result<(HttpResponse, bool), PipelineError>>
    })
}

fn value_object_get<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    v.as_object().and_then(|o| o.get(key))
}

/// permissionDisplay — sentinel permissions map to their uppercase display
/// name, plain permissions pass through; empty means absent.
fn permission_display(perms: &[String]) -> Option<Value> {
    if perms.is_empty() {
        return None;
    }
    Some(Value::Array(
        perms
            .iter()
            .map(|p| {
                if let Some(stripped) = p.strip_prefix('_') {
                    Value::string(stripped.to_uppercase())
                } else {
                    Value::string(p.clone())
                }
            })
            .collect(),
    ))
}

/// mergeCtas — authored entries merge per `action_name` as explicit
/// overrides over the synthesized row: `{...synth, ...authored}`.
fn merge_ctas(synth: Vec<Value>, authored: Option<&Value>) -> Vec<Value> {
    let mut order: Vec<String> = Vec::new();
    let mut map: Vec<(String, Value)> = Vec::new();
    for cta in synth {
        if let Some(name) = value_object_get(&cta, "action_name").and_then(|v| v.as_str()) {
            order.push(name.to_string());
            map.push((name.to_string(), cta));
        }
    }
    if let Some(Value::Array(items)) = authored {
        for authored_cta in items {
            let Some(name) = value_object_get(authored_cta, "action_name").and_then(|v| v.as_str())
            else {
                continue;
            };
            let merged = if let Some((_, existing)) = map.iter().find(|(n, _)| n == name) {
                // spread override: synthesized keys first, authored keys win.
                let mut merged = OrderedObject::new();
                if let Some(base) = existing.as_object() {
                    for (k, v) in base.iter() {
                        merged.insert(k, v.clone());
                    }
                }
                if let Some(over) = authored_cta.as_object() {
                    for (k, v) in over.iter() {
                        merged.insert(k, v.clone());
                    }
                }
                Value::Object(merged)
            } else {
                order.push(name.to_string());
                authored_cta.clone()
            };
            if let Some(slot) = map.iter_mut().find(|(n, _)| n == name) {
                slot.1 = merged;
            } else {
                map.push((name.to_string(), merged));
            }
        }
    }
    order
        .iter()
        .filter_map(|name| map.iter().find(|(n, _)| n == name).map(|(_, v)| v.clone()))
        .collect()
}

/// Synthesize `meta.table.row_custom_actions`/`bulk_custom_actions` from the
/// entity's `entity_op` routes — the route is the source of truth. Port of
/// the reference `withSynthesizedCtas`.
fn with_synthesized_ctas(
    entity_name: &str,
    meta: &Value,
    ops: &[CustomOp],
    cta_by_op: &[(String, Option<EntityOpCta>, bool)],
) -> Result<Value, ConstructionError> {
    let ns = value_object_get(meta, "entities_ns")
        .and_then(|v| v.as_str())
        .unwrap_or("system")
        .to_string();
    let uid = value_object_get(meta, "uid")
        .and_then(|v| v.as_str())
        .unwrap_or("uuid")
        .to_string();

    let mut row: Vec<Value> = Vec::new();
    let mut bulk: Vec<Value> = Vec::new();
    let mut entity_level: Vec<Value> = Vec::new();
    for op in ops {
        // `crud_action` routes merge INTO the standard action entry —
        // they never synthesize a custom CTA (no doppia CTA).
        if op.crud_action.is_some() {
            continue;
        }
        let bound = cta_by_op
            .iter()
            .find(|(key, _, _)| key == &format!("{entity_name}:{}", op.op));
        let empty_cta = EntityOpCta::default();
        let cta = bound.and_then(|(_, c, _)| c.as_ref()).unwrap_or(&empty_cta);
        let route_mfa = bound.map(|(_, _, mfa)| *mfa).unwrap_or(false);

        let placement = cta.placement.clone().unwrap_or_else(|| {
            if op.op.ends_with("_all") {
                "bulk".to_string()
            } else {
                "row".to_string()
            }
        });
        let translation_key = cta
            .translation_key
            .clone()
            .unwrap_or_else(|| format!("{ns}.actions.{}", op.op));
        // Icon↔color contract at declaration construction — a route CTA
        // can never smuggle an invalid color or a divergent semantic pair.
        if let Some(chrome_err) = validate_action_chrome(
            cta.icon.as_deref(),
            cta.color.as_deref(),
            cta.variant.as_deref(),
        ) {
            return Err(construction_error(format!(
                "entity_op \"{entity_name}.{}\" cta: {chrome_err}",
                op.op
            )));
        }
        let required_permission = permission_display(&op.permissions);

        let mut entry = OrderedObject::new();
        entry.insert("action_name", Value::string(op.op.clone()));
        entry.insert("translation_key", Value::string(translation_key));
        if let Some(icon) = &cta.icon {
            entry.insert("icon", Value::string(icon.clone()));
        }
        if let Some(color) = &cta.color {
            entry.insert("color", Value::string(color.clone()));
        }
        if let Some(variant) = &cta.variant {
            entry.insert("variant", Value::string(variant.clone()));
        }
        if placement == "entity" {
            // entity-level CTA — the expose_editing_value generation: same
            // chrome as bulk minus requires_selection (the reference
            // service-routes.ts placement === "entity" branch).
            if let Some(rp) = &required_permission {
                entry.insert("required_permission", rp.clone());
            }
            entry.insert(
                "require_step_up",
                Value::Bool(cta.require_step_up.unwrap_or(route_mfa)),
            );
            if let Some(ck) = &cta.confirm_key {
                entry.insert("confirm_key", Value::string(ck.clone()));
            }
            entity_level.push(Value::Object(entry));
        } else if placement == "row" {
            if let Some(dwd) = cta.disabled_when_deleted {
                entry.insert("disabled_when_deleted", Value::Bool(dwd));
            }
            if let Some(rp) = &required_permission {
                entry.insert("required_permission", rp.clone());
            }
            entry.insert(
                "row_key",
                Value::string(cta.row_key.clone().unwrap_or_else(|| uid.clone())),
            );
            if let Some(vo) = &cta.visible_on {
                entry.insert("visible_on", vo.clone());
            }
            row.push(Value::Object(entry));
        } else {
            if let Some(rp) = &required_permission {
                entry.insert("required_permission", rp.clone());
            }
            entry.insert(
                "requires_selection",
                Value::Bool(cta.requires_selection.unwrap_or(false)),
            );
            entry.insert(
                "require_step_up",
                Value::Bool(cta.require_step_up.unwrap_or(route_mfa)),
            );
            if let Some(ck) = &cta.confirm_key {
                entry.insert("confirm_key", Value::string(ck.clone()));
            }
            bulk.push(Value::Object(entry));
        }
    }

    // key order in the reference row entry: action_name, translation_key,
    // icon, color, variant, disabled_when_deleted, required_permission,
    // row_key, visible_on — the row branch above inserts
    // disabled_when_deleted after variant already; reorder is unnecessary
    // because insertion order matches the reference conditional spreads.
    let table = value_object_get(meta, "table").cloned();
    let authored_row = table
        .as_ref()
        .and_then(|t| value_object_get(t, "row_custom_actions"))
        .cloned();
    let authored_bulk = table
        .as_ref()
        .and_then(|t| value_object_get(t, "bulk_custom_actions"))
        .cloned();
    let authored_entity = table
        .as_ref()
        .and_then(|t| value_object_get(t, "entity_custom_actions"))
        .cloned();

    let merged_row = merge_ctas(row, authored_row.as_ref());
    let merged_bulk = merge_ctas(bulk, authored_bulk.as_ref());
    let merged_entity = merge_ctas(entity_level, authored_entity.as_ref());

    // `{...meta, table: {...meta.table, row_custom_actions, bulk_custom_actions, entity_custom_actions}}`
    let mut new_table = OrderedObject::new();
    if let Some(Value::Object(t)) = &table {
        for (k, v) in t.iter() {
            new_table.insert(k, v.clone());
        }
    }
    new_table.insert("row_custom_actions", Value::Array(merged_row));
    new_table.insert("bulk_custom_actions", Value::Array(merged_bulk));
    new_table.insert("entity_custom_actions", Value::Array(merged_entity));

    let mut new_meta = OrderedObject::new();
    if let Some(obj) = meta.as_object() {
        for (k, v) in obj.iter() {
            new_meta.insert(k, v.clone());
        }
    }
    new_meta.insert("table", Value::Object(new_table));
    Ok(Value::Object(new_meta))
}

/// Build a service's full route surface from one declaration: entity CRUD
/// routers, RPC routers, and the OpenAPI spec handler — spec paths derived
/// from the same route metadata, so a route that exists but isn't
/// documented (or vice versa) is impossible.
pub fn make_service_routes(
    input: ServiceRoutesInput,
) -> Result<ServiceRoutesHandler, ConstructionError> {
    let mut handlers: Vec<RouteHandler> = Vec::new();
    let mut paths = OrderedObject::new();

    // Custom entity ops — RPC routes that declare `entity_op` are attached
    // to the target entity's `meta.actions` with their declared endpoint.
    // Fail-fast at construction (enforcement, not verification). Built-in
    // entity surfaces mount BY CONSTRUCTION from registered providers — the
    // rs provider seam lands with dal-rs; today the set is empty exactly
    // like the reference without a loaded provider.
    let builtins: Vec<EntityRouteDecl> = Vec::new();
    let builtin_names: Vec<String> = builtins.iter().map(|d| d.entity_name.clone()).collect();
    for decl in &input.entities {
        if builtin_names.contains(&decl.entity_name) {
            return Err(construction_error(format!(
                "makeServiceRoutes: entity \"{}\" is a platform builtin — it is mounted by construction and must not be declared in the module",
                decl.entity_name
            )));
        }
    }

    // entity decls = builtins ++ input.entities — the input entities are
    // consumed below; the scan only needs names.
    let entity_names: Vec<String> = builtin_names
        .iter()
        .cloned()
        .chain(input.entities.iter().map(|d| d.entity_name.clone()))
        .collect();

    let mut custom_ops: Vec<(String, Vec<CustomOp>)> = Vec::new();
    // `${entity}:${op}` → (cta, route-carries-mfa)
    let mut cta_by_op: Vec<(String, Option<EntityOpCta>, bool)> = Vec::new();

    for entry in &input.rpc {
        for route in entry.iter() {
            let Some(entity_op) = route.entity_op.as_ref() else {
                continue;
            };
            let entity = entity_op.entity.clone();
            let op = entity_op.op.clone();
            if !entity_names.contains(&entity) {
                return Err(construction_error(format!(
                    "makeServiceRoutes: route {} {} declares entity_op on \"{}\" which has no entity decl — the op can never be reached",
                    route.method, route.path, entity
                )));
            }
            let list = custom_ops
                .iter_mut()
                .find(|(name, _)| *name == entity)
                .map(|(_, ops)| ops);
            let exists = list
                .as_ref()
                .map(|ops| ops.iter().any(|c| c.op == op))
                .unwrap_or(false);
            if exists {
                return Err(construction_error(format!(
                    "makeServiceRoutes: duplicate custom op \"{}\" on entity \"{}\" ({} {})",
                    op, entity, route.method, route.path
                )));
            }
            let cta = entity_op.cta.as_ref();
            let custom = CustomOp {
                op: op.clone(),
                method: route.method.clone(),
                path: route.path.clone(),
                permissions: route.permissions.clone().unwrap_or_default(),
                crud_action: entity_op.crud_action.clone(),
                label_key: cta.and_then(|c| c.translation_key.clone()),
                icon: cta.and_then(|c| c.icon.clone()),
                color: cta.and_then(|c| c.color.clone()),
                variant: cta.and_then(|c| c.variant.clone()),
                confirm_key: cta.and_then(|c| c.confirm_key.clone()),
                busy_key: cta.and_then(|c| c.busy_key.clone()),
                irreversible: cta.map(|c| c.irreversible).unwrap_or(false),
                result_sheet: entity_op.result_sheet.clone(),
            };
            if let Some((_, ops)) = custom_ops.iter_mut().find(|(name, _)| *name == entity) {
                ops.push(custom);
            } else {
                custom_ops.push((entity.clone(), vec![custom]));
            }
            // EntityOpCta is not Clone-by-default here — clone the fields
            // the synthesis reads (the cta rides cta_by_op by value).
            let cta_clone = entity_op.cta.as_ref().map(|c| EntityOpCta {
                placement: c.placement.clone(),
                row_key: c.row_key.clone(),
                icon: c.icon.clone(),
                color: c.color.clone(),
                variant: c.variant.clone(),
                translation_key: c.translation_key.clone(),
                confirm_key: c.confirm_key.clone(),
                busy_key: c.busy_key.clone(),
                irreversible: c.irreversible,
                disabled_when_deleted: c.disabled_when_deleted,
                visible_on: c.visible_on.clone(),
                requires_selection: c.requires_selection,
                require_step_up: c.require_step_up,
            });
            cta_by_op.push((format!("{entity}:{op}"), cta_clone, route.mfa.is_some()));
        }
    }

    // cta-without-backing-route guard — a dead CTA is a config bug, not a
    // runtime 501 surprise.
    for decl in &input.entities {
        let declared_ops: Vec<String> = custom_ops
            .iter()
            .find(|(name, _)| *name == decl.entity_name)
            .map(|(_, ops)| ops.iter().map(|c| c.op.clone()).collect())
            .unwrap_or_default();
        let empty = Vec::new();
        let chrome_items: Vec<Value> = match decl
            .meta
            .as_ref()
            .and_then(|m| value_object_get(m, "table"))
        {
            Some(table) => {
                let mut items = Vec::new();
                if let Some(Value::Array(rows)) = value_object_get(table, "row_custom_actions") {
                    items.extend(rows.iter().cloned());
                }
                if let Some(Value::Array(rows)) = value_object_get(table, "bulk_custom_actions") {
                    items.extend(rows.iter().cloned());
                }
                if let Some(Value::Array(rows)) = value_object_get(table, "entity_custom_actions") {
                    items.extend(rows.iter().cloned());
                }
                items
            }
            None => empty,
        };
        for cta in &chrome_items {
            let Some(name) = value_object_get(cta, "action_name").and_then(|v| v.as_str()) else {
                continue;
            };
            if !declared_ops.iter().any(|o| o == name) {
                return Err(construction_error(format!(
                    "makeServiceRoutes: entity \"{}\" declares custom action \"{}\" in meta.table with no backing route — declare entity_op: {{ entity: \"{}\", op: \"{}\" }} on its RpcRoute",
                    decl.entity_name, name, decl.entity_name, name
                )));
            }
        }
    }

    for decl in input.entities {
        let ops = custom_ops
            .iter()
            .find(|(name, _)| *name == decl.entity_name)
            .map(|(_, ops)| ops.clone())
            .unwrap_or_default();
        let base_meta = decl.meta.clone().unwrap_or_else(empty_object);
        let meta = if ops.is_empty() || decl.meta.is_none() {
            base_meta
        } else {
            with_synthesized_ctas(&decl.entity_name, &base_meta, &ops, &cta_by_op)?
        };

        let cfg = RouterConfig {
            entity_name: decl.entity_name.clone(),
            service_auditable: decl.service.auditable,
            service_clonable: decl.service.clonable,
            permissions: decl.permissions.clone(),
            duplicate_disabled: decl.duplicate_disabled,
            meta: meta.clone(),
            custom_ops: ops.clone(),
            dict_facet: decl.service.dict_facet.clone(),
            relation_facet: decl.service.relation_facet.clone(),
            export: None,
        };
        let spec_opts = EntityCrudSpecOpts {
            ops: spec_ops_for(&cfg),
            tag: decl.spec.as_ref().and_then(|s| s.tag.clone()),
            label: decl.spec.as_ref().and_then(|s| s.label.clone()),
            list_response: decl.spec.as_ref().and_then(|s| s.list_response.clone()),
        };
        handlers.push(make_entity_router(
            &cfg,
            decl.service,
            EntitySchemas::default(),
        )?);
        let fragment = entity_crud_spec(&decl.entity_name, &spec_opts);
        for (k, v) in fragment.iter() {
            paths.insert(k, v.clone());
        }
    }

    for entry in &input.rpc {
        let docs: Vec<OpenApiRouteDoc> = entry
            .iter()
            .map(|route| OpenApiRouteDoc {
                method: &route.method,
                path: &route.path,
                auth: Some(&route.auth),
                has_body_validator: route.body.is_some(),
                streaming: route.streaming.as_deref(),
                openapi: route.openapi.as_ref(),
            })
            .collect();
        let fragment = rpc_spec(&docs);
        for (k, v) in fragment.iter() {
            paths.insert(k, v.clone());
        }
    }

    // routers are built after the spec scan — rpc entries are consumed here.
    for entry in input.rpc {
        handlers.push(make_rpc_router(entry)?);
    }

    let spec = build_openapi_spec(OpenApiSpecInput {
        title: input.title,
        version: input.version,
        description: input.description,
        server_url: input.server_url,
        tags: input.tags,
        paths: Value::Object(paths),
    });
    handlers.push(make_openapi_handler(&spec));

    Ok(ServiceRoutesHandler {
        handler: compose_route_handlers(handlers),
        spec,
    })
}

fn empty_object() -> Value {
    Value::Object(OrderedObject::new())
}
