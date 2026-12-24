//! OpenAPI auto-generation — derives a real OpenAPI 3.1 spec from the SAME
//! route metadata that drives the runtime. No hand-written spec files, no
//! codegen step: the spec can never drift from the routes it describes.
//!
//! Byte-faithful port of primebrick-v3-sdk/src/http/openapi.ts — the
//! operationId derivation, the path-block shapes and the conditional-key
//! spreads are contractual (service-routes-composition golden).

use std::sync::Arc;

use futures_util::future::BoxFuture;
use primebrick_core::{OrderedObject, Value, ext_json_stringify};

use crate::http_server::{HttpRequest, HttpResponse, PipelineError, RouteHandler};

pub type JsonSchema = Value;

/// OpenAPI metadata declared on a single RpcRoute.
#[derive(Clone, Default)]
pub struct RpcRouteOpenApi {
    /// Short human/LLM summary — REQUIRED when `openapi` is present.
    pub summary: Option<String>,
    pub description: Option<String>,
    pub tags: Option<Vec<String>>,
    /// JSON schema of the request body (POST/PUT/PATCH).
    pub request_schema: Option<JsonSchema>,
    /// JSON schema of the 200 response body.
    pub response_schema: Option<JsonSchema>,
    /// Path params override (default: `{name}` segments → required string).
    pub param_schema: Option<Vec<(String, JsonSchema)>>,
}

fn empty_object() -> Value {
    Value::Object(OrderedObject::new())
}

// ─── operationId derivation ─────────────────────────────────────────────────

fn path_verb(method: &str) -> &str {
    match method {
        "get" => "get",
        "post" => "create",
        "put" => "update",
        "patch" => "patch",
        "delete" => "delete",
        other => other,
    }
}

/// camelToSnake — `s.replace(/([a-z0-9])([A-Z])/g, "$1_$2").toLowerCase()`.
fn camel_to_snake(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len() + 4);
    for (i, c) in chars.iter().enumerate() {
        if c.is_ascii_uppercase()
            && i > 0
            && (chars[i - 1].is_ascii_lowercase() || chars[i - 1].is_ascii_digit())
        {
            out.push('_');
        }
        out.push(c.to_ascii_lowercase());
    }
    out
}

/// operationId from method + path, snake_case:
///   GET  /api/v1/entities/provider/list   → get_provider_list
///   POST /api/v1/entities/provider        → create_provider
///   GET  /api/v1/ai/conversations/:uuid   → get_ai_conversations_uuid
pub fn operation_id_for(method: &str, path: &str) -> String {
    let method_lower = method.to_lowercase();
    let verb = path_verb(&method_lower).to_string();
    let segs: Vec<String> = path
        .split('/')
        .filter(|s| !s.is_empty())
        .filter(|s| *s != "api" && *s != "v1" && *s != "entities")
        .map(|s| s.trim_start_matches(':').replace('-', "_"))
        .collect();
    camel_to_snake(&format!("{verb}_{}", segs.join("_")))
}

// ─── RPC routes → OpenAPI paths ─────────────────────────────────────────────

fn security_for_auth(auth: &str) -> Value {
    match auth {
        "user" => Value::Array(vec![Value::object([(
            "bearerAuth".to_string(),
            Value::Array(vec![]),
        )])]),
        "api_key" => Value::Array(vec![Value::object([(
            "apiKey".to_string(),
            Value::Array(vec![]),
        )])]),
        _ => Value::Array(vec![]),
    }
}

/// `:param` → `{param}` — the OpenAPI path template form.
fn openapi_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len() + 4);
    for (i, seg) in path.split('/').enumerate() {
        if i > 0 {
            out.push('/');
        }
        if let Some(param) = seg.strip_prefix(':') {
            out.push('{');
            out.push_str(param);
            out.push('}');
        } else {
            out.push_str(seg);
        }
    }
    out
}

/// `{param}` segment names in order of appearance.
fn path_params(openapi_path_str: &str) -> Vec<String> {
    let mut names = Vec::new();
    let mut rest = openapi_path_str;
    while let Some(start) = rest.find('{') {
        if let Some(end) = rest[start..].find('}') {
            names.push(rest[start + 1..start + end].to_string());
            rest = &rest[start + end + 1..];
        } else {
            break;
        }
    }
    names
}

/// The subset of route fields the spec generator reads — lets services
/// document routes that aren't (yet) served through make_rpc_router without
/// fabricating handler bodies.
pub struct OpenApiRouteDoc<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub auth: Option<&'a str>,
    pub has_body_validator: bool,
    pub streaming: Option<&'a str>,
    pub openapi: Option<&'a RpcRouteOpenApi>,
}

fn merge_into(paths: &mut Vec<(String, OrderedObject)>, path: &str, method: &str, op: Value) {
    if let Some((_, obj)) = paths.iter_mut().find(|(p, _)| p == path) {
        obj.insert(method, op);
    } else {
        let mut obj = OrderedObject::new();
        obj.insert(method, op);
        paths.push((path.to_string(), obj));
    }
}

/// Convert declared routes into an OpenAPI `paths` fragment. Routes without
/// an `openapi` field are documented with path+method+security only — enough
/// for discovery; `summary` upgrades them to full documentation.
pub fn rpc_spec(routes: &[OpenApiRouteDoc]) -> OrderedObject {
    let mut acc: Vec<(String, OrderedObject)> = Vec::new();
    for route in routes {
        let oapi = route.openapi;
        let oapi_path = openapi_path(route.path);
        let auth = route.auth.unwrap_or("user");

        let parameters: Vec<Value> = path_params(&oapi_path)
            .iter()
            .map(|name| {
                let schema = oapi
                    .and_then(|o| o.param_schema.as_ref())
                    .and_then(|ps| ps.iter().find(|(k, _)| k == name))
                    .map(|(_, v)| v.clone())
                    .unwrap_or_else(|| {
                        Value::object([("type".to_string(), Value::string("string"))])
                    });
                Value::object([
                    ("name".to_string(), Value::string(name.clone())),
                    ("in".to_string(), Value::string("path")),
                    ("required".to_string(), Value::Bool(true)),
                    ("schema".to_string(), schema),
                ])
            })
            .collect();

        let mut responses = OrderedObject::new();
        let mut ok = OrderedObject::new();
        ok.insert("description", Value::string("Success"));
        if let Some(rs) = oapi.and_then(|o| o.response_schema.as_ref()) {
            ok.insert(
                "content",
                Value::object([(
                    "application/json".to_string(),
                    Value::object([("schema".to_string(), rs.clone())]),
                )]),
            );
        }
        responses.insert("200", Value::Object(ok));
        if auth != "public" {
            responses.insert(
                "401",
                Value::object([("description".to_string(), Value::string("Unauthorized"))]),
            );
            responses.insert(
                "403",
                Value::object([(
                    "description".to_string(),
                    Value::string("Forbidden — insufficient permissions"),
                )]),
            );
        }
        if route.has_body_validator {
            responses.insert(
                "400",
                Value::object([("description".to_string(), Value::string("Validation error"))]),
            );
        }

        let mut op = OrderedObject::new();
        op.insert(
            "operationId",
            Value::string(operation_id_for(route.method, route.path)),
        );
        if let Some(o) = oapi {
            if let Some(s) = &o.summary {
                op.insert("summary", Value::string(s.clone()));
            }
            if let Some(d) = &o.description {
                op.insert("description", Value::string(d.clone()));
            }
            if let Some(t) = &o.tags {
                op.insert(
                    "tags",
                    Value::Array(t.iter().map(|x| Value::string(x.clone())).collect()),
                );
            }
        }
        op.insert("security", security_for_auth(auth));
        if !parameters.is_empty() {
            op.insert("parameters", Value::Array(parameters));
        }
        if route.has_body_validator {
            let schema_content = match oapi.and_then(|o| o.request_schema.as_ref()) {
                Some(rs) => Value::object([("schema".to_string(), rs.clone())]),
                None => empty_object(),
            };
            op.insert(
                "requestBody",
                Value::object([
                    ("required".to_string(), Value::Bool(true)),
                    (
                        "content".to_string(),
                        Value::object([("application/json".to_string(), schema_content)]),
                    ),
                ]),
            );
        }
        if route.streaming == Some("sse") {
            let mut sse_responses = OrderedObject::new();
            sse_responses.insert(
                "200",
                Value::object([
                    (
                        "description".to_string(),
                        Value::string("Server-Sent Events stream"),
                    ),
                    (
                        "content".to_string(),
                        Value::object([("text/event-stream".to_string(), empty_object())]),
                    ),
                ]),
            );
            op.insert("responses", Value::Object(sse_responses));
        } else {
            op.insert("responses", Value::Object(responses));
        }

        merge_into(
            &mut acc,
            &oapi_path,
            &route.method.to_lowercase(),
            Value::Object(op),
        );
    }
    let mut paths = OrderedObject::new();
    for (path, obj) in acc {
        paths.insert(path, Value::Object(obj));
    }
    paths
}

// ─── Canonical entity CRUD → OpenAPI paths ──────────────────────────────────

fn uuid_param() -> Value {
    Value::object([
        ("name".to_string(), Value::string("uuid")),
        ("in".to_string(), Value::string("path")),
        ("required".to_string(), Value::Bool(true)),
        (
            "schema".to_string(),
            Value::object([
                ("type".to_string(), Value::string("string")),
                ("format".to_string(), Value::string("uuid")),
            ]),
        ),
    ])
}

fn entity_write_schema() -> Value {
    Value::object([
        ("type".to_string(), Value::string("object")),
        (
            "required".to_string(),
            Value::Array(vec![Value::string("entity")]),
        ),
        (
            "properties".to_string(),
            Value::object([(
                "entity".to_string(),
                Value::object([("type".to_string(), Value::string("object"))]),
            )]),
        ),
    ])
}

fn write_body(schema: Value) -> Value {
    Value::object([
        ("required".to_string(), Value::Bool(true)),
        (
            "content".to_string(),
            Value::object([(
                "application/json".to_string(),
                Value::object([("schema".to_string(), schema)]),
            )]),
        ),
    ])
}

fn desc_responses(entries: Vec<(&str, String)>) -> Value {
    let mut obj = OrderedObject::new();
    for (code, description) in entries {
        obj.insert(
            code,
            Value::object([("description".to_string(), Value::string(description))]),
        );
    }
    Value::Object(obj)
}

pub struct EntityCrudSpecOpts {
    pub ops: Vec<String>,
    pub tag: Option<String>,
    pub label: Option<String>,
    pub list_response: Option<JsonSchema>,
}

/// Emit the canonical `/api/v1/entities/:entity/...` path block. `ops` is the
/// exact set the service implements — the spec lists only real routes.
pub fn entity_crud_spec(entity: &str, opts: &EntityCrudSpecOpts) -> OrderedObject {
    let tag = opts.tag.clone().unwrap_or_else(|| format!("{entity}s"));
    let label = opts.label.clone().unwrap_or_else(|| entity.to_string());
    let base = format!("/api/v1/entities/{entity}");
    // methods sharing one path accumulate into the same path object — the
    // reference `put` merges `{ ...(paths[path] ?? {}), [method]: op }`,
    // never replaces. `/entities/x/{uuid}` carries get+put+delete together.
    let mut acc: Vec<(String, OrderedObject)> = Vec::new();
    let has = |op: &str| opts.ops.iter().any(|o| o == op);

    let emit =
        |acc: &mut Vec<(String, OrderedObject)>, path: String, method: &str, op: OrderedObject| {
            let mut full = OrderedObject::new();
            full.insert("tags", Value::Array(vec![Value::string(tag.clone())]));
            full.insert(
                "security",
                Value::Array(vec![
                    Value::object([("bearerAuth".to_string(), Value::Array(vec![]))]),
                    Value::object([("apiKey".to_string(), Value::Array(vec![]))]),
                ]),
            );
            for (k, v) in op.iter() {
                full.insert(k, v.clone());
            }
            if let Some((_, existing)) = acc.iter_mut().find(|(p, _)| *p == path) {
                existing.insert(method, Value::Object(full));
            } else {
                let mut method_obj = OrderedObject::new();
                method_obj.insert(method, Value::Object(full));
                acc.push((path, method_obj));
            }
        };

    if has("meta") {
        let mut op = OrderedObject::new();
        op.insert("operationId", Value::string(format!("get_{tag}_meta")));
        op.insert(
            "summary",
            Value::string(format!("Get {label} entity metadata")),
        );
        op.insert(
            "description",
            Value::string(format!(
                "Field schema, supported operations and actions for the {tag} entity."
            )),
        );
        op.insert(
            "responses",
            desc_responses(vec![("200", "Entity metadata".to_string())]),
        );
        emit(&mut acc, format!("{base}/meta"), "get", op);
    }
    if has("list") {
        let mut ok = OrderedObject::new();
        ok.insert("description", Value::string(format!("{label} list")));
        if let Some(lr) = &opts.list_response {
            ok.insert(
                "content",
                Value::object([(
                    "application/json".to_string(),
                    Value::object([("schema".to_string(), lr.clone())]),
                )]),
            );
        }
        let mut responses = OrderedObject::new();
        responses.insert("200", Value::Object(ok));
        let mut op = OrderedObject::new();
        op.insert("operationId", Value::string(format!("list_{tag}")));
        op.insert("summary", Value::string(format!("List {tag}")));
        op.insert(
            "description",
            Value::string(format!(
                "Paginated list of {tag}. Supports search, search_in, sort_key, sort_dir, page, page_size, filters, deleted_records."
            )),
        );
        op.insert("responses", Value::Object(responses));
        emit(&mut acc, format!("{base}/list"), "get", op);
    }
    if has("export") {
        let mut op = OrderedObject::new();
        op.insert("operationId", Value::string(format!("export_{tag}")));
        op.insert("summary", Value::string(format!("Export {tag}")));
        op.insert(
            "responses",
            desc_responses(vec![("200", "Export file stream".to_string())]),
        );
        emit(&mut acc, format!("{base}/export"), "get", op);
    }
    if has("get") {
        let mut op = OrderedObject::new();
        op.insert("operationId", Value::string(format!("get_{entity}")));
        op.insert("summary", Value::string(format!("Get a {label} by UUID")));
        op.insert("parameters", Value::Array(vec![uuid_param()]));
        op.insert(
            "responses",
            desc_responses(vec![
                ("200", format!("{label} details")),
                ("404", "Not found".to_string()),
            ]),
        );
        emit(&mut acc, format!("{base}/{{uuid}}"), "get", op);
    }
    if has("create") {
        let mut op = OrderedObject::new();
        op.insert("operationId", Value::string(format!("create_{entity}")));
        op.insert("summary", Value::string(format!("Create a {label}")));
        op.insert("requestBody", write_body(entity_write_schema()));
        op.insert(
            "responses",
            desc_responses(vec![("201", format!("{label} created"))]),
        );
        emit(&mut acc, base.clone(), "post", op);
    }
    if has("update") {
        let mut op = OrderedObject::new();
        op.insert("operationId", Value::string(format!("update_{entity}")));
        op.insert(
            "summary",
            Value::string(format!("Update a {label} by UUID")),
        );
        op.insert("parameters", Value::Array(vec![uuid_param()]));
        op.insert("requestBody", write_body(entity_write_schema()));
        op.insert(
            "responses",
            desc_responses(vec![
                ("200", format!("{label} updated")),
                ("404", "Not found".to_string()),
            ]),
        );
        emit(&mut acc, format!("{base}/{{uuid}}"), "put", op);
    }
    if has("delete") {
        let mut op = OrderedObject::new();
        op.insert("operationId", Value::string(format!("delete_{entity}")));
        op.insert("summary", Value::string(format!("Soft-delete a {label}")));
        op.insert("parameters", Value::Array(vec![uuid_param()]));
        op.insert(
            "responses",
            desc_responses(vec![
                ("204", format!("{label} deleted")),
                ("404", "Not found".to_string()),
            ]),
        );
        emit(&mut acc, format!("{base}/{{uuid}}"), "delete", op);
    }
    if has("purge") {
        let mut op = OrderedObject::new();
        op.insert("operationId", Value::string(format!("purge_{entity}")));
        op.insert(
            "summary",
            Value::string(format!("Permanently delete a {label}")),
        );
        op.insert("parameters", Value::Array(vec![uuid_param()]));
        op.insert(
            "responses",
            desc_responses(vec![
                ("204", format!("{label} purged")),
                ("404", "Not found".to_string()),
            ]),
        );
        emit(&mut acc, format!("{base}/{{uuid}}/purge"), "delete", op);
    }
    if has("restore") {
        let mut op = OrderedObject::new();
        op.insert("operationId", Value::string(format!("restore_{entity}")));
        op.insert(
            "summary",
            Value::string(format!("Restore a soft-deleted {label}")),
        );
        op.insert("parameters", Value::Array(vec![uuid_param()]));
        op.insert(
            "responses",
            desc_responses(vec![
                ("200", format!("{label} restored")),
                ("404", "Not found".to_string()),
            ]),
        );
        emit(&mut acc, format!("{base}/{{uuid}}/restore"), "post", op);
    }
    if has("audit") {
        let mut op = OrderedObject::new();
        op.insert("operationId", Value::string(format!("get_{entity}_audit")));
        op.insert(
            "summary",
            Value::string(format!("Audit history for a {label}")),
        );
        op.insert("parameters", Value::Array(vec![uuid_param()]));
        op.insert(
            "responses",
            desc_responses(vec![("200", "Audit entries".to_string())]),
        );
        emit(&mut acc, format!("{base}/{{uuid}}/audit"), "get", op);
    }
    if has("duplicate") {
        let mut op = OrderedObject::new();
        op.insert("operationId", Value::string(format!("duplicate_{entity}")));
        op.insert("summary", Value::string(format!("Duplicate {tag}")));
        op.insert(
            "requestBody",
            write_body(Value::object([
                ("type".to_string(), Value::string("object")),
                (
                    "required".to_string(),
                    Value::Array(vec![Value::string("uuids")]),
                ),
                (
                    "properties".to_string(),
                    Value::object([(
                        "uuids".to_string(),
                        Value::object([
                            ("type".to_string(), Value::string("array")),
                            (
                                "items".to_string(),
                                Value::object([
                                    ("type".to_string(), Value::string("string")),
                                    ("format".to_string(), Value::string("uuid")),
                                ]),
                            ),
                        ]),
                    )]),
                ),
            ])),
        );
        op.insert(
            "responses",
            desc_responses(vec![("200", "Duplicated entities".to_string())]),
        );
        emit(&mut acc, format!("{base}/duplicate"), "post", op);
    }
    if has("bulk_delete") {
        let mut op = OrderedObject::new();
        op.insert("operationId", Value::string(format!("bulk_delete_{tag}")));
        op.insert("summary", Value::string(format!("Bulk soft-delete {tag}")));
        op.insert(
            "responses",
            desc_responses(vec![("200", "Bulk delete result".to_string())]),
        );
        emit(&mut acc, format!("{base}/bulk-delete"), "post", op);
    }
    if has("bulk_restore") {
        let mut op = OrderedObject::new();
        op.insert("operationId", Value::string(format!("bulk_restore_{tag}")));
        op.insert("summary", Value::string(format!("Bulk restore {tag}")));
        op.insert(
            "responses",
            desc_responses(vec![("200", "Bulk restore result".to_string())]),
        );
        emit(&mut acc, format!("{base}/bulk-restore"), "post", op);
    }
    if has("bulk_update") {
        let mut op = OrderedObject::new();
        op.insert("operationId", Value::string(format!("bulk_update_{tag}")));
        op.insert("summary", Value::string(format!("Bulk update {tag}")));
        op.insert(
            "description",
            Value::string(
                "Apply-to-all patch: the same `set` of column values is applied to every item (per-row optimistic concurrency on `version`). Atomic — all-or-nothing; failures report per-row diagnostics (stale/vanished/incoherent).",
            ),
        );
        op.insert(
            "requestBody",
            write_body(Value::object([
                ("type".to_string(), Value::string("object")),
                (
                    "required".to_string(),
                    Value::Array(vec![Value::string("items"), Value::string("set")]),
                ),
                (
                    "properties".to_string(),
                    Value::object([
                        (
                            "items".to_string(),
                            Value::object([
                                ("type".to_string(), Value::string("array")),
                                ("maxItems".to_string(), Value::Number(100.0)),
                                (
                                    "items".to_string(),
                                    Value::object([
                                        ("type".to_string(), Value::string("object")),
                                        (
                                            "required".to_string(),
                                            Value::Array(vec![Value::string("uuid")]),
                                        ),
                                        (
                                            "properties".to_string(),
                                            Value::object([
                                                (
                                                    "uuid".to_string(),
                                                    Value::object([
                                                        (
                                                            "type".to_string(),
                                                            Value::string("string"),
                                                        ),
                                                        (
                                                            "format".to_string(),
                                                            Value::string("uuid"),
                                                        ),
                                                    ]),
                                                ),
                                                (
                                                    "version".to_string(),
                                                    Value::object([(
                                                        "type".to_string(),
                                                        Value::string("integer"),
                                                    )]),
                                                ),
                                            ]),
                                        ),
                                    ]),
                                ),
                            ]),
                        ),
                        (
                            "set".to_string(),
                            Value::object([
                                ("type".to_string(), Value::string("object")),
                                (
                                    "description".to_string(),
                                    Value::string(
                                        "Columns applied to every item — update-editable columns only",
                                    ),
                                ),
                            ]),
                        ),
                    ]),
                ),
            ])),
        );
        op.insert(
            "responses",
            desc_responses(vec![
                ("200", "Bulk update result".to_string()),
                ("400", "Validation error".to_string()),
                ("404", "Rows vanished".to_string()),
                (
                    "409",
                    "Version conflict — extra.issues carries the conflicting rows".to_string(),
                ),
            ]),
        );
        emit(&mut acc, format!("{base}/bulk-update"), "post", op);
    }
    let mut paths = OrderedObject::new();
    for (path, obj) in acc {
        paths.insert(path, Value::Object(obj));
    }
    paths
}

// ─── Spec assembly + handler ────────────────────────────────────────────────

pub struct OpenApiSpecInput {
    pub title: String,
    pub version: String,
    pub description: Option<String>,
    /// Service base URL — emitted as `servers[0].url`.
    pub server_url: Option<String>,
    pub tags: Vec<(String, Option<String>)>,
    pub paths: Value,
}

pub fn build_openapi_spec(input: OpenApiSpecInput) -> Value {
    let mut spec = OrderedObject::new();
    spec.insert("openapi", Value::string("3.1.0"));
    let mut info = OrderedObject::new();
    info.insert("title", Value::string(input.title));
    info.insert("version", Value::string(input.version));
    if let Some(d) = input.description {
        info.insert("description", Value::string(d));
    }
    spec.insert("info", Value::Object(info));
    if let Some(url) = input.server_url {
        spec.insert(
            "servers",
            Value::Array(vec![Value::object([
                ("url".to_string(), Value::string(url)),
                (
                    "description".to_string(),
                    Value::string("Local development server"),
                ),
            ])]),
        );
    }
    spec.insert(
        "security",
        Value::Array(vec![
            Value::object([("bearerAuth".to_string(), Value::Array(vec![]))]),
            Value::object([("apiKey".to_string(), Value::Array(vec![]))]),
        ]),
    );
    if !input.tags.is_empty() {
        spec.insert(
            "tags",
            Value::Array(
                input
                    .tags
                    .iter()
                    .map(|(name, description)| {
                        let mut t = OrderedObject::new();
                        t.insert("name", Value::string(name.clone()));
                        if let Some(d) = description {
                            t.insert("description", Value::string(d.clone()));
                        }
                        Value::Object(t)
                    })
                    .collect(),
            ),
        );
    }
    spec.insert("paths", input.paths);
    spec.insert(
        "components",
        Value::object([(
            "securitySchemes".to_string(),
            Value::object([
                (
                    "bearerAuth".to_string(),
                    Value::object([
                        ("type".to_string(), Value::string("http")),
                        ("scheme".to_string(), Value::string("bearer")),
                        ("bearerFormat".to_string(), Value::string("JWT")),
                        (
                            "description".to_string(),
                            Value::string("OAuth 2.1 Bearer token from the Primebrick backend."),
                        ),
                    ]),
                ),
                (
                    "apiKey".to_string(),
                    Value::object([
                        ("type".to_string(), Value::string("apiKey")),
                        ("in".to_string(), Value::string("header")),
                        ("name".to_string(), Value::string("X-API-Key")),
                        (
                            "description".to_string(),
                            Value::string("API key for service-to-service authentication."),
                        ),
                    ]),
                ),
            ]),
        )]),
    );
    Value::Object(spec)
}

/// RouteHandler serving `GET /api/v1/openapi.json` with the given spec.
pub fn make_openapi_handler(spec: &Value) -> RouteHandler {
    let body = ext_json_stringify(spec, None).into_bytes();
    Arc::new(move |req: HttpRequest, res: HttpResponse| {
        let body = body.clone();
        Box::pin(async move {
            let mut res = res;
            if req.path == "/api/v1/openapi.json" && req.method == "GET" {
                res.write_head(200, &[("content-type", "application/json")]);
                res.end(&body);
                return Ok((res, true));
            }
            Ok((res, false))
        }) as BoxFuture<'static, Result<(HttpResponse, bool), PipelineError>>
    })
}
