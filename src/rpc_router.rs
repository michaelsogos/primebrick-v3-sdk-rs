//! make_rpc_router — port of the governed RPC route dispatch contract.
//!
//! The wire behavior IS the contract measured by golden/rpc-route-dispatch:
//! - method+path matching with :param segments; method mismatch on an existing
//!   path is 405 METHOD_NOT_ALLOWED, never a 404; no path match → fallthrough
//! - success envelope: 200 + ext-json of the handler result (None → literal
//!   null); _control redirect/response escape hatches
//! - validation: structural issues[] detection (validator-agnostic) normalized
//!   to {path, code, message} rows in extra.issues, detail joined "; "
//! - error taxonomy ordering: AuthError 401 passthrough, RbacDenied 403 exact,
//!   ValidationError 400 severity HIGH with extra — everything else rethrown
//!   to the http-server crash mapping
//! - construction-time fail-fast: a misdeclared route never exists
//!
//! Scope honesty: the auth-chain behaviors (user/api_key verification, RBAC
//! enforce, MFA, SSE, traffic enforcement) are structurally present in the
//! mandatory chain order but measured by their own surfaces — this module is
//! measured on auth:"public" routes plus construction-time validation.

use std::collections::HashMap;
use std::sync::Arc;

use futures_util::future::BoxFuture;
use primebrick_core::{OrderedObject, Value, ext_json_parse, ext_json_stringify};

use crate::http_server::{HttpRequest, HttpResponse};

// ── construction errors ─────────────────────────────────────────────────────

/// The router's generic construction-failure error — the faithful port of
/// the reference's plain `Error` throws: fail-fast declaration violations
/// carry no taxonomy, only the exact message. The name IS contract surface
/// (the golden measures error_name), so it mirrors the reference exactly.
#[derive(Debug, Clone)]
pub struct ConstructionError {
    pub type_name: String,
    pub message: String,
}

fn construction_error(message: String) -> ConstructionError {
    ConstructionError {
        type_name: "Error".to_string(),
        message,
    }
}

// ── error taxonomy ──────────────────────────────────────────────────────────

/// Validation failure — stable machine code surfaced in the RFC 7807 body;
/// FE error handling keys off internal_code, never off the message.
#[derive(Debug, Clone)]
pub struct ValidationError {
    pub message: String,
    pub internal_code: String,
    pub extra: Option<Value>,
}

/// The handler-thrown error vocabulary the dispatch taxonomy recognizes.
/// Mirrors the reference isinstance cascade — AuthError, RbacDenied,
/// ValidationError, everything else rethrown.
#[derive(Debug)]
pub enum RouterError {
    Auth {
        internal_code: String,
        message: String,
    },
    RbacDenied {
        missing: Vec<String>,
    },
    Validation(ValidationError),
    Other(crate::http_server::PipelineError),
}

// ── validation issue normalization ──────────────────────────────────────────

/// One structural issue row as schema validators dump them (zod shape,
/// detected structurally so the SDK stays validator-agnostic).
#[derive(Debug, Clone)]
pub struct ValidationIssue {
    pub path: Vec<String>,
    pub code: Option<String>,
    pub message: Option<String>,
}

/// The validator-thrown shape — a plain message or a structural issues list.
/// `preformed` is the lossless channel for validators that already produce
/// the reference ValidationError shape byte-exactly (the entity-field
/// validator ports: prefixed message AND typed extra.issues) — the taxonomy
/// adopts it verbatim instead of rebuilding detail from the issue rows.
#[derive(Debug)]
pub struct ValidatorThrow {
    pub message: String,
    pub issues: Option<Vec<ValidationIssue>>,
    pub preformed: Option<Box<ValidationError>>,
}

impl ValidatorThrow {
    /// Plain-message construction — the shape schema validators throw.
    pub fn plain(message: String) -> Self {
        Self {
            message,
            issues: None,
            preformed: None,
        }
    }
}

/// Wrap a validator throw into a ValidationError: issues become {path, code,
/// message} rows in extra.issues and detail is the joined human summary.
pub fn to_validation_error(exc: ValidatorThrow) -> ValidationError {
    if let Some(preformed) = exc.preformed {
        return *preformed;
    }
    if let Some(issues) = exc.issues
        && !issues.is_empty()
    {
        let mut norm = Vec::new();
        let mut details = Vec::new();
        for iss in &issues {
            let path = iss.path.join(".");
            let code = iss.code.clone().unwrap_or_else(|| "invalid".to_string());
            let message = iss
                .message
                .clone()
                .unwrap_or_else(|| "invalid value".to_string());
            details.push(if path.is_empty() {
                message.clone()
            } else {
                format!("{path}: {message}")
            });
            let mut row = OrderedObject::new();
            row.insert("path", Value::string(path));
            row.insert("code", Value::string(code));
            row.insert("message", Value::string(message));
            norm.push(Value::Object(row));
        }
        let mut extra = OrderedObject::new();
        extra.insert("issues", Value::Array(norm));
        return ValidationError {
            message: details.join("; "),
            internal_code: "VALIDATION_ERROR".to_string(),
            extra: Some(Value::Object(extra)),
        };
    }
    ValidationError {
        message: exc.message,
        internal_code: "VALIDATION_ERROR".to_string(),
        extra: None,
    }
}

// ── the router's RFC-7807 shape ─────────────────────────────────────────────

/// The ROUTER's RFC-7807 shape — unlike the boot-level one it carries an
/// `extra` key when present and severity is ALWAYS emitted (default HIGH on
/// 5xx / MEDIUM otherwise). Optional keys absent when unset. The parameter
/// list mirrors the reference wire vocabulary one-to-one; bundling it into
/// a struct would invent a shape the contract does not have.
#[allow(clippy::too_many_arguments)]
pub fn send_router_rfc_error(
    res: &mut HttpResponse,
    status: u16,
    title: &str,
    detail: &str,
    internal_code: Option<&str>,
    instance: Option<&str>,
    severity: Option<&str>,
    extra: Option<Value>,
) {
    let mut body = OrderedObject::new();
    body.insert(
        "type",
        Value::string(format!(
            "https://primebrick.io/errors/{}",
            internal_code.unwrap_or("error")
        )),
    );
    body.insert("title", Value::string(title));
    body.insert("status", Value::Number(status as f64));
    body.insert("detail", Value::string(detail));
    if let Some(instance) = instance {
        body.insert("instance", Value::string(instance));
    }
    if let Some(code) = internal_code {
        body.insert("internal_code", Value::string(code));
    }
    body.insert(
        "severity",
        Value::string(severity.unwrap_or(if status >= 500 { "HIGH" } else { "MEDIUM" })),
    );
    if let Some(extra) = extra {
        body.insert("extra", extra);
    }
    res.write_head(status, &[("content-type", "application/json")]);
    res.end(ext_json_stringify(&Value::Object(body), None).as_bytes());
}

// ── path compilation ────────────────────────────────────────────────────────

/// Compile `/api/v1/things/:uuid/probe` into a regex plus the ordered param
/// names — positional extraction, exactly the reference semantics. Trailing
/// wildcard `:name*` captures zero or more remaining segments (optional) and
/// is only legal as the last segment — throws byte-exact otherwise.
pub fn compile_path(path: &str) -> Result<(regex::Regex, Vec<String>), ConstructionError> {
    let mut param_names: Vec<String> = Vec::new();
    let mut segs: Vec<&str> = path.split('/').collect();
    let mut suffix = String::new();
    let mut wildcard_name: Option<String> = None;
    if let Some(last) = segs.last()
        && last.starts_with(':')
        && last.ends_with('*')
    {
        if segs[..segs.len() - 1].iter().any(|s| s.ends_with('*')) {
            return Err(construction_error(format!(
                "compilePath: wildcard \":param*\" is only allowed as the last segment ({path})"
            )));
        }
        wildcard_name = Some(
            last.strip_prefix(':')
                .and_then(|s| s.strip_suffix('*'))
                .unwrap_or(last)
                .to_string(),
        );
        segs.pop();
        suffix = "(?:/(.*))?".to_string();
    }
    let mut parts = Vec::new();
    for segment in &segs {
        if segment.starts_with(':') {
            param_names.push(segment.strip_prefix(':').unwrap_or(segment).to_string());
            parts.push("([^/]+)".to_string());
        } else {
            parts.push(regex::escape(segment));
        }
    }
    // The wildcard capture is the LAST group — its name goes after the
    // positional params so indices line up with the regex groups; when the
    // optional group does not participate the param is None — zero-segment
    // capture.
    if let Some(name) = wildcard_name {
        param_names.push(name);
    }
    let pattern = format!("^{}{suffix}$", parts.join("/"));
    let compiled = regex::Regex::new(&pattern).map_err(|e| {
        construction_error(format!("compilePath: invalid path pattern ({path}): {e}"))
    })?;
    Ok((compiled, param_names))
}

// ── route declaration ───────────────────────────────────────────────────────

pub const RPC_METHODS: [&str; 6] = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"];
pub const RPC_AUTH_KINDS: [&str; 3] = ["user", "api_key", "public"];
pub const RPC_RBAC_MODES: [&str; 2] = ["any", "all"];
pub const RPC_STREAMING_KINDS: [&str; 1] = ["sse"];
pub const RPC_BODY_FORMATS: [&str; 2] = ["form", "binary"];

pub type RpcHandlerFn =
    Arc<dyn Fn(RpcContext) -> BoxFuture<'static, Result<Value, RouterError>> + Send + Sync>;
pub type BodyValidatorFn = Arc<dyn Fn(Value) -> Result<Value, ValidatorThrow> + Send + Sync>;

/// Raw binary response channel — the native mirror of the reference
/// `ctx.res` direct write (entity-export download surface). The handler
/// deposits status+headers+body here; the router finalizes after handler
/// success exactly like the SSE path — the JSON envelope never applies.
/// Design precedent: sse_writer.rs buffered finalize.
pub struct RawResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

pub struct RpcContext {
    pub user: Option<Value>,
    pub params: Vec<(String, Option<String>)>,
    pub query: HashMap<String, String>,
    /// Ordered (key, value) query pairs with repetition preserved — the
    /// parse_qsl(keep_blank_values=True) mirror. The bracket-notation query
    /// parser and the reasons parser consume repetition contractually; the
    /// flat map above cannot carry it.
    pub query_pairs: Vec<(String, String)>,
    pub body: Value,
    pub method: String,
    pub path: String,
    pub headers: HashMap<String, String>,
    /// Lazy SSE writer — present only on streaming:"sse" routes. The head
    /// fires on the FIRST send/close, never at construction.
    pub sse: Option<crate::sse_writer::SseWriter>,
    /// Pre-head custom response headers — the faithful port of the
    /// reference `res.headers[name] = value` write: anything pushed here
    /// before the first send/close merges into the response head.
    pub res_headers: std::sync::Arc<std::sync::Mutex<Vec<(String, String)>>>,
    /// Binary download channel — see RawResponse. None on every non-download
    /// route; the export composition deposits exactly once.
    pub raw_response: std::sync::Arc<std::sync::Mutex<Option<RawResponse>>>,
}

impl RpcContext {
    /// Positional params as an ordered object — the projection shape the
    /// fixture handlers report.
    pub fn params_object(&self) -> Value {
        let mut obj = OrderedObject::new();
        for (name, value) in &self.params {
            obj.insert(
                name,
                match value {
                    Some(v) => Value::string(v),
                    None => Value::Null,
                },
            );
        }
        Value::Object(obj)
    }
}

/// entity_op CTA declaration — the route-carried chrome that
/// makeServiceRoutes synthesizes into the served meta.table custom actions.
/// Byte-port of the reference `EntityOpCta` (rpc-router.ts).
#[derive(Clone, Default)]
pub struct EntityOpCta {
    /// `row` = per-record menu CTA; `bulk` = selection toolbar CTA.
    /// Default: `*_all` ops are `bulk`, everything else `row`.
    pub placement: Option<String>,
    /// Row→body binding — default: entity meta `uid`.
    pub row_key: Option<String>,
    pub icon: Option<String>,
    pub color: Option<String>,
    pub variant: Option<String>,
    /// i18n key for the CTA label — default `<entities_ns>.actions.<op>`.
    pub translation_key: Option<String>,
    pub confirm_key: Option<String>,
    pub busy_key: Option<String>,
    pub irreversible: bool,
    pub disabled_when_deleted: Option<bool>,
    /// Per-row visibility gate — { field, values } shape, carried as Value.
    pub visible_on: Option<Value>,
    pub requires_selection: Option<bool>,
    pub require_step_up: Option<bool>,
}

/// entity_op declaration on an RPC route — binds the route to an entity's
/// custom op family: the served meta actions entry, the synthesized CTA and
/// the construction guards all derive from this one declaration.
pub struct EntityOpDecl {
    pub entity: String,
    pub op: String,
    pub cta: Option<EntityOpCta>,
    pub crud_action: Option<String>,
    pub result_sheet: Option<String>,
}

pub struct RpcRoute {
    pub method: String,
    pub path: String,
    pub handler: RpcHandlerFn,
    pub auth: String,
    pub permissions: Option<Vec<String>>,
    pub rbac_mode: String,
    pub body: Option<BodyValidatorFn>,
    pub raw_body: bool,
    pub traffic: Option<Value>,
    /// The user_key extractor IS a callable in the reference declaration —
    /// Value cannot carry closures, so the slot lives here natively. The
    /// validation counts it as the user_key declaration exactly like the
    /// reference reading traffic.user_key.
    pub traffic_user_key_extractor: Option<UserKeyExtractorFn>,
    pub mfa: Option<Value>,
    pub streaming: Option<String>,
    pub body_format: Option<String>,
    /// Custom entity-op binding — consumed by makeServiceRoutes composition,
    /// invisible to the router itself.
    pub entity_op: Option<EntityOpDecl>,
    /// OpenAPI documentation metadata — feeds rpcSpec at composition time.
    pub openapi: Option<crate::openapi::RpcRouteOpenApi>,
}

impl RpcRoute {
    pub fn new(method: &str, path: &str, handler: RpcHandlerFn) -> Result<Self, ConstructionError> {
        let route = Self {
            method: method.to_string(),
            path: path.to_string(),
            handler,
            auth: "user".to_string(),
            permissions: None,
            rbac_mode: "any".to_string(),
            body: None,
            raw_body: false,
            traffic: None,
            traffic_user_key_extractor: None,
            mfa: None,
            streaming: None,
            body_format: None,
            entity_op: None,
            openapi: None,
        };
        route.validate_vocabulary()?;
        Ok(route)
    }

    pub fn entity_op(mut self, decl: EntityOpDecl) -> Self {
        self.entity_op = Some(decl);
        self
    }

    pub fn openapi(mut self, openapi: crate::openapi::RpcRouteOpenApi) -> Self {
        self.openapi = Some(openapi);
        self
    }

    pub fn auth(mut self, auth: &str) -> Result<Self, ConstructionError> {
        self.auth = auth.to_string();
        self.validate_vocabulary()?;
        Ok(self)
    }

    pub fn permissions(mut self, permissions: Vec<String>) -> Self {
        self.permissions = Some(permissions);
        self
    }

    pub fn rbac_mode(mut self, mode: &str) -> Result<Self, ConstructionError> {
        self.rbac_mode = mode.to_string();
        self.validate_vocabulary()?;
        Ok(self)
    }

    pub fn body(mut self, validator: BodyValidatorFn) -> Self {
        self.body = Some(validator);
        self
    }

    pub fn traffic(mut self, traffic: Value) -> Self {
        self.traffic = Some(traffic);
        self
    }

    pub fn mfa(mut self, mfa: Value) -> Self {
        self.mfa = Some(mfa);
        self
    }

    pub fn streaming(mut self, streaming: &str) -> Result<Self, ConstructionError> {
        self.streaming = Some(streaming.to_string());
        self.validate_vocabulary()?;
        Ok(self)
    }

    pub fn body_format(mut self, format: &str) -> Result<Self, ConstructionError> {
        self.body_format = Some(format.to_string());
        self.validate_vocabulary()?;
        Ok(self)
    }

    fn validate_vocabulary(&self) -> Result<(), ConstructionError> {
        if !RPC_METHODS.contains(&self.method.as_str()) {
            return Err(construction_error(format!(
                "RpcRoute method \"{}\" is not in the closed vocabulary: {}",
                self.method,
                RPC_METHODS.join("|")
            )));
        }
        if !RPC_AUTH_KINDS.contains(&self.auth.as_str()) {
            return Err(construction_error(format!(
                "RpcRoute auth \"{}\" is not in the closed vocabulary: {}",
                self.auth,
                RPC_AUTH_KINDS.join("|")
            )));
        }
        if !RPC_RBAC_MODES.contains(&self.rbac_mode.as_str()) {
            return Err(construction_error(format!(
                "RpcRoute rbac_mode \"{}\" is not any|all",
                self.rbac_mode
            )));
        }
        if let Some(streaming) = &self.streaming
            && !RPC_STREAMING_KINDS.contains(&streaming.as_str())
        {
            return Err(construction_error(format!(
                "RpcRoute streaming \"{streaming}\" is not sse"
            )));
        }
        if let Some(format) = &self.body_format
            && !RPC_BODY_FORMATS.contains(&format.as_str())
        {
            return Err(construction_error(format!(
                "RpcRoute body_format \"{format}\" is not form|binary"
            )));
        }
        Ok(())
    }
}

// ── traffic declaration validation ──────────────────────────────────────────

fn traffic_get<'a>(traffic: Option<&'a Value>, key: &str) -> Option<&'a Value> {
    traffic.and_then(|t| t.as_object()).and_then(|o| o.get(key))
}

fn derive_traffic_class(route: &RpcRoute) -> String {
    traffic_get(route.traffic.as_ref(), "class")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .unwrap_or_else(|| {
            if route.auth == "public" {
                "auth-public".to_string()
            } else if route.auth == "api_key" {
                "internal".to_string()
            } else {
                "authed".to_string()
            }
        })
}

fn validate_traffic_declaration(route: &RpcRoute) -> Result<(), ConstructionError> {
    let traffic = route.traffic.as_ref();
    let default_class = if route.auth == "public" {
        "auth-public"
    } else if route.auth == "api_key" {
        "internal"
    } else {
        "authed"
    };
    let traffic_class = traffic_get(traffic, "class")
        .and_then(|v| v.as_str())
        .unwrap_or(default_class);
    if !["auth-public", "authed", "internal", "webhook", "exempt"].contains(&traffic_class) {
        return Err(construction_error(format!(
            "makeRpcRouter: route {} {} declares unknown traffic class \"{traffic_class}\".",
            route.method, route.path
        )));
    }
    let user_key =
        route.traffic_user_key_extractor.is_some() || traffic_get(traffic, "user_key").is_some();
    let ip_only = matches!(traffic_get(traffic, "ip_only"), Some(Value::Bool(true)));
    let exempt_reason = traffic_get(traffic, "exempt_reason").is_some();
    if traffic_class == "exempt" {
        if !exempt_reason {
            return Err(construction_error(format!(
                "makeRpcRouter: route {} {} declares traffic class \"exempt\" without exempt_reason.",
                route.method, route.path
            )));
        }
        if user_key || ip_only {
            return Err(construction_error(format!(
                "makeRpcRouter: route {} {} declares exempt traffic with user_key/ip_only — invalid combination.",
                route.method, route.path
            )));
        }
        return Ok(());
    }
    if exempt_reason {
        return Err(construction_error(format!(
            "makeRpcRouter: route {} {} declares exempt_reason but traffic class is \"{traffic_class}\".",
            route.method, route.path
        )));
    }
    if traffic_class == "auth-public" {
        let body_capable = ["POST", "PUT", "PATCH", "DELETE"].contains(&route.method.as_str());
        let ip_only_declared = matches!(traffic_get(traffic, "ip_only"), Some(Value::Bool(true)));
        if !user_key && !ip_only_declared && body_capable {
            return Err(construction_error(format!(
                "makeRpcRouter: route {} {} is auth-public and body-capable; it must declare traffic.user_key for credential keying or traffic.ip_only explicitly.",
                route.method, route.path
            )));
        }
        if user_key && ip_only {
            return Err(construction_error(format!(
                "makeRpcRouter: route {} {} declares both traffic.user_key and traffic.ip_only — invalid combination.",
                route.method, route.path
            )));
        }
        return Ok(());
    }
    if user_key || ip_only {
        return Err(construction_error(format!(
            "makeRpcRouter: route {} {} declares user_key/ip_only outside auth-public — invalid combination.",
            route.method, route.path
        )));
    }
    Ok(())
}

// ── the router factory ──────────────────────────────────────────────────────

struct CompiledRoute {
    route: RpcRoute,
    regex: regex::Regex,
    param_names: Vec<String>,
}

/// Build a route handler from governed route declarations. Fails fast at
/// construction time on invalid declarations — an endpoint without
/// permissions that isn't explicitly auth:"public" never exists.
/// Router dependency injection — the faithful port of the reference deps
/// mapping. `api_key_port` is a double option: the OUTER marks the presence
/// of the key in the deps mapping (its absence on an api_key route is a
/// construction failure), the INNER is the runtime resolution — a present
/// key whose resolution yields nothing produces the runtime 500
/// AUTH_NOT_INITIALIZED, never a construction error.
/// Extractor closure for traffic user-key keying — receives the extraction
/// input object {body, headers, cookies, query, params} and returns the
/// credential keying token: Ok(None) or Err falls back to ip-only counting,
/// exactly like the reference (extractor failure is inner-caught, logged
/// once, never a denial).
pub type UserKeyExtractorFn =
    std::sync::Arc<dyn Fn(&Value) -> Result<Option<String>, String> + Send + Sync>;

/// Async port closure shape for the traffic rate-limit infrastructure —
/// consume returns the verdict object {allowed, retry_after_sec}; reward is
/// fire-and-forget. Both are the infrastructure lane behind the port.
pub type TrafficPortFn = std::sync::Arc<
    dyn Fn(Value) -> futures_util::future::BoxFuture<'static, Result<Value, String>> + Send + Sync,
>;

#[derive(Clone)]
pub struct TrafficPort {
    pub consume: TrafficPortFn,
    pub reward: TrafficPortFn,
}

#[derive(Clone, Default)]
pub struct RouterDeps {
    pub api_key_port: Option<Option<crate::api_key::ApiKeyPort>>,
    /// Consume port for MFA action authorizations — when absent the default
    /// is honestly unavailable (transient 503), never a silent denial.
    pub mfa_consume: Option<crate::mfa_step_up::MfaConsumeFn>,
    /// Traffic rate-limit port — when absent the chain degrades fail-open,
    /// exactly like the reference raising "traffic port is not initialized"
    /// inside the fail-open try.
    pub traffic_port: Option<TrafficPort>,
}

pub fn make_rpc_router(
    routes: Vec<RpcRoute>,
) -> Result<crate::http_server::RouteHandler, ConstructionError> {
    make_rpc_router_with_deps(routes, None)
}

pub fn make_rpc_router_with_deps(
    routes: Vec<RpcRoute>,
    deps: Option<RouterDeps>,
) -> Result<crate::http_server::RouteHandler, ConstructionError> {
    let mut compiled = Vec::new();
    for route in routes {
        if route.auth != "public"
            && route
                .permissions
                .as_ref()
                .map(|p| p.is_empty())
                .unwrap_or(true)
        {
            return Err(construction_error(format!(
                "makeRpcRouter: route {} {} has no permissions. Every non-public endpoint MUST declare RBAC permissions — use auth: \"public\" only for genuinely unauthenticated routes.",
                route.method, route.path
            )));
        }
        if route.mfa.is_some() && route.auth != "user" {
            return Err(construction_error(format!(
                "makeRpcRouter: route {} {} declares mfa but auth is \"{}\". MFA step-up is bound to an authenticated user and is only legal on auth: \"user\" routes.",
                route.method, route.path, route.auth
            )));
        }
        if route.auth == "api_key"
            && deps
                .as_ref()
                .and_then(|d| d.api_key_port.as_ref())
                .is_none()
        {
            return Err(construction_error(format!(
                "makeRpcRouter: route {} {} uses auth \"api_key\" but no apiKeyPort was provided in router deps.",
                route.method, route.path
            )));
        }
        validate_traffic_declaration(&route)?;
        let (regex, param_names) = compile_path(&route.path)?;
        compiled.push(CompiledRoute {
            route,
            regex,
            param_names,
        });
    }
    let compiled = Arc::new(compiled);
    let deps = Arc::new(deps);

    Ok(Arc::new(move |req: HttpRequest, res: HttpResponse| {
        let compiled = compiled.clone();
        let deps = deps.clone();
        Box::pin(async move {
            let mut res = res;
            let handled = dispatch(&compiled, &deps, &req, &mut res).await?;
            Ok((res, handled))
        })
            as BoxFuture<'static, Result<(HttpResponse, bool), crate::http_server::PipelineError>>
    }))
}

/// urlencoded form decoding — python parse_qsl semantics: '+' decodes to
/// space before percent-decoding, blank values are kept.
fn form_decode(input: &str) -> String {
    percent_decode(&input.replace('+', " "))
}

async fn maybe_reward_traffic(
    traffic_input: &Option<Value>,
    route: &RpcRoute,
    deps: &Option<RouterDeps>,
    res: &HttpResponse,
) {
    let Some(input) = traffic_input else {
        return;
    };
    let has_user_key = input
        .as_object()
        .and_then(|o| o.get("user_key"))
        .map(|v| matches!(v, Value::Str(s) if !s.is_empty()))
        .unwrap_or(false);
    if !has_user_key {
        return;
    }
    let suppressed = matches!(
        traffic_get(route.traffic.as_ref(), "success_reward"),
        Some(Value::Bool(false))
    );
    if suppressed {
        return;
    }
    let status_ok = res.status.map(|s| (200..300).contains(&s)).unwrap_or(false);
    if !status_ok || !res.ended {
        return;
    }
    if let Some(port) = deps.as_ref().and_then(|d| d.traffic_port.clone()) {
        let _ = (port.reward)(input.clone()).await;
    }
}

/// parse_qsl(keep_blank_values=True) — ordered pairs, repetition preserved,
/// blank values kept, percent-decoded with the plus-as-space form rule.
fn parse_query_pairs(query: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        out.push((percent_decode(name), percent_decode(value)));
    }
    out
}

fn parse_query(query: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        out.insert(percent_decode(name), percent_decode(value));
    }
    out
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16)
        {
            out.push(v);
            i += 3;
            continue;
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn headers_to_value(headers: &std::collections::HashMap<String, String>) -> Value {
    let mut obj = primebrick_core::OrderedObject::new();
    for (k, v) in headers {
        obj.insert(k.clone(), Value::string(v.clone()));
    }
    Value::Object(obj)
}

async fn dispatch(
    compiled: &[CompiledRoute],
    deps: &Option<RouterDeps>,
    req: &HttpRequest,
    res: &mut HttpResponse,
) -> Result<bool, crate::http_server::PipelineError> {
    let path = &req.path;
    let found = compiled
        .iter()
        .find(|c| c.regex.is_match(path) && c.route.method == req.method);
    let Some(entry) = found else {
        if !compiled.iter().any(|c| c.regex.is_match(path)) {
            return Ok(false);
        }
        send_router_rfc_error(
            res,
            405,
            "Method Not Allowed",
            &format!("{} not allowed on {}", req.method, path),
            Some("METHOD_NOT_ALLOWED"),
            Some(path),
            Some("LOW"),
            None,
        );
        return Ok(true);
    };

    let route = &entry.route;
    let outcome: Result<(), RouterError> = async {
        // ── Traffic enforcement runs FIRST in the mandatory chain, before
        // auth — and only for the auth-public class; every other class is
        // deferred in the reference itself (never consumed). Fail-open is
        // contractual: any failure inside the chain — extraction input
        // build, config validation, port failure — never denies a request;
        // the explicit deny verdict is the only denial path.
        let traffic_class = derive_traffic_class(route);
        let mut traffic_input: Option<Value> = None;
        if traffic_class == "auth-public" {
            let mut denied = false;
            'chain: {
                let mut user_key: Option<String> = None;
                if let Some(extractor) = &route.traffic_user_key_extractor {
                    let raw_text = if req.body.is_empty() {
                        String::new()
                    } else {
                        match String::from_utf8(req.body.clone()) {
                            Ok(text) => text,
                            Err(_) => break 'chain,
                        }
                    };
                    let mut parsed_body: Option<Value> = None;
                    let mut body_undefined = true;
                    if !raw_text.is_empty() {
                        if let Ok(v) = ext_json_parse(&raw_text) {
                            parsed_body = Some(v);
                            body_undefined = false;
                        }
                        // body_format:"form" keying visibility — the canonical
                        // OAuth shape is urlencoded, never JSON; mirrors the
                        // validation-stage condition byte-for-byte.
                        if body_undefined
                            && route.body_format.as_deref() == Some("form")
                            && !req
                                .headers
                                .get("content-type")
                                .map(|ct| ct.contains("json"))
                                .unwrap_or(false)
                        {
                            let mut form = OrderedObject::new();
                            for pair in raw_text.split('&') {
                                if pair.is_empty() {
                                    continue;
                                }
                                let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
                                form.insert(form_decode(name), Value::string(form_decode(value)));
                            }
                            parsed_body = Some(Value::Object(form));
                            body_undefined = false;
                        }
                    }
                    let body_for_extractor = if body_undefined {
                        Value::Null
                    } else {
                        parsed_body.unwrap_or(Value::Null)
                    };
                    let mut headers_obj = OrderedObject::new();
                    for (k, v) in &req.headers {
                        headers_obj.insert(k.clone(), Value::string(v));
                    }
                    let mut cookies_obj = OrderedObject::new();
                    if let Some(cookie) = req.headers.get("cookie") {
                        for part in cookie.split(';') {
                            let (name, _, value) = {
                                let mut it = part.splitn(2, '=');
                                (it.next().unwrap_or(""), "", it.next().unwrap_or(""))
                            };
                            if !name.trim().is_empty() {
                                cookies_obj.insert(name.trim(), Value::string(value.trim()));
                            }
                        }
                    }
                    let query_str = req.target.split('?').nth(1).unwrap_or("");
                    let mut query_obj = OrderedObject::new();
                    for (k, v) in parse_query(query_str) {
                        query_obj.insert(k, Value::string(v));
                    }
                    let mut params_obj = OrderedObject::new();
                    if let Some(caps) = entry.regex.captures(path) {
                        for (i, name) in entry.param_names.iter().enumerate() {
                            let v = caps
                                .get(i + 1)
                                .map(|m| Value::string(m.as_str()))
                                .unwrap_or(Value::Null);
                            params_obj.insert(name.clone(), v);
                        }
                    }
                    let extraction_input = Value::object([
                        ("body".to_string(), body_for_extractor),
                        ("headers".to_string(), Value::Object(headers_obj)),
                        ("cookies".to_string(), Value::Object(cookies_obj)),
                        ("query".to_string(), Value::Object(query_obj)),
                        ("params".to_string(), Value::Object(params_obj)),
                    ]);
                    // Extractor failure is inner-caught — warn-once in the
                    // reference, ip-only fallback here; never chain-fatal.
                    match extractor(&extraction_input) {
                        Ok(Some(key)) if !key.is_empty() => user_key = Some(key),
                        _ => user_key = None,
                    }
                }
                let shared = match crate::shared_config::get_shared_config() {
                    Ok(v) => v,
                    Err(_) => break 'chain,
                };
                let config = match crate::traffic::read_security_rate_limit_config(&shared) {
                    Ok(c) => c,
                    Err(_) => break 'chain,
                };
                let ip = crate::traffic::derive_traffic_ip_key(
                    req.remote_addr.as_deref(),
                    req.headers.get("x-forwarded-for").map(|s| s.as_str()),
                    &config,
                );
                let input = Value::object([
                    (
                        "traffic_class".to_string(),
                        Value::string(traffic_class.clone()),
                    ),
                    (
                        "route_pattern".to_string(),
                        Value::string(format!("{} {}", route.method, route.path)),
                    ),
                    ("ip_key".to_string(), Value::string(ip.ip_key)),
                    (
                        "user_key".to_string(),
                        match &user_key {
                            Some(k) => Value::string(k),
                            None => Value::Null,
                        },
                    ),
                ]);
                traffic_input = Some(input.clone());
                let Some(port) = deps.as_ref().and_then(|d| d.traffic_port.clone()) else {
                    break 'chain;
                };
                if let Ok(verdict) = (port.consume)(input).await {
                    let allowed = verdict
                        .as_object()
                        .and_then(|o| o.get("allowed"))
                        .and_then(|v| match v {
                            Value::Bool(b) => Some(*b),
                            _ => None,
                        })
                        .unwrap_or(false);
                    if !allowed {
                        let retry = verdict
                            .as_object()
                            .and_then(|o| o.get("retry_after_sec"))
                            .map(|v| match v {
                                Value::Number(n) => format!("{}", *n as i64),
                                Value::Str(s) => s.clone(),
                                _ => "None".to_string(),
                            })
                            .unwrap_or_else(|| "None".to_string());
                        res.headers.push(("Retry-After".to_string(), retry));
                        send_router_rfc_error(
                            res,
                            429,
                            "Too Many Requests",
                            "Rate limit exceeded",
                            Some("rate_limited"),
                            Some(path),
                            Some("MEDIUM"),
                            None,
                        );
                        denied = true;
                    }
                }
            }
            if denied {
                return Ok(());
            }
        }

        // ── Mandatory middleware chain: auth resolution THEN RBAC enforce,
        // before the body parse — auth-public routes skip by construction.
        // Traffic enforcement and MFA live in the same chain order as the
        // reference; their measurement is the dedicated surfaces' scope.
        let mut user: Option<Value> = None;
        if route.auth == "user" {
            let config = crate::auth_gateway::get_auth_config().map_err(|msg| {
                RouterError::Other(crate::http_server::PipelineError::generic(&msg))
            })?;
            let headers_value = headers_to_value(&req.headers);
            match crate::auth_gateway::verify_auth_gateway_resolved(&headers_value, &config).await {
                Ok(u) => user = Some(u),
                Err(e) => {
                    return Err(RouterError::Auth {
                        internal_code: e.internal_code,
                        message: e.message,
                    });
                }
            }
        }
        if route.auth == "api_key" {
            let port = deps
                .as_ref()
                .and_then(|d| d.api_key_port.as_ref())
                .and_then(|inner| inner.clone());
            match port {
                None => {
                    send_router_rfc_error(
                        res,
                        500,
                        "Auth Not Initialized",
                        "Auth dependencies not initialized",
                        Some("AUTH_NOT_INITIALIZED"),
                        Some(&req.path.clone()),
                        None,
                        None,
                    );
                    return Ok(());
                }
                Some(p) => match crate::api_key::verify_api_key(&req.headers, &p).await {
                    Ok(u) => user = Some(u),
                    Err(e) => {
                        return Err(RouterError::Auth {
                            internal_code: e.internal_code,
                            message: e.message,
                        });
                    }
                },
            }
        }
        if let Some(permissions) = &route.permissions {
            let user_value = user.clone().unwrap_or(Value::Null);
            crate::rbac::enforce_rbac(&user_value, permissions, &route.rbac_mode)?;
        }

        if let Some(mfa_spec) = &route.mfa {
            let action = mfa_spec
                .as_object()
                .and_then(|o| o.get("action"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let target_resource = mfa_spec
                .as_object()
                .and_then(|o| o.get("target_resource"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let consume = deps
                .as_ref()
                .and_then(|d| d.mfa_consume.clone())
                .unwrap_or_else(|| {
                    std::sync::Arc::new(|_t, _a, _r| {
                        Box::pin(
                            async move { Err("nats correlation lane not yet ported".to_string()) },
                        )
                            as futures_util::future::BoxFuture<'static, Result<Value, String>>
                    })
                });
            match crate::mfa_step_up::assert_mfa_step_up(
                &req.headers,
                &action,
                &target_resource,
                user.as_ref(),
                &consume,
            )
            .await
            {
                crate::mfa_step_up::MfaOutcome::Ok => {}
                crate::mfa_step_up::MfaOutcome::Required(req_err) => {
                    let mut extra = primebrick_core::OrderedObject::new();
                    extra.insert("mfa_step_up_required", Value::Bool(true));
                    extra.insert("action", Value::string(req_err.action));
                    extra.insert("target_resource", Value::string(req_err.target_resource));
                    send_router_rfc_error(
                        res,
                        403,
                        "Forbidden",
                        "MFA step-up verification required",
                        Some(&req_err.internal_code),
                        Some(&req.path.clone()),
                        None,
                        Some(Value::Object(extra)),
                    );
                    return Ok(());
                }
                crate::mfa_step_up::MfaOutcome::Unavailable(unav) => {
                    send_router_rfc_error(
                        res,
                        503,
                        "Service Unavailable",
                        &unav.message,
                        Some("MFA_CONSUME_UNAVAILABLE"),
                        Some(&req.path.clone()),
                        None,
                        None,
                    );
                    return Ok(());
                }
            }
        }

        // body parse + validation
        let mut body = Value::Null;
        if route.body.is_some() || route.raw_body {
            let raw_text = String::from_utf8_lossy(&req.body).to_string();
            let raw = if route.raw_body {
                Value::string(raw_text)
            } else if req.body.is_empty() {
                Value::Null
            } else {
                ext_json_parse(&raw_text).unwrap_or(Value::Null)
            };
            if let Some(validator) = &route.body {
                body =
                    validator(raw).map_err(|t| RouterError::Validation(to_validation_error(t)))?;
            } else {
                body = raw;
            }
        }

        let captures = entry.regex.captures(path);
        let mut params = Vec::new();
        if let Some(caps) = captures {
            for (i, name) in entry.param_names.iter().enumerate() {
                let value = caps.get(i + 1).map(|m| m.as_str().to_string());
                params.push((name.clone(), value));
            }
        }
        let query_str = req.target.split('?').nth(1).unwrap_or("");
        let query = parse_query(query_str);
        let query_pairs = parse_query_pairs(query_str);

        let is_sse = route.streaming.as_deref() == Some("sse");
        let sse_state =
            std::sync::Arc::new(std::sync::Mutex::new(crate::sse_writer::SseState::default()));
        let res_headers = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let raw_response = std::sync::Arc::new(std::sync::Mutex::new(None));
        let ctx = RpcContext {
            user,
            params,
            query,
            query_pairs,
            body,
            method: req.method.clone(),
            path: req.path.clone(),
            headers: req.headers.clone(),
            sse: if is_sse {
                Some(crate::sse_writer::SseWriter::new(sse_state.clone()))
            } else {
                None
            },
            res_headers: res_headers.clone(),
            raw_response: raw_response.clone(),
        };
        // Mirror the authenticated user into the task-local session so dal
        // writes can call require_actor() for audit stamping — the faithful
        // port of rpc-router.ts:800-824. Public routes run WITHOUT a session
        // by design: require_actor() correctly panics there, exactly like
        // the reference throw. The wrap covers the handler invocation and
        // everything it awaits — never the response finalization above.
        let session = ctx.user.as_ref().map(|u| {
            let client_session_id = ctx
                .headers
                .get("x-client-session")
                .filter(|s| !s.is_empty())
                .cloned();
            crate::session_context::session_from_user(u, client_session_id)
        });
        // Operational request evidence at debug level — the line the
        // telemetry log_level gates: invisible at the default floor, present
        // once the shared config says debug. One line per dispatched
        // request, never per retry or sub-step.
        crate::logger::debug(&format!("rpc {} {}", req.method, req.path));
        let result = if let Some(session) = session {
            crate::session_context::run_with_session(session, (route.handler)(ctx)).await?
        } else {
            (route.handler)(ctx).await?
        };

        {
            let deposited = raw_response.lock().expect("raw response lock").take();
            if let Some(raw) = deposited {
                res.status = Some(raw.status);
                for (k, v) in &raw.headers {
                    res.headers.push((k.clone(), v.clone()));
                }
                res.write(&raw.body);
                res.end(b"");
                return Ok(());
            }
        }

        if is_sse {
            // Streaming finalize — the response head carries the exact SSE
            // header set plus any pre-head custom headers; the buffered
            // frames are the body; the JSON envelope never applies because
            // the status is written here.
            let state = sse_state.lock().expect("sse state lock");
            let customs = res_headers.lock().expect("res headers lock");
            let mut head: Vec<(String, String)> = crate::sse_writer::SSE_HEADERS
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            for (k, v) in customs.iter() {
                head.push((k.clone(), v.clone()));
            }
            res.status = Some(200);
            for (k, v) in head {
                res.headers.push((k, v));
            }
            let buffer = state.buffer.clone();
            drop(state);
            drop(customs);
            res.write(&buffer);
            res.end(b"");
            return Ok(());
        }

        // success envelope — control shapes only when the handler hasn't
        // already written a status through the response shell.
        if res.status.is_none() {
            let control = result.as_object();
            let control_kind = control
                .and_then(|o| o.get("_control"))
                .and_then(|v| v.as_str());
            if control_kind == Some("redirect")
                && control
                    .and_then(|o| o.get("url"))
                    .and_then(|v| v.as_str())
                    .is_some()
            {
                let url = control
                    .and_then(|o| o.get("url"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let status = control
                    .and_then(|o| o.get("status"))
                    .and_then(|v| match v {
                        Value::Number(n) => Some(*n as u16),
                        _ => None,
                    })
                    .unwrap_or(302);
                res.write_head(status, &[("location", url)]);
                res.end(b"");
            } else if control_kind == Some("response") {
                let status = control
                    .and_then(|o| o.get("status"))
                    .and_then(|v| match v {
                        Value::Number(n) => Some(*n as u16),
                        _ => None,
                    })
                    .unwrap_or(200);
                let body_val = control
                    .and_then(|o| o.get("body"))
                    .cloned()
                    .unwrap_or(Value::Null);
                res.write_head(status, &[("content-type", "application/json")]);
                res.end(ext_json_stringify(&body_val, None).as_bytes());
            } else {
                res.write_head(200, &[("content-type", "application/json")]);
                res.end(ext_json_stringify(&result, None).as_bytes());
            }
        }
        // Success reward — the rate-limit user bucket resets on a 2xx with
        // an extracted user_key unless the declaration suppresses it (designs
        // answering 200 {"verified":false}). Reward failure is fail-open,
        // never a denial.
        maybe_reward_traffic(&traffic_input, route, deps, res).await;
        Ok(())
    }
    .await;

    match outcome {
        Ok(()) => Ok(true),
        Err(err) => {
            match err {
                RouterError::Auth {
                    internal_code,
                    message,
                } => {
                    send_router_rfc_error(
                        res,
                        401,
                        "Unauthorized",
                        &message,
                        Some(&internal_code),
                        Some(path),
                        None,
                        None,
                    );
                }
                RouterError::RbacDenied { .. } => {
                    send_router_rfc_error(
                        res,
                        403,
                        "Forbidden",
                        "Insufficient permissions",
                        Some("RBAC_PERMISSION_DENIED"),
                        Some(path),
                        None,
                        None,
                    );
                }
                RouterError::Validation(verr) => {
                    send_router_rfc_error(
                        res,
                        400,
                        "Validation Error",
                        &verr.message,
                        Some(&verr.internal_code),
                        Some(path),
                        Some("HIGH"),
                        verr.extra,
                    );
                }
                RouterError::Other(perr) => return Err(perr),
            }
            Ok(true)
        }
    }
}
