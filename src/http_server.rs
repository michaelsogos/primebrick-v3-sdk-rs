//! Microservice HTTP server — port of the fabric http-server-boot contract.
//!
//! axum is the TRANSPORT shell only (D-RS9): one fallback handler feeds the
//! closed pipeline — health gate, provenance gate, route dispatch, error
//! boundary. All behavioral logic lives here in portable form; the wire is
//! ext-json core-rs, never serde. The wire behavior IS the contract measured
//! by golden/http-server-boot:
//! - GET /health is public BY CONSTRUCTION (before any gate), 200/503 by checks
//! - internal provenance gate (enforce / verify-if-present / off) rejects
//!   unsigned traffic and cleartext-identity injection with the exact
//!   RFC-7807 problem shape
//! - unmatched routes answer the exact RFC-7807 404
//! - handler crashes map to typed RFC-7807 errors (internal_code passthrough)

use std::collections::HashMap;
use std::sync::Arc;

use futures_util::future::BoxFuture;
use primebrick_core::{OrderedObject, Value, ext_json_stringify};

use crate::http_signing::{
    SIGNING_HEADER_SERVICE, is_sensitive_internal_header, verify_internal_request,
};
use crate::instance_identity::get_instance_id;
use crate::nonce_cache::is_nonce_replay;

// ── health check ────────────────────────────────────────────────────────────

pub type PingFn = Arc<dyn Fn() -> BoxFuture<'static, bool> + Send + Sync>;
pub type CheckFn = Arc<dyn Fn() -> BoxFuture<'static, Result<Value, String>> + Send + Sync>;

/// DB-agnostic health aggregation — db ping port plus named custom checks.
/// A throwing check is captured as data, never a crash.
pub struct HealthCheck {
    pub db_ping: PingFn,
    pub custom_checks: Vec<(String, CheckFn)>,
}

impl HealthCheck {
    async fn check_db(&self) -> Value {
        let ok = (self.db_ping)().await;
        Value::object([("ok".to_string(), Value::Bool(ok))])
    }

    async fn run_all(&self) -> OrderedObject {
        let mut results = OrderedObject::new();
        results.insert("db", self.check_db().await);
        for (name, check) in &self.custom_checks {
            let value = match check().await {
                Ok(v) => v,
                Err(e) => Value::object([
                    ("ok".to_string(), Value::Bool(false)),
                    (
                        "error".to_string(),
                        Value::string(if e.is_empty() { "Unknown error" } else { &e }),
                    ),
                ]),
            };
            results.insert(name, value);
        }
        results
    }

    async fn to_response(
        &self,
        service: &str,
        version: &str,
        url: Option<&str>,
    ) -> (bool, OrderedObject) {
        let checks = self.run_all().await;
        let ok = checks.iter().all(|(_, c)| {
            c.as_object()
                .and_then(|o| o.get("ok"))
                .map(|v| matches!(v, Value::Bool(true)))
                .unwrap_or(false)
        });
        let mut out = OrderedObject::new();
        out.insert("ok", Value::Bool(ok));
        out.insert("service", Value::string(service));
        out.insert("version", Value::string(version));
        if let Some(url) = url {
            out.insert("url", Value::string(url));
        }
        out.insert("checks", Value::Object(checks));
        (ok, out)
    }
}

// ── request/response abstractions ───────────────────────────────────────────

#[derive(Clone)]
pub struct HttpRequest {
    pub method: String,
    /// The full target including query string — the signature commits to it.
    pub target: String,
    /// Lowercase keys, exact single values — HTTP header case-insensitivity
    /// is normalized at the transport edge by construction.
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
    pub path: String,
    /// The peer socket address as seen by the transport edge — the traffic
    /// chain's ip-key derivation input. None when the transport cannot
    /// provide it; the derivation canonicalizes that to "unknown" exactly
    /// like the reference.
    pub remote_addr: Option<String>,
}

impl HttpRequest {
    pub fn new(
        method: &str,
        target: &str,
        headers: HashMap<String, String>,
        body: Vec<u8>,
    ) -> Self {
        let path = target.split('?').next().unwrap_or(target).to_string();
        Self {
            method: method.to_string(),
            target: target.to_string(),
            headers,
            body,
            path,
            remote_addr: None,
        }
    }
}

/// Buffered response — route handlers write through write_head/end,
/// mirroring the reference protocol so the route factory ports cleanly.
#[derive(Default)]
pub struct HttpResponse {
    pub status: Option<u16>,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub ended: bool,
}

impl HttpResponse {
    pub fn write(&mut self, chunk: &[u8]) {
        if !self.ended {
            self.body.extend_from_slice(chunk);
        }
    }

    pub fn write_head(&mut self, status: u16, headers: &[(&str, &str)]) {
        self.status = Some(status);
        for (k, v) in headers {
            self.headers.push((k.to_string(), v.to_string()));
        }
    }

    pub fn end(&mut self, body: &[u8]) {
        if !self.ended {
            self.body.extend_from_slice(body);
            self.ended = true;
        }
    }
}

// ── errors ──────────────────────────────────────────────────────────────────

/// The error shape flowing through the pipeline — handlers raise typed
/// failures carrying the contractual attributes: internal_code (the AuthError
/// taxonomy), status override, type name (the title of the crash mapping).
#[derive(Debug, Clone)]
pub struct PipelineError {
    pub type_name: String,
    pub message: String,
    pub internal_code: Option<String>,
    pub status: Option<u16>,
    /// The dal wire DETAIL payload (pg_raise jsonb as Value::Str) carried
    /// lossless from the service layer — the crash boundary hands it to
    /// map_dal_error, which parses it once. Never inspected in transit.
    pub detail: Option<Value>,
}

impl PipelineError {
    pub fn generic(message: &str) -> Self {
        Self {
            type_name: "Error".to_string(),
            message: message.to_string(),
            internal_code: None,
            status: None,
            detail: None,
        }
    }
}

pub type RouteHandler = Arc<
    dyn Fn(
            HttpRequest,
            HttpResponse,
        ) -> BoxFuture<'static, Result<(HttpResponse, bool), PipelineError>>
        + Send
        + Sync,
>;

// ── RFC-7807 ────────────────────────────────────────────────────────────────

/// RFC-7807 problem details — same structure as the reference: key order
/// type/title/status/detail/instance/internal_code/severity, optional keys
/// present only when set, ext-json encoded.
pub fn rfc_error_body(
    status: u16,
    title: &str,
    detail: &str,
    internal_code: Option<&str>,
    instance: Option<&str>,
    severity: Option<&str>,
) -> String {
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
    if let Some(severity) = severity {
        body.insert("severity", Value::string(severity));
    }
    ext_json_stringify(&Value::Object(body), None)
}

fn send_rfc_error(
    res: &mut HttpResponse,
    status: u16,
    title: &str,
    detail: &str,
    internal_code: Option<&str>,
    instance: Option<&str>,
    severity: Option<&str>,
) {
    let body = rfc_error_body(status, title, detail, internal_code, instance, severity);
    res.write_head(status, &[("content-type", "application/json")]);
    res.end(body.as_bytes());
}

// ── the closed pipeline ─────────────────────────────────────────────────────

pub struct ServerConfig {
    pub service_name: String,
    pub service_version: String,
    pub service_url: Option<String>,
    pub health_check: Option<HealthCheck>,
    pub route_handler: Option<RouteHandler>,
    pub identity_exempt_paths: Vec<String>,
    pub internal_provenance: String,
}

fn now_ms() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64() * 1000.0)
        .unwrap_or(0.0)
}

/// The behavioral seam — the SERVER span of the reference contract
/// (http-server.ts:109-121) wraps the whole pipeline here, the one place
/// every inbound request crosses regardless of transport. The parent is
/// extracted from the inbound headers: the distributed chain continues
/// across the wire boundary, never restarts.
pub async fn handle_request(config: &ServerConfig, req: &mut HttpRequest, res: &mut HttpResponse) {
    use opentelemetry::context::FutureExt as _;

    let parent_cx = crate::telemetry::extract_context(&req.headers);
    // the reference attribute forms (http-server.ts:114-120): the query
    // carries url.search semantics — leading question mark, absent when
    // empty.
    let query = req.target.split_once('?').and_then(|(_, q)| {
        if q.is_empty() {
            None
        } else {
            Some(format!("?{q}"))
        }
    });
    let mut attributes = vec![
        opentelemetry::KeyValue::new("http.request.method", req.method.clone()),
        opentelemetry::KeyValue::new("url.path", req.path.clone()),
        opentelemetry::KeyValue::new("service.name", config.service_name.clone()),
    ];
    if let Some(q) = query {
        attributes.push(opentelemetry::KeyValue::new("url.query", q));
    }
    let span = crate::telemetry::start_platform_span_with_parent(
        format!("{} {}", req.method, req.path),
        opentelemetry::trace::SpanKind::Server,
        attributes,
        &parent_cx,
    );

    // the pipeline runs INSIDE the span context — the rust mirror of the
    // reference's context.with wrapping (http-server.ts:163): every
    // downstream emission parents here automatically, invisible to the
    // route handlers.
    match &span {
        crate::telemetry::PlatformSpan::Live(cx) => {
            handle_request_inner(config, req, res)
                .with_context(cx.clone())
                .await;
        }
        crate::telemetry::PlatformSpan::Nop => {
            handle_request_inner(config, req, res).await;
        }
    }

    // the reference finish listener (http-server.ts:153-157): the status
    // code rides as an attribute always, >= 500 marks ERROR.
    let status = res.status.unwrap_or(500);
    span.set_attribute("http.response.status_code", status as i64);
    if status >= 500 {
        span.set_error("response status >= 500");
    }
    span.end();
}

/// The behavioral core — pure pipeline, zero transport. Transport shells
/// (axum today) feed it method/target/headers/body and flush the buffered
/// response. Never the reverse.
async fn handle_request_inner(
    config: &ServerConfig,
    req: &mut HttpRequest,
    res: &mut HttpResponse,
) {
    // Health endpoint — public BY CONSTRUCTION, before every gate.
    if req.path == "/health" && req.method == "GET" {
        if let Some(health) = &config.health_check {
            let (ok, payload) = health
                .to_response(
                    &config.service_name,
                    &config.service_version,
                    config.service_url.as_deref(),
                )
                .await;
            let mut body = payload;
            body.insert("instance_id", Value::string(get_instance_id()));
            res.write_head(
                if ok { 200 } else { 503 },
                &[("content-type", "application/json")],
            );
            res.end(ext_json_stringify(&Value::Object(body), None).as_bytes());
        } else {
            let mut body = OrderedObject::new();
            body.insert("ok", Value::Bool(true));
            body.insert("service", Value::string(&config.service_name));
            body.insert("version", Value::string(&config.service_version));
            match &config.service_url {
                Some(url) => body.insert("url", Value::string(url)),
                None => body.insert("url", Value::Null),
            }
            body.insert("instance_id", Value::string(get_instance_id()));
            body.insert("checks", Value::Object(OrderedObject::new()));
            res.write_head(200, &[("content-type", "application/json")]);
            res.end(ext_json_stringify(&Value::Object(body), None).as_bytes());
        }
        return;
    }

    // Internal provenance gate.
    if config.internal_provenance != "off" {
        let exempt = config
            .identity_exempt_paths
            .iter()
            .filter_map(|p| regex::Regex::new(p).ok())
            .any(|r| r.is_match(&req.path));
        if !exempt {
            let has_signature = req.headers.contains_key(SIGNING_HEADER_SERVICE);
            let has_cleartext_identity = req.headers.keys().any(|h| h.starts_with("x-user-"));
            if !has_signature {
                if config.internal_provenance == "enforce" || has_cleartext_identity {
                    send_rfc_error(
                        res,
                        401,
                        "Unauthorized",
                        "Internal request missing proof-of-possession signature",
                        Some("AUTH_SIGNATURE_MISSING"),
                        Some(&req.path),
                        Some("HIGH"),
                    );
                    return;
                }
            } else {
                let headers_snapshot = req.headers.clone();
                let get_header = |name: &str| headers_snapshot.get(name).cloned();
                let verified = verify_internal_request(
                    &req.method,
                    &req.target,
                    if req.body.is_empty() {
                        None
                    } else {
                        Some(req.body.as_slice())
                    },
                    get_header,
                    is_nonce_replay,
                    now_ms(),
                );
                match verified {
                    Err(err) => {
                        send_rfc_error(
                            res,
                            401,
                            "Unauthorized",
                            "Internal request signature verification failed",
                            Some(&err.internal_code),
                            Some(&req.path),
                            Some("HIGH"),
                        );
                        return;
                    }
                    Ok(v) => {
                        // Strip ANY cleartext sensitive headers — never legitimate
                        // on internal hops; then the unsealed identity re-enters
                        // the header surface, lowercase.
                        let sensitive: Vec<String> = req
                            .headers
                            .keys()
                            .filter(|h| is_sensitive_internal_header(h))
                            .cloned()
                            .collect();
                        for name in sensitive {
                            req.headers.remove(&name);
                        }
                        for (name, value) in v.sensitive_headers {
                            req.headers.insert(name.to_lowercase(), value);
                        }
                    }
                }
            }
        }
    }

    if let Some(handler) = &config.route_handler {
        let mut req_clone = HttpRequest::new(
            &req.method,
            &req.target,
            req.headers.clone(),
            req.body.clone(),
        );
        req_clone.remote_addr = req.remote_addr.clone();
        let res_shell = HttpResponse::default();
        match handler(req_clone, res_shell).await {
            Ok((handled_res, handled)) => {
                if handled {
                    res.status = handled_res.status;
                    res.headers = handled_res.headers;
                    res.body = handled_res.body;
                    res.ended = handled_res.ended;
                    return;
                }
            }
            Err(err) => {
                return crash_mapping(res, &req.path, err);
            }
        }
    }

    send_rfc_error(
        res,
        404,
        "Not Found",
        &format!("No route matched {} {}", req.method, req.path),
        Some("ROUTE_NOT_FOUND"),
        Some(&req.path),
        Some("LOW"),
    );
}

/// The crash boundary — the DAL error mapper runs BEFORE the crash-mapping
/// fallback, mirror of the reference http-server.ts catch (:225): errors
/// carrying dal attributes (ERR-class codes + the pg_raise detail payload)
/// are served as typed RFC 7807 responses — never re-wrapped, never 500/401.
/// The mapper's None outcome (not a dal-owned code) is what falls through.
fn crash_mapping(res: &mut HttpResponse, path: &str, err: PipelineError) {
    if let Some(mapped) = crate::dal_error_mapper::map_dal_error(
        &crate::dal_error_mapper::DalErrorFact {
            message: err.message.clone(),
            code: err.internal_code.clone(),
            detail: err.detail.clone(),
        },
        Some(path),
    ) {
        res.write_head(
            mapped.status as u16,
            &[("content-type", "application/json")],
        );
        res.end(ext_json_stringify(&mapped.body, None).as_bytes());
        return;
    }
    let status = err.status.unwrap_or(if err.internal_code.is_some() {
        401
    } else {
        500
    });
    let severity = if status >= 500 { "HIGH" } else { "MEDIUM" };
    let detail = if err.message.is_empty() {
        "An unexpected error occurred"
    } else {
        &err.message
    };
    send_rfc_error(
        res,
        status,
        &err.type_name,
        detail,
        err.internal_code.as_deref().or(Some("INTERNAL_ERROR")),
        Some(path),
        Some(severity),
    );
}

// ── transport: axum shell ───────────────────────────────────────────────────

pub struct MicroserviceHttpServer {
    pub port: u16,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl MicroserviceHttpServer {
    pub async fn close(mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

/// Create the microservice HTTP server — wire behavior measured by the
/// http-server-boot golden surface. Port 0 means OS-assigned.
pub async fn create_http_server(
    port: u16,
    config: ServerConfig,
) -> Result<MicroserviceHttpServer, String> {
    let config = Arc::new(config);
    let app = axum::Router::new().fallback(
        move |axum::extract::ConnectInfo(addr): axum::extract::ConnectInfo<
            std::net::SocketAddr,
        >,
              req: axum::extract::Request| {
            let config = config.clone();
            async move {
                let remote_addr = addr.ip().to_string();
                let method = req.method().to_string();
                let target = req
                    .uri()
                    .path_and_query()
                    .map(|pq| pq.as_str().to_string())
                    .unwrap_or_else(|| req.uri().path().to_string());
                let mut headers = HashMap::new();
                for (name, value) in req.headers() {
                    if let Ok(v) = value.to_str() {
                        headers.insert(name.as_str().to_lowercase(), v.to_string());
                    }
                }
                let body = match axum::body::to_bytes(req.into_body(), 1024 * 1024).await {
                    Ok(b) => b.to_vec(),
                    Err(_) => Vec::new(),
                };
                let mut http_req = HttpRequest::new(&method, &target, headers, body);
                http_req.remote_addr = Some(remote_addr);
                let mut http_res = HttpResponse::default();
                handle_request(&config, &mut http_req, &mut http_res).await;

                let status = http_res.status.unwrap_or(500);
                let mut builder = axum::response::Response::builder().status(status);
                for (k, v) in &http_res.headers {
                    builder = builder.header(k, v);
                }
                builder
                    .body(axum::body::Body::from(http_res.body))
                    .unwrap_or_else(|_| axum::response::Response::new(axum::body::Body::empty()))
            }
        },
    );

    // One bind-host policy for the whole stack — byte port of the reference
    // resolveHttpBindHost (http-server.ts:74-94): `0.0.0.0` under
    // NODE_ENV=production (containers/LB need a reachable IPv4 socket —
    // docker port-forwards arrive at eth0, never at the container loopback),
    // `127.0.0.1` otherwise (dev services never leave the loopback).
    // RS-W43 pilot catch: the golden fixture shares the prober's network
    // namespace, so the hardcoded loopback was invisible to conformance —
    // exactly the gap class the real-stack pilot exists for.
    let host = if std::env::var("NODE_ENV").ok().as_deref() == Some("production") {
        "0.0.0.0"
    } else {
        "127.0.0.1"
    };
    let listener = tokio::net::TcpListener::bind((host, port))
        .await
        .map_err(|e| format!("bind failed: {e}"))?;
    let bound_port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            let _ = rx.await;
        })
        .await;
    });
    Ok(MicroserviceHttpServer {
        port: bound_port,
        shutdown: Some(tx),
        task: Some(task),
    })
}
