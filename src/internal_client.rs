//! Internal HTTP client — the ONLY legal way to call another Primebrick
//! service over HTTP (service→service inside the fabric).
//!
//! Byte-faithful port of the reference `internal-client.ts` core contract:
//! `internal_fetch` force-injects the caller's service-identity headers
//! (the User-Agent stamp — observability identity; trust itself is the
//! proof-of-possession signature applied below) AFTER the caller's own
//! headers so they can never be overridden or spoofed, seals the sensitive
//! headers into the signed blob, signs the request with the fabric HMAC
//! chain, and only then puts bytes on the wire.
//!
//! Fail-closed by construction: no configured provider → every call errors
//! BEFORE anything reaches the wire; no vault key material → the signing
//! chain itself refuses (http_signing.rs:302). Bypassing this client is
//! pointless — a raw unsigned call would be rejected by the callee's
//! identity gate anyway.
//!
//! Known deviation from the reference, recorded not hidden: the TS client
//! also emits an OTel CLIENT span per hop. The rust lane has no telemetry
//! plane yet — when it lands, the span seam belongs here.

use std::sync::{Arc, OnceLock};

use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;

use crate::http_signing::{is_sensitive_internal_header, sign_internal_request};

/// The identity-header producer registered once at boot — the reference
/// shape: microservices wire it automatically in createMicroservice.
pub type InternalIdentityProvider = Arc<dyn Fn() -> Vec<(String, String)> + Send + Sync>;

struct ClientConfig {
    service_code: String,
    provider: InternalIdentityProvider,
}

static CLIENT_CONFIG: OnceLock<ClientConfig> = OnceLock::new();

/// Register the identity provider once at boot — `create_microservice`
/// wires it automatically, exactly like the reference. The service code is
/// explicit because the rust lane has no ambient service-identity global:
/// the boot KNOWS who it is and says so.
pub fn configure_internal_client(service_code: &str, provider: InternalIdentityProvider) {
    // OnceLock::set is idempotent-tolerant by construction — a second boot
    // in the same process (test harness shape) keeps the first registration,
    // exactly like the reference provider overwrite is a no-op in practice.
    let _ = CLIENT_CONFIG.set(ClientConfig {
        service_code: service_code.to_string(),
        provider,
    });
}

/// The configured identity headers, or None when unconfigured — one
/// provider feeds both transports (the NATS layer stamps the same identity
/// onto published messages, reference byte-contract).
pub fn internal_identity_headers() -> Option<Vec<(String, String)>> {
    CLIENT_CONFIG.get().map(|c| (c.provider)())
}

#[derive(Debug)]
pub struct InternalFetchError {
    pub message: String,
}

impl std::fmt::Display for InternalFetchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}
impl std::error::Error for InternalFetchError {}

fn fetch_error(message: impl Into<String>) -> InternalFetchError {
    InternalFetchError {
        message: message.into(),
    }
}

/// The response of an internal call — status plus byte-exact body, the
/// shape the avalon client consumes. Internal payloads are small control
/// planes or governed byte streams; buffering is the contract, exactly like
/// the reference (`await res.arrayBuffer()`).
pub struct InternalResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

impl InternalResponse {
    pub fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

/// The pooled client — one per process, lazy. hyper-util's legacy client is
/// the canonical HTTP/1.1 pooled transport; the fabric is plaintext-internal
/// by deliberate design (D-RS15: wire defense is the application-level
/// signature, never transport TLS inside the docker network).
fn shared_client()
-> &'static Client<hyper_util::client::legacy::connect::HttpConnector, Full<Bytes>> {
    static CLIENT: OnceLock<
        Client<hyper_util::client::legacy::connect::HttpConnector, Full<Bytes>>,
    > = OnceLock::new();
    CLIENT.get_or_init(|| Client::builder(TokioExecutor::new()).build_http())
}

/// `fetch` with the caller's service-identity headers force-injected and
/// the fabric proof-of-possession signature applied — the ONLY legal way
/// to call another Primebrick service over HTTP.
///
/// `body` is bytes-or-nothing, exactly like the reference constraint:
/// internal calls pass string/Buffer bodies because streams cannot be
/// hashed without consuming them.
pub async fn internal_fetch(
    method: &str,
    url: &str,
    caller_headers: &[(String, String)],
    body: Option<&[u8]>,
) -> Result<InternalResponse, InternalFetchError> {
    let Some(config) = CLIENT_CONFIG.get() else {
        return Err(fetch_error(
            "internal_fetch: internal HTTP client not configured —              create_microservice() boot must wire configure_internal_client() first",
        ));
    };

    // identity always wins over caller-supplied headers — the reference
    // ordering contract: caller first, identity overwrite after.
    let mut headers: Vec<(String, String)> = caller_headers.to_vec();
    for (name, value) in (config.provider)() {
        headers.retain(|(n, _)| !n.eq_ignore_ascii_case(&name));
        headers.push((name, value));
    }

    // sensitive headers travel ONLY inside the sealed blob — they are
    // extracted from the wire surface and sealed+signed, never emitted
    // as plaintext headers.
    let mut sensitive: Vec<(String, String)> = Vec::new();
    headers.retain(|(n, v)| {
        if is_sensitive_internal_header(n) {
            sensitive.push((n.clone(), v.clone()));
            false
        } else {
            true
        }
    });

    // path + query is the signed surface — the reference signs
    // `u.pathname + u.search`, never the absolute url.
    let parsed = hyper::Uri::try_from(url)
        .map_err(|e| fetch_error(format!("internal_fetch: malformed url {url}: {e}")))?;
    let path_and_query = parsed
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());

    let method_upper = method.to_uppercase();
    let signed = sign_internal_request(
        &config.service_code,
        &method_upper,
        &path_and_query,
        body,
        if sensitive.is_empty() {
            None
        } else {
            Some(sensitive.as_slice())
        },
        None,
        None,
    )
    .map_err(|e| fetch_error(format!("internal_fetch: signing refused — {}", e.message)))?;
    headers.extend(signed);

    // the telemetry seam — the CLIENT span of the reference contract
    // (internal-client.ts:114-121): name `METHOD /path`, kind CLIENT, the
    // four attributes. Trace context is transport metadata, NEVER signed
    // payload — the injection happens here, AFTER the signing.
    let path_only = parsed.path().to_string();
    let host = parsed.host().unwrap_or_default().to_string();
    let span = crate::telemetry::start_platform_span(
        format!("{method_upper} {path_only}"),
        opentelemetry::trace::SpanKind::Client,
        vec![
            opentelemetry::KeyValue::new("http.request.method", method_upper.clone()),
            opentelemetry::KeyValue::new("url.full", url.to_string()),
            opentelemetry::KeyValue::new("server.address", host),
            opentelemetry::KeyValue::new("url.path", path_only),
        ],
    );
    span.inject(|name, value| headers.push((name, value)));

    let mut builder = hyper::Request::builder()
        .method(method_upper.as_str())
        .uri(parsed);
    for (name, value) in &headers {
        builder = builder.header(name, value);
    }
    let request = builder
        .body(Full::new(Bytes::copy_from_slice(body.unwrap_or(&[]))))
        .map_err(|e| fetch_error(format!("internal_fetch: request build: {e}")))?;

    let response = match shared_client().request(request).await {
        Ok(r) => r,
        Err(e) => {
            span.set_error("transport failure");
            span.end();
            return Err(fetch_error(format!(
                "internal_fetch: transport failure toward {url}: {e}"
            )));
        }
    };
    let status = response.status().as_u16();
    // the reference status contract (internal-client.ts:136-137): the
    // response code rides as an attribute always; >= 500 marks ERROR.
    span.set_attribute("http.response.status_code", status as i64);
    if status >= 500 {
        span.set_error("response status >= 500");
    }
    let collected = match response.into_body().collect().await {
        Ok(c) => c,
        Err(e) => {
            span.set_error("response body read failure");
            span.end();
            return Err(fetch_error(format!(
                "internal_fetch: response body read: {e}"
            )));
        }
    };
    span.end();
    Ok(InternalResponse {
        status,
        body: collected.to_bytes().to_vec(),
    })
}
