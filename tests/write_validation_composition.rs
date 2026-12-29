//! write_validation_composition — RS-W56 definitive spec (RED first).
//!
//! The end-user contract measured here: a write that violates the field rules
//! derived from the entity meta MUST be refused by the real router with the
//! exact validation envelope — in BOTH compositions the reference wires:
//!
//!   1. no hand schema declared → the meta-derived validator IS the body
//!      validator (entity-router.js:749 `schemas?.createBody ??
//!      entityFieldValidator(config.meta)`), strict envelope included;
//!   2. hand schema declared → the schema wins shape, but
//!      assertDerivedEntityFields runs on the RAW wire entity after it —
//!      meta-derived invariants can never be bypassed by declaring a schema
//!      (entity-router.js:754-760);
//!   3. update is the same with partial semantics (entity-router.js:880-890);
//!   4. the bulk uniform set obeys the same invariants
//!      (entity-router.js:265 — assertDerivedEntityFields partial on `set`).
//!
//! The router is invoked server-less through the REAL pipeline (the same
//! idiom as the conformance testees): fabricated request, real auth gateway,
//! real RBAC chain, real validation composition — never a reimplementation.

use std::collections::HashMap;
use std::sync::Arc;

use futures_util::future::BoxFuture;
use primebrick_core::{OrderedObject, Value, ext_json_parse, ext_json_stringify};
use primebrick_sdk::entity_router::{
    EntitySchemas, EntityService, RouterConfig, make_entity_router,
};
use primebrick_sdk::http_server::{HttpRequest, HttpResponse, RouteHandler};
use primebrick_sdk::rpc_router::RouterError;

// ─── fixture meta — deterministic derived rules ─────────────────────────────
// `name` non-nullable (required on create, vacuous when absent in partial),
// `contact_email` format email — both predicates conformance-green in the
// field-value-validation surface, so a violation is binary truth.
fn fixture_meta() -> Value {
    ext_json_parse(
        r#"{
        "entity": "spec_item",
        "translation_key": "spec_item",
        "uid": "uuid",
        "columns": [
          {"key": "uuid", "type": "uuid", "order": -1},
          {"key": "name", "type": "string", "nullable": false, "order": 10},
          {"key": "contact_email", "type": "string", "format": "email", "order": 20}
        ]
    }"#,
    )
    .expect("fixture meta parse")
}

fn op_ok(v: Value) -> BoxFuture<'static, Result<Value, RouterError>> {
    Box::pin(async move { Ok(v) })
}

fn recording_service() -> (EntityService, Arc<std::sync::atomic::AtomicUsize>) {
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counting = move |v: Value, counter: Arc<std::sync::atomic::AtomicUsize>| {
        counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        op_ok(v)
    };
    let c1 = calls.clone();
    let c2 = calls.clone();
    let c3 = calls.clone();
    let c4 = calls.clone();
    let svc = EntityService {
        create: Some(Arc::new(move |v| counting(v, c1.clone()))),
        update: Some(Arc::new(move |a: (String, Value)| {
            let c2 = c2.clone();
            c2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async move { Ok(a.1) }) as BoxFuture<'static, Result<Value, RouterError>>
        })),
        bulk_update: Some(Arc::new(move |v| {
            let counter = c3.clone();
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            op_ok(v)
        })),
        delete: Some(Arc::new(move |_a: (String, i64, Option<Value>)| {
            let counter = c4.clone();
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async move { Ok(Value::Null) })
                as BoxFuture<'static, Result<Value, RouterError>>
        })),
        ..Default::default()
    };
    (svc, calls)
}

fn fixture_auth_config() -> Value {
    let mut gateway = OrderedObject::new();
    gateway.insert("headers", Value::object([]));
    let mut oidc = OrderedObject::new();
    oidc.insert("client_id", Value::string("fixture"));
    let mut root = OrderedObject::new();
    root.insert("mode", Value::string("gateway"));
    root.insert("roles_path", Value::string("roles"));
    root.insert("oidc", Value::Object(oidc));
    root.insert("gateway", Value::Object(gateway));
    root.insert("enable_email_verification_check", Value::Bool(false));
    root.insert("enable_webauthn", Value::Bool(false));
    root.insert("passkey_required", Value::Bool(false));
    root.insert("enable_mfa", Value::Bool(false));
    Value::Object(root)
}

fn admin_headers() -> HashMap<String, String> {
    let mut h = HashMap::new();
    h.insert("content-type".to_string(), "application/json".to_string());
    h.insert(
        "x-user-id".to_string(),
        "018e4f2a-0000-7000-8000-0000000000ad".to_string(),
    );
    h.insert(
        "x-user-email".to_string(),
        "admin@fixture.example".to_string(),
    );
    h.insert("x-user-name".to_string(), "Fixture Admin".to_string());
    h.insert("x-user-roles".to_string(), "admin".to_string());
    h.insert("x-user-idp-code".to_string(), "fixture-idp".to_string());
    h.insert("x-user-permissions".to_string(), "".to_string());
    h.insert("x-user-is-admin".to_string(), "true".to_string());
    h.insert("x-user-is-system".to_string(), "false".to_string());
    h
}

struct Rig {
    runtime: tokio::runtime::Runtime,
    handler: RouteHandler,
}

fn build_rig(with_hand_schema: bool) -> Rig {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    primebrick_sdk::auth_gateway::init_auth_config(Arc::new(move || {
        Box::pin(async move { fixture_auth_config() }) as BoxFuture<'static, Value>
    }));
    runtime
        .block_on(async { primebrick_sdk::auth_gateway::load_auth_config().await })
        .expect("auth config load");

    let (service, _calls) = recording_service();
    let write = vec!["_authenticated_admin".to_string()];
    let read = vec!["_authenticated_user".to_string()];
    let cfg = RouterConfig {
        entity_name: "spec_item".to_string(),
        service_auditable: false,
        service_clonable: false,
        permissions: vec![
            ("meta".to_string(), Some(read.clone())),
            ("list".to_string(), Some(read.clone())),
            ("get".to_string(), Some(read.clone())),
            ("create".to_string(), Some(write.clone())),
            ("update".to_string(), Some(write.clone())),
            ("delete".to_string(), Some(write.clone())),
            ("bulkUpdate".to_string(), Some(write.clone())),
        ],
        duplicate_disabled: false,
        meta: fixture_meta(),
        custom_ops: vec![],
        dict_facet: None,
        relation_facet: None,
        export: None,
    };
    // The hand schema accepts EVERYTHING shaped {entity} — deliberately lax,
    // so the only possible rejection is the derived-rules composition: if a
    // violating write is refused in this rig, the meta contract did it.
    let lax_schema: primebrick_sdk::rpc_router::BodyValidatorFn = Arc::new(|raw: Value| {
        let entity = raw.as_object().and_then(|o| o.get("entity")).cloned();
        match entity {
            Some(e) => Ok(Value::object([("entity".to_string(), e)])),
            None => Err(primebrick_sdk::rpc_router::ValidatorThrow {
                message: "Body must be the { entity } envelope".to_string(),
                issues: None,
                preformed: None,
            }),
        }
    });
    let schemas = EntitySchemas {
        list_query: None,
        export_query: None,
        create_body: with_hand_schema.then(|| lax_schema.clone()),
        update_body: with_hand_schema.then_some(lax_schema),
    };
    let handler = make_entity_router(&cfg, service, schemas).expect("router construction");
    Rig { runtime, handler }
}

impl Rig {
    fn invoke(&self, method: &str, path: &str, body: Option<Value>) -> (i64, Value) {
        let body_bytes = body
            .map(|b| ext_json_stringify(&b, None).into_bytes())
            .unwrap_or_default();
        let req = HttpRequest::new(method, path, admin_headers(), body_bytes);
        let handler = self.handler.clone();
        let (res, matched) = self
            .runtime
            .block_on(async move { handler(req, HttpResponse::default()).await })
            .expect("pipeline completion — validation errors are wire responses, never rethrows");
        assert!(matched, "route must match {method} {path}");
        let status = i64::from(res.status.unwrap_or(0));
        let text = String::from_utf8_lossy(&res.body).to_string();
        let parsed = ext_json_parse(&text).unwrap_or(Value::Null);
        (status, parsed)
    }
}

fn violating_body() -> Value {
    // name present and valid, contact_email malformed — a derived-rule
    // violation the lax hand schema has no opinion about.
    ext_json_parse(r#"{"entity": {"name": "valid-name", "contact_email": "not-an-email"}}"#)
        .expect("parse")
}

fn conforming_body() -> Value {
    ext_json_parse(r#"{"entity": {"name": "valid-name", "contact_email": "a@b.example"}}"#)
        .expect("parse")
}

// ─── the spec ───────────────────────────────────────────────────────────────

#[test]
fn create_without_hand_schema_enforces_meta_derived_rules() {
    let rig = build_rig(false);
    let (status, body) = rig.invoke("POST", "/api/v1/entities/spec_item", Some(violating_body()));
    assert_eq!(
        status,
        400,
        "a meta-rule-violating create must be refused — got {status} with {}",
        ext_json_stringify(&body, None)
    );
    let detail = body
        .as_object()
        .and_then(|o| o.get("detail"))
        .and_then(Value::as_str)
        .unwrap_or("");
    assert!(
        detail.starts_with("Entity validation failed: "),
        "the detail is the derived-rules verdict — got '{detail}'"
    );
}

#[test]
fn create_without_hand_schema_accepts_conforming_writes() {
    let rig = build_rig(false);
    let (status, _body) = rig.invoke(
        "POST",
        "/api/v1/entities/spec_item",
        Some(conforming_body()),
    );
    assert_eq!(status, 201, "a conforming create reaches the service");
}

#[test]
fn create_with_hand_schema_still_enforces_derived_rules() {
    let rig = build_rig(true);
    let (status, body) = rig.invoke("POST", "/api/v1/entities/spec_item", Some(violating_body()));
    assert_eq!(
        status,
        400,
        "declaring a hand schema must never bypass the meta contract — got {status} with {}",
        ext_json_stringify(&body, None)
    );
}

#[test]
fn update_partial_absent_required_field_is_vacuous() {
    let rig = build_rig(false);
    // partial semantics: name absent is fine on update; the violating email
    // is the only signal.
    let body = ext_json_parse(r#"{"entity": {"contact_email": "a@b.example"}}"#).expect("parse");
    let (status, _) = rig.invoke(
        "PUT",
        "/api/v1/entities/spec_item/018e4f2a-1234-7000-8000-000000000042",
        Some(body),
    );
    assert_ne!(
        status, 400,
        "absent required fields are vacuous in partial updates"
    );
}

#[test]
fn update_partial_present_violating_field_is_refused() {
    let rig = build_rig(false);
    let body = ext_json_parse(r#"{"entity": {"contact_email": "not-an-email"}}"#).expect("parse");
    let (status, _) = rig.invoke(
        "PUT",
        "/api/v1/entities/spec_item/018e4f2a-1234-7000-8000-000000000042",
        Some(body),
    );
    assert_eq!(
        status, 400,
        "a present violating field is refused even in partial updates"
    );
}

#[test]
fn bulk_update_uniform_set_enforces_derived_rules() {
    let rig = build_rig(false);
    let body = ext_json_parse(
        r#"{"items": [{"uuid": "018e4f2a-1234-7000-8000-000000000042", "version": 1}], "set": {"contact_email": "not-an-email"}}"#,
    )
    .expect("parse");
    let (status, _) = rig.invoke("POST", "/api/v1/entities/spec_item/bulk-update", Some(body));
    assert_eq!(
        status, 400,
        "the uniform bulk set obeys the same meta invariants — got {status}"
    );
}
