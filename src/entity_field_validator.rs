//! entity_field_validator — the server-side twin of the FE form schema
//! (Rust port of primebrick-v3-sdk/src/http/entity-field-validator.ts).
//!
//! `entity_field_validator(meta)` validates the `{entity, translations?}`
//! write envelope strictly and runs `check_entity_fields` (core) on the
//! entity — the SAME predicates the form binds into zod. Enforcement by
//! default: the entity router wires this as the create/update body
//! validator whenever the caller declares `meta` and passes no explicit
//! schema — meta-declared field rules are enforced server-side without
//! per-service wiring. A hand schema still wins shape — but
//! `assert_derived_entity_fields` is the entity CONTRACT: it can never be
//! bypassed by declaring an explicit schema, and runs on the RAW wire
//! entity (the predicate reads wire values, never coerced ones).
//!
//! TZ-PROBE SEAM (RS-W52, ledgered): `check_entity_fields` takes an IANA
//! probe for sequence-directive tz validation because core is zero-IO and
//! the zone database lives in dal-pg tzif. The sdk shell passes the
//! accept-all first-net probe: an invalid tz in a wire directive passes
//! validation here and is refused at ALLOCATION time by the dal sequence
//! runtime, which probes with the real tzif database (enforcement of
//! record). The end-state — threading the brick-level probe through the
//! router chain — is ledgered frontier in the lane plan.

use primebrick_core::Value;
use primebrick_core::field_validation::{FieldIssue, check_entity_fields};

use crate::rpc_router::ValidationError;

fn summarize(issues: &[FieldIssue]) -> String {
    let shown = issues
        .iter()
        .take(3)
        .map(|i| format!("{}: {}", i.path, i.message))
        .collect::<Vec<_>>()
        .join("; ");
    if issues.len() > 3 {
        format!("{shown} (+{} more)", issues.len() - 3)
    } else {
        shown
    }
}

fn issues_extra(issues: &[FieldIssue]) -> Value {
    Value::object([(
        "issues".to_string(),
        Value::Array(issues.iter().map(FieldIssue::to_wire).collect()),
    )])
}

fn validation_failed(issues: &[FieldIssue]) -> ValidationError {
    ValidationError {
        message: format!("Entity validation failed: {}", summarize(issues)),
        internal_code: "VALIDATION_ERROR".to_string(),
        extra: Some(issues_extra(issues)),
    }
}

/// Mirror of entityFieldValidator(meta, opts) — strict envelope shape,
/// derived field rules, ValidationError carrying the typed issues array
/// in extra (the wire contract the FE error surface consumes).
/// Returns the `{entity}` envelope unchanged on success — the reference
/// never copies, and key order is wire contract.
pub fn validate_write_body(
    meta: &Value,
    body: &Value,
    partial: bool,
) -> Result<Value, ValidationError> {
    let Some(env) = body.as_object() else {
        return Err(ValidationError {
            message: "Body must be the { entity } envelope".to_string(),
            internal_code: "VALIDATION_ERROR".to_string(),
            extra: None,
        });
    };
    for key in env.keys() {
        if key != "entity" && key != "translations" {
            return Err(ValidationError {
                message: format!("Body has unrecognized key \"{key}\""),
                internal_code: "VALIDATION_ERROR".to_string(),
                extra: None,
            });
        }
    }
    let entity = env.get("entity").cloned().unwrap_or(Value::Null);
    let Some(entity_obj) = entity.as_object() else {
        return Err(ValidationError {
            message: "Body.entity must be an object".to_string(),
            internal_code: "VALIDATION_ERROR".to_string(),
            extra: None,
        });
    };
    let issues = check_entity_fields(meta, entity_obj, partial, None, &|_| true);
    if !issues.is_empty() {
        return Err(validation_failed(&issues));
    }
    Ok(Value::object([("entity".to_string(), entity)]))
}

/// Derived field rules ONLY — the composable companion for routers whose
/// caller declares BOTH meta and a hand schema. Runs on the RAW wire
/// entity: the predicate reads wire values, never coerced ones. Throws
/// ValidationError on any issue (entity-field-validator.ts:76-86 verbatim).
pub fn assert_derived_entity_fields(
    meta: &Value,
    entity: &primebrick_core::OrderedObject,
    partial: bool,
) -> Result<(), ValidationError> {
    let issues = check_entity_fields(meta, entity, partial, None, &|_| true);
    if !issues.is_empty() {
        return Err(validation_failed(&issues));
    }
    Ok(())
}
