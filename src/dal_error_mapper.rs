//! Shared DAL → RFC 7807 error mapper. Pure function, zero I/O — mirror of
//! the reference `sdk/src/errors/dal-error-mapper.ts` (census receipts in the
//! lane plan, wave RS-W-ERR.1). Keyed structurally on the error's stable
//! `code`; `detail` carries the duality of the source systems: jsonb string
//! on the PG wire, native object from the typed DalError classes.
//!
//! The ext-json bigint asymmetry is CONTRACT (frozen in the golden): string
//! details are parsed inside this mapper through the ext-json codec, where
//! every integer materializes as bigint — and a bigint never passes the
//! number check, so the count key (stale/conflicts/missing/frozen) never
//! enters `extra` on the string path. Native-object details carry genuine
//! numbers at the boundary (JSON.parse semantics), so the count key enters
//! there. The rust `Value` model expresses the distinction natively — no
//! provenance flag needed, the type IS the truth.

use primebrick_core::{OrderedObject, Value, ext_json_parse};

/// The structural error fact — mirror of the object-with-code shape the
/// drivers and the typed DalError vocabulary carry. `detail` is a `Value`:
/// `Str` for the jsonb PG wire form, `Object` for the native typed form.
pub struct DalErrorFact {
    pub message: String,
    pub code: Option<String>,
    pub detail: Option<Value>,
}

/// The mapped outcome — status plus the exact RFC 7807 body, insertion
/// ordered: key order is wire contract (deep-equal order-sensitive runner).
pub struct MappedDalError {
    pub status: i64,
    pub body: Value,
}

fn parse_detail(err: &DalErrorFact) -> Value {
    match &err.detail {
        Some(Value::Object(_)) => err.detail.clone().unwrap(),
        Some(Value::Str(s)) => match ext_json_parse(s) {
            Ok(v @ Value::Object(_)) => v,
            _ => Value::Object(OrderedObject::new()),
        },
        _ => Value::Object(OrderedObject::new()),
    }
}

fn message_of<'a>(err: &'a DalErrorFact, fallback: &'a str) -> &'a str {
    if err.message.is_empty() {
        fallback
    } else {
        &err.message
    }
}

fn obj_get<'a>(info: &'a Value, key: &str) -> Option<&'a Value> {
    if let Value::Object(o) = info {
        o.get(key)
    } else {
        None
    }
}

/// Shared `extra` assembly for bulk-raise details ({entity, table, rows}).
/// Order is contract: count key first, then issues, entity, table.
fn bulk_extra(info: &Value, count_key: &str, out: &mut OrderedObject) {
    if let Some(v @ Value::Number(_)) = obj_get(info, count_key) {
        out.insert(count_key, v.clone());
    }
    if let Some(v @ Value::Array(_)) = obj_get(info, "rows") {
        out.insert("issues", v.clone());
    }
    if let Some(v @ Value::Str(_)) = obj_get(info, "entity") {
        out.insert("entity", v.clone());
    }
    if let Some(v @ Value::Str(_)) = obj_get(info, "table") {
        out.insert("table", v.clone());
    }
}

#[allow(clippy::too_many_arguments)] // mirror of the reference signature — the RFC 7807 assembly facts
fn body(
    code: &str,
    status: i64,
    title: &str,
    detail: &str,
    severity: &str,
    instance: Option<&str>,
    extra: Option<OrderedObject>,
    type_override: Option<&str>,
) -> Option<MappedDalError> {
    let mut b = OrderedObject::new();
    b.insert(
        "type",
        Value::string(type_override.map_or_else(
            || format!("urn:primebrick:{}", code.to_lowercase()),
            str::to_string,
        )),
    );
    b.insert("title", Value::string(title));
    b.insert("status", Value::Number(status as f64));
    b.insert("detail", Value::string(detail));
    if let Some(inst) = instance {
        b.insert("instance", Value::string(inst));
    }
    b.insert("internal_code", Value::string(code));
    b.insert("severity", Value::string(severity));
    if let Some(e) = extra
        && !e.is_empty()
    {
        b.insert("extra", Value::Object(e));
    }
    Some(MappedDalError {
        status,
        body: Value::Object(b),
    })
}

/// Map a DAL error fact to its RFC 7807 response. None for errors the DAL
/// does not own — the caller falls back to its own error path (crash mapping,
/// database-unavailable, generic 500…).
pub fn map_dal_error(err: &DalErrorFact, instance: Option<&str>) -> Option<MappedDalError> {
    let code = err.code.as_deref()?;
    match code {
        // Optimistic concurrency — 409. Bulk raises carry {stale, rows[≤10]}.
        "ERR01" => {
            let info = parse_detail(err);
            let mut extra = OrderedObject::new();
            bulk_extra(&info, "stale", &mut extra);
            body(
                "ERR01",
                409,
                "Optimistic concurrency violation",
                message_of(
                    err,
                    "The record was modified by another user. Please refresh and try again.",
                ),
                "HIGH",
                instance,
                Some(extra),
                None,
            )
        }
        // Missing version — 400. Bulk carries {missing, rows[≤10]}.
        "ERR02" => {
            let info = parse_detail(err);
            let mut extra = OrderedObject::new();
            bulk_extra(&info, "missing", &mut extra);
            body(
                "ERR02",
                400,
                "Missing version field",
                message_of(err, "The version field is required for this operation."),
                "MEDIUM",
                instance,
                Some(extra),
                None,
            )
        }
        // Record vanished — 404. Bulk carries {stale, rows[≤10]}.
        "ERR03" => {
            let info = parse_detail(err);
            let mut extra = OrderedObject::new();
            bulk_extra(&info, "stale", &mut extra);
            body(
                "ERR03",
                404,
                "Record vanished",
                message_of(err, "The record was deleted by another user."),
                "MEDIUM",
                instance,
                Some(extra),
                None,
            )
        }
        // Unique-constraint conflict — 409. ERR05 = every conflict hits a
        // soft-deleted row (caller can offer a direct restore).
        "ERR04" | "ERR05" => {
            let info = parse_detail(err);
            let mut extra = OrderedObject::new();
            if let Some(v @ Value::Str(_)) = obj_get(&info, "uuid") {
                extra.insert("uuid", v.clone());
            }
            if let Some(v @ Value::Str(_)) = obj_get(&info, "constraint") {
                extra.insert("constraint", v.clone());
            }
            if let Some(v @ Value::Object(_)) = obj_get(&info, "keys") {
                extra.insert("keys", v.clone());
            }
            bulk_extra(&info, "conflicts", &mut extra);
            if code == "ERR05" {
                extra.insert("deleted", Value::Bool(true));
            }
            body(
                code,
                409,
                if code == "ERR05" {
                    "Record already exists (deleted)"
                } else {
                    "Record already exists"
                },
                message_of(
                    err,
                    if code == "ERR05" {
                        "A record with these unique fields already exists but is deleted. Restore it instead."
                    } else {
                        "A record with these unique fields already exists."
                    },
                ),
                "MEDIUM",
                instance,
                Some(extra),
                None,
            )
        }
        // Bulk wall-clock timeout — 408. Whole transaction rolled back.
        "ERR06" => body(
            "ERR06",
            408,
            "Bulk operation timeout",
            message_of(
                err,
                "The bulk operation exceeded its maximum execution time and was rolled back.",
            ),
            "HIGH",
            instance,
            None,
            None,
        ),
        // PG statement_timeout (57014 query_canceled) → logical ERR07, typed 500.
        "57014" => body(
            "ERR07",
            500,
            "Statement timeout",
            message_of(err, "A database statement exceeded the configured timeout."),
            "HIGH",
            instance,
            None,
            None,
        ),
        // Raw PG unique violation that bypassed the DAL conflict CTEs
        // (constraint not declared as @Unique) → logical ERR08, 409.
        "23505" => body(
            "ERR08",
            409,
            "Unique constraint violation",
            message_of(err, "A record with these unique fields already exists."),
            "MEDIUM",
            instance,
            None,
            None,
        ),
        // Illegal match selector — 422. Never reaches SQL.
        "ERR09" => {
            let info = parse_detail(err);
            let extra = match &info {
                Value::Object(o) if !o.is_empty() => {
                    let mut e = OrderedObject::new();
                    for (k, v) in o.iter() {
                        e.insert(k, v.clone());
                    }
                    Some(e)
                }
                _ => None,
            };
            body(
                "ERR09",
                422,
                "Invalid match selector",
                message_of(
                    err,
                    "The match selector does not uniquely identify a single row.",
                ),
                "MEDIUM",
                instance,
                extra,
                None,
            )
        }
        // Identity incoherence / multi-row match — 412.
        "ERR10" => {
            let info = parse_detail(err);
            let mut extra = OrderedObject::new();
            if let Some(v @ Value::Object(_)) = obj_get(&info, "match") {
                extra.insert("match", v.clone());
            }
            if let Some(v @ Value::Str(_)) = obj_get(&info, "table") {
                extra.insert("table", v.clone());
            }
            body(
                "ERR10",
                412,
                "Identity conflict",
                message_of(
                    err,
                    "The supplied identity fields are inconsistent or ambiguous.",
                ),
                "HIGH",
                instance,
                Some(extra),
                None,
            )
        }
        // Reversed-pair circular reference — 409. Same conflict family as
        // ERR04/ERR05: the relationship already exists mirrored.
        "ERR11" => {
            let info = parse_detail(err);
            let mut extra = OrderedObject::new();
            if let Some(v @ Value::Str(_)) = obj_get(&info, "uuid") {
                extra.insert("uuid", v.clone());
            }
            if let Some(v @ Value::Str(_)) = obj_get(&info, "constraint") {
                extra.insert("constraint", v.clone());
            }
            if let Some(v @ Value::Object(_)) = obj_get(&info, "keys") {
                extra.insert("keys", v.clone());
            }
            bulk_extra(&info, "conflicts", &mut extra);
            body(
                "ERR11",
                409,
                "Circular reference conflict",
                message_of(
                    err,
                    "This relationship already exists in the reverse direction — the pair cannot be duplicated mirrored.",
                ),
                "MEDIUM",
                instance,
                Some(extra),
                None,
            )
        }
        // Write-once freeze violation in a bulk write — 400.
        "ERR12" => {
            let info = parse_detail(err);
            let mut extra = OrderedObject::new();
            bulk_extra(&info, "frozen", &mut extra);
            body(
                "ERR12",
                400,
                "Write-once fields cannot be changed",
                message_of(
                    err,
                    "One or more rows already hold a value in a write-once field — the bulk update was rejected entirely.",
                ),
                "MEDIUM",
                instance,
                Some(extra),
                None,
            )
        }
        // Page-size ceiling exceeded — 422. Fail-closed, never clamped.
        "ERR13" => body(
            "ERR13",
            422,
            "Page size exceeds maximum",
            message_of(err, "The requested page size exceeds the maximum of 250."),
            "MEDIUM",
            instance,
            None,
            None,
        ),
        // Reason-vocabulary orphaning refused — 400.
        "ERR14" => body(
            "ERR14",
            400,
            "Reason deletion would orphan a graph path",
            message_of(
                err,
                "The deletion would orphan an active reason-graph path — remove the path first, or keep one active reason.",
            ),
            "MEDIUM",
            instance,
            None,
            None,
        ),
        // Out-of-range list page — 400. extra carries {page,last_page,total}
        // so a legitimately-stale client can clamp-and-retry.
        "PAGE_OUT_OF_RANGE" => {
            let info = parse_detail(err);
            let extra = match &info {
                Value::Object(o) if !o.is_empty() => {
                    let mut e = OrderedObject::new();
                    for (k, v) in o.iter() {
                        e.insert(k, v.clone());
                    }
                    Some(e)
                }
                _ => None,
            };
            body(
                "PAGE_OUT_OF_RANGE",
                400,
                "Page out of range",
                message_of(err, "The requested page is out of range."),
                "MEDIUM",
                instance,
                extra,
                Some("/errors/validation-error"),
            )
        }
        // Generic DAL codes — `/errors/*` type format (BE parity).
        "NOT_FOUND" => body(
            "NOT_FOUND",
            404,
            "Not found",
            message_of(err, "Not found"),
            "MEDIUM",
            instance,
            None,
            Some("/errors/not-found"),
        ),
        "VALIDATION" | "UNKNOWN_COLUMN" | "MULTIPLE_ROWS" => body(
            code,
            400,
            "Validation error",
            message_of(err, "Request validation failed"),
            "MEDIUM",
            instance,
            None,
            Some("/errors/validation-error"),
        ),
        _ => None,
    }
}
