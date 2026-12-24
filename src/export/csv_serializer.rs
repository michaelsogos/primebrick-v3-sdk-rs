//! csv_serializer — the canonical type serialization layer for csv export
//! (port of the reference sdk src/export/csv-serializer.ts). csv is a DATA
//! surface: machine-canonical forms, never locale-shaped, never
//! zone-converted. Byte parity with the reference is the conformance
//! contract.

use primebrick_core::Value;

use super::helpers::canonical_iso_utc;
use super::ldml::{cached_parse_ldml, format_pattern_civil_value, format_pattern_value};
use super::numeric_pattern::{
    NumericRenderContext, cached_parse_numeric, render_numeric_value, resolve_numeric_culture_key,
};

/// canonicalJsNumber — ECMAScript Number::toString shortest round-trip.
/// ryu-js is the byte-exact ECMA formatting already admitted in core-rs.
pub fn canonical_js_number(value: f64) -> String {
    ryu_js::Buffer::new().format(value).to_string()
}

/// Convert one ext-json Value to its canonical csv string — the untyped leaf
/// rules of serializeCsvValue (typed temporal/pattern dispatch lives in
/// serialize_csv_value).
fn value_to_verbatim(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::Bool(b) => {
            if *b {
                "true".to_string()
            } else {
                "false".to_string()
            }
        }
        Value::Number(n) => canonical_js_number(*n),
        Value::BigInt(b) => b.to_string(),
        Value::Str(s) => s.clone(),
        Value::Instant(ts) => super::helpers::canonical_iso_utc_instant(ts),
        // objects/arrays/decimals/bytes/vector: JS String(value) falls to the
        // object-to-string chain — the measured surface never carries them
        // into csv cells; String() of the wire shape is the honest mirror.
        other => super::wire_string(other),
    }
}

/// Hints carrier — mirror of CsvSerializeHints.
pub struct CsvSerializeHints<'a> {
    pub type_: Option<&'a str>,
    pub pattern: Option<&'a str>,
    pub locale: &'a str,
    pub record: Option<&'a Value>,
    pub timezone_field: Option<&'a str>,
    pub currency_field: Option<&'a str>,
    pub default_timezone: &'a str,
}

/// Serialize ONE value to its canonical csv string form. Pure — zero I/O.
/// Returns the final cell text; errors of pattern parsing surface as Err —
/// they are construction errors validated before the first byte, so an Err
/// here means the validation pass was skipped (never silently degrade).
pub fn serialize_csv_value(value: &Value, hints: &CsvSerializeHints) -> Result<String, String> {
    if value.is_null() {
        return Ok(String::new());
    }

    let type_ = hints.type_;

    if let Some(pattern) = hints.pattern
        && matches!(
            type_,
            Some("number") | Some("currency") | Some("percentage")
        )
        && let Some(num) = value_as_f64(value)
    {
        let parsed = cached_parse_numeric(pattern, "")?;
        let currency_code = hints.currency_field.and_then(|field| {
            hints
                .record
                .and_then(|r| r.as_object())
                .and_then(|o| o.get(field))
                .and_then(Value::as_str)
        });
        return Ok(render_numeric_value(
            &parsed,
            num,
            &NumericRenderContext {
                culture_key: &resolve_numeric_culture_key(&parsed, "csv", hints.locale),
                currency_code,
            },
        ));
    }

    if let Some(pattern) = hints.pattern
        && matches!(type_, Some("date") | Some("datetime"))
    {
        let parsed = cached_parse_ldml(pattern, hints.timezone_field.unwrap_or(""))?;
        let empty = Value::object([]);
        let record = hints.record.unwrap_or(&empty);
        if let Some(text) = value_as_stringish(value) {
            let rendered = format_pattern_value(
                &text,
                &parsed,
                hints.locale,
                record,
                hints.timezone_field,
                hints.default_timezone,
            );
            return Ok(rendered.unwrap_or_else(|| value_to_verbatim(value)));
        }
    }

    if let Some(pattern) = hints.pattern
        && type_ == Some("dateonly")
    {
        let parsed = cached_parse_ldml(pattern, "")?;
        if let Some(text) = value_as_stringish(value) {
            let rendered = format_pattern_civil_value(&text, &parsed, hints.locale);
            return Ok(rendered.unwrap_or_else(|| value_to_verbatim(value)));
        }
    }

    if matches!(type_, Some("date") | Some("datetime")) {
        // canonical ISO-UTC or verbatim passthrough — never data corruption.
        if let Some(text) = value_as_stringish(value) {
            if let Some(canonical) = canonical_iso_utc(&text) {
                return Ok(canonical);
            }
            return Ok(value_to_verbatim(value));
        }
        if let Value::Instant(ts) = value {
            return Ok(super::helpers::canonical_iso_utc_instant(ts));
        }
        return Ok(value_to_verbatim(value));
    }

    if type_ == Some("dateonly") {
        // civil calendar date — YYYY-MM-DD verbatim; a hydrated instant strips
        // to its UTC calendar day (never zone-shifted — ratified F2-a).
        if let Value::Instant(ts) = value {
            let iso = super::helpers::canonical_iso_utc_instant(ts);
            return Ok(iso[..10].to_string());
        }
        return Ok(value_to_verbatim(value));
    }

    Ok(value_to_verbatim(value))
}

/// numeric extraction with the JS-number-space semantics of the reference:
/// IEEE754 doubles AND integer-valued BigInts are the same numeric class in
/// the TS wire world (JSON has one number type) - every formatting branch
/// must see both, or integer-valued measures skip formatting entirely.
pub(crate) fn value_as_f64(value: &Value) -> Option<f64> {
    match value {
        Value::Number(n) => Some(*n),
        Value::BigInt(b) => b.to_string().parse::<f64>().ok(),
        _ => None,
    }
}

/// string-or-temporal-text extraction — the wire carries temporals as ISO
/// strings; hydrated instants canonicalize first.
fn value_as_stringish(value: &Value) -> Option<String> {
    match value {
        Value::Str(s) => Some(s.clone()),
        Value::Instant(ts) => Some(super::helpers::canonical_iso_utc_instant(ts)),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// dialect engine — the csv writer owns ONLY the dialect: RFC-4180 minimal
// quoting, BOM once at start, record terminators. Type serialization is
// upstream by construction.
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct CsvDialect {
    pub delimiter: String,
    pub bom: bool,
    /// "crlf" (default, RFC 4180 §2.1) or "lf".
    pub line_ending: String,
}

impl Default for CsvDialect {
    fn default() -> Self {
        CsvDialect {
            delimiter: ",".to_string(),
            bom: true,
            line_ending: "crlf".to_string(),
        }
    }
}

/// Streaming-in-spirit csv writer over a byte sink: row-at-a-time sync
/// stringification — same engine shape as the reference csv-stringify
/// consumption. The quoting triggers on delimiter/quote/record-delimiter
/// plus bare LF/CR (the quoted_match additive contract).
pub struct CsvWriter {
    out: Vec<u8>,
    delimiter: String,
    record_delimiter: &'static str,
}

impl CsvWriter {
    pub fn new(dialect: &CsvDialect) -> Self {
        let mut out = Vec::new();
        if dialect.bom {
            out.extend_from_slice("\u{FEFF}".as_bytes());
        }
        CsvWriter {
            out,
            delimiter: dialect.delimiter.clone(),
            record_delimiter: if dialect.line_ending == "lf" {
                "\n"
            } else {
                "\r\n"
            },
        }
    }

    /// Write one row of PRE-SERIALIZED string cells.
    pub fn write_row(&mut self, cells: &[String]) {
        let mut line = String::new();
        for (i, cell) in cells.iter().enumerate() {
            if i > 0 {
                line.push_str(&self.delimiter);
            }
            line.push_str(&self.quote_cell(cell));
        }
        line.push_str(self.record_delimiter);
        self.out.extend_from_slice(line.as_bytes());
    }

    fn quote_cell(&self, text: &str) -> String {
        let needs_quoting = text.contains(&self.delimiter)
            || text.contains('"')
            || text.contains('\n')
            || text.contains('\r');
        if needs_quoting {
            format!("\"{}\"", text.replace('"', "\"\""))
        } else {
            text.to_string()
        }
    }

    /// Terminal bytes — the writer owns no trailing state (the reference
    /// end() is a no-op by the same construction).
    pub fn into_bytes(self) -> Vec<u8> {
        self.out
    }
}
