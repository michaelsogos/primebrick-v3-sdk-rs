//! export — the entity export engine of the rust lane (RS-W28). Port of the
//! reference sdk src/export/* — byte parity enforced by the fabric-spec
//! harness over 35 golden cases. Layout mirrors the reference modules:
//! ldml (datetime patterns), numeric_pattern (ICU decimal subset), helpers
//! (culture formatting + timezone), csv_serializer (canonical data surface),
//! engine (template scan + csv/html/xlsx writers).

pub mod csv_serializer;
pub mod engine;
pub mod helpers;
pub mod ldml;
pub mod numeric_pattern;

use primebrick_core::Value;
use std::collections::BTreeMap;

// ---------------------------------------------------------------------------
// bundled i18n — the reference ships en-GB.json/it-IT.json next to the engine
// and merges them UNDER the user translations. Ported as statics byte-exact.
// ---------------------------------------------------------------------------

pub fn bundled_i18n(locale: &str) -> &'static [(&'static str, &'static str)] {
    match locale {
        "it-IT" => &[
            ("Customer", "Cliente"),
            ("Customers", "Clienti"),
            ("report_title", "Report Clienti"),
            ("col_id", "ID"),
            ("col_name", "Nome"),
            ("col_email", "Email"),
            ("col_created_at", "Creato il"),
            ("col_price", "Prezzo"),
            ("col_status", "Stato"),
        ],
        "en-GB" => &[
            ("Customer", "Customer"),
            ("Customers", "Customers"),
            ("report_title", "Customer Report"),
            ("col_id", "ID"),
            ("col_name", "Name"),
            ("col_email", "Email"),
            ("col_created_at", "Created At"),
            ("col_price", "Price"),
            ("col_status", "Status"),
        ],
        _ => &[],
    }
}

/// Merge base bundled translations UNDER the user dict — user keys win,
/// exactly the reference `{...base, ...user}` spread.
pub fn merge_translations(
    locale: &str,
    user: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (k, v) in bundled_i18n(locale) {
        out.insert(k.to_string(), v.to_string());
    }
    for (k, v) in user {
        out.insert(k.clone(), v.clone());
    }
    out
}

// ---------------------------------------------------------------------------
// shared small mechanics — byte-mirror of the reference index.ts helpers
// ---------------------------------------------------------------------------

/// Resolve field name through mapping — missing mapping is the identity.
pub fn resolve_field_name(field_name: &str, field_mapping: &BTreeMap<String, String>) -> String {
    field_mapping
        .get(field_name)
        .cloned()
        .unwrap_or_else(|| field_name.to_string())
}

/// Resolve translation key through mapping and translations — missing
/// translation falls back to the ORIGINAL key (never the mapped one).
pub fn resolve_translation(
    translation_key: &str,
    field_mapping: &BTreeMap<String, String>,
    translations: &BTreeMap<String, String>,
) -> String {
    let mapped = field_mapping
        .get(translation_key)
        .cloned()
        .unwrap_or_else(|| translation_key.to_string());
    translations
        .get(&mapped)
        .cloned()
        .unwrap_or_else(|| translation_key.to_string())
}

/// Appendix column mechanics — every appendix field takes the next free
/// position right of the template's rightmost tag, in declaration order. A
/// template tag naming an appendix field is a construction error. Mutates
/// col_mapping; returns the assigned positions in appendix order.
pub fn apply_appendix_columns(
    col_mapping: &mut BTreeMap<u32, String>,
    appendix_columns: &[String],
) -> Result<Vec<u32>, String> {
    if appendix_columns.is_empty() {
        return Ok(vec![]);
    }
    let template_fields: std::collections::HashSet<&String> = col_mapping.values().collect();
    for field in appendix_columns {
        if template_fields.contains(field) {
            return Err(format!(
                "Invalid template: appendix column \"{field}\" must never appear as a {{#{field}}} template tag — appendix columns render dynamically after the template layout"
            ));
        }
    }
    let max_col = col_mapping.keys().max().copied().unwrap_or(0);
    let mut positions = Vec::new();
    for (i, field) in appendix_columns.iter().enumerate() {
        let pos = max_col + 1 + i as u32;
        col_mapping.insert(pos, field.clone());
        positions.push(pos);
    }
    Ok(positions)
}

/// Minimal HTML entity escaping for engine-generated appendix markup.
pub fn escape_html_entities(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// humanize — snake_case key to Title Case words (the label fallback).
pub fn humanize(key: &str) -> String {
    let mut out = String::new();
    let mut capitalize_next = true;
    for ch in key.replace('_', " ").chars() {
        if capitalize_next && ch.is_ascii_alphabetic() {
            out.push(ch.to_ascii_uppercase());
            capitalize_next = false;
        } else {
            out.push(ch);
            capitalize_next = ch == ' ';
        }
    }
    out
}

/// JS String(value) fallback for non-scalar wire values in csv cells — the
/// measured surface never carries them; the wire text is the honest mirror.
pub fn wire_string(value: &Value) -> String {
    match value {
        Value::Str(s) => s.clone(),
        Value::Null => String::new(),
        other => primebrick_core::ext_json_stringify(other, None),
    }
}

/// The sheet-name sanitization shared by every xlsx path: entity.plural
/// stripped of Excel-invalid chars, max 31 chars — chars, not bytes (the JS
/// substring semantics over UTF-16 for BMP chars coincide).
pub fn target_sheet_name(plural: &str) -> String {
    let stripped: String = plural
        .chars()
        .filter(|c| !matches!(c, '\\' | '/' | '?' | ':' | '[' | ']' | '*'))
        .collect();
    stripped.chars().take(31).collect()
}
