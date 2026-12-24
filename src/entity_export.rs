//! entity_export — ONE entity-wide export pipeline (port of the reference
//! sdk src/http/entity-export.ts). The composition owns response headers,
//! file naming, template selection, and the ExportConfig DERIVED from entity
//! meta — fieldMapping identity, col_<key> translations via dictResolver,
//! export type derivation with datetime_iana_toggle/uom/pg_type, entity
//! labels from <entities_ns>.entities.<entity>.* keys, data from
//! service.stream(query).

use std::collections::BTreeMap;
use std::sync::Arc;

use primebrick_core::Value;

use crate::export::engine::{
    ExportConfigRs, ExportFieldMeta, generate_csv, generate_html, generate_xlsx, scan_xlsx_template,
};
use crate::export::ldml::{parse_ldml_pattern, validate_ldml_for_column};
use crate::export::numeric_pattern::{
    classify_export_pattern, parse_numeric_pattern, validate_numeric_for_column,
};
use crate::export::{humanize, merge_translations};

/// The dev-facing export declaration mirror of EntityExportConfig — carried
/// on the router config as plain data plus the dict resolver closure.
#[derive(Clone, Default)]
pub struct EntityExportDecl {
    pub columns: Option<Vec<String>>,
    pub templates: Option<BTreeMap<String, String>>,
    pub entity_labels: Option<(String, String)>,
    /// Locale-aware dictionary resolver — the reference dictResolver mirror:
    /// invoked per export with the request locale, failure/absence degrades
    /// to the empty dictionary (labels fall back to humanized keys).
    pub dict_resolver: Option<DictResolver>,
    pub formats_fields: BTreeMap<String, String>,
}

/// the dictionary resolver signature — factored out of the config struct
/// per clippy type-complexity; semantics unchanged.
pub type DictResolver = Arc<dyn Fn(&str) -> BTreeMap<String, String> + Send + Sync>;

/// Columns that are never exported by default derivation.
fn never_exported(key: &str) -> bool {
    matches!(
        key,
        "version" | "deleted_at" | "created_by" | "updated_by" | "deleted_by"
    )
}

/// meta columns as ordered values — the meta Value shape carries `columns`
/// as an array of objects with key/type/order/label_key and the derivation
/// facts (datetime_iana_toggle/uom/pg_type/secured).
fn meta_columns(meta: &Value) -> Vec<Value> {
    meta.as_object()
        .and_then(|o| o.get("columns"))
        .and_then(Value::as_array)
        .map(<[Value]>::to_vec)
        .unwrap_or_default()
}

fn col_str<'a>(col: &'a Value, key: &str) -> Option<&'a str> {
    col.as_object()
        .and_then(|o| o.get(key))
        .and_then(Value::as_str)
}

fn col_order(col: &Value) -> f64 {
    col.as_object()
        .and_then(|o| o.get("order"))
        .and_then(Value::as_number)
        .unwrap_or(0.0)
}

/// helper fields carrying record-level IANA timezones — never visible export
/// columns by default derivation.
fn iana_helper_fields(meta: &Value) -> Vec<String> {
    let mut out = Vec::new();
    for c in meta_columns(meta) {
        if let Some(f) = c
            .as_object()
            .and_then(|o| o.get("datetime_iana_toggle"))
            .and_then(Value::as_object)
            .and_then(|t| t.get("record_iana_field"))
            .and_then(Value::as_str)
        {
            out.push(f.to_string());
        }
    }
    out
}

/// numeric scale extraction from the physical pg_type — numeric(p,s).
fn numeric_scale(pg_type: Option<&str>) -> Option<f64> {
    let text = pg_type.unwrap_or("");
    let re = regex::Regex::new(r"^numeric\(\d+,(\d+)\)$").expect("pg scale re");
    re.captures(text)
        .and_then(|m| m.get(1))
        .and_then(|x| x.as_str().parse::<f64>().ok())
}

/// exportFieldMetadata — the meta→export type derivation, byte-mirror of the
/// reference switch.
pub fn export_field_metadata(col: &Value) -> ExportFieldMeta {
    let tz_field = col
        .as_object()
        .and_then(|o| o.get("datetime_iana_toggle"))
        .and_then(Value::as_object)
        .and_then(|t| t.get("record_iana_field"))
        .and_then(Value::as_str)
        .map(|s| s.to_string());
    let uom = col
        .as_object()
        .and_then(|o| o.get("uom"))
        .and_then(Value::as_object);
    let uom_kind = uom.and_then(|u| u.get("kind")).and_then(Value::as_str);
    let uom_field = uom.and_then(|u| u.get("field")).and_then(Value::as_str);
    let scale = numeric_scale(col_str(col, "pg_type"));
    let mut meta = ExportFieldMeta {
        precision: scale,
        ..Default::default()
    };
    match col_str(col, "type").unwrap_or("") {
        "datetime" => {
            if let Some(tz) = tz_field {
                meta.type_ = "date".to_string();
                meta.timezone_field = Some(tz);
                meta.precision = None;
            } else {
                meta.type_ = "datetime".to_string();
                meta.precision = None; // "seconds" never reaches numeric paths
            }
        }
        "date" => {
            meta.type_ = "dateonly".to_string();
            meta.precision = None;
        }
        "boolean" => {
            meta.type_ = "boolean".to_string();
            meta.precision = None;
        }
        "number" => {
            if uom_kind == Some("currency") && uom_field.is_some() {
                meta.type_ = "currency".to_string();
                meta.currency_field = uom_field.map(|s| s.to_string());
            } else if uom_kind == Some("percent") {
                meta.type_ = "percentage".to_string();
            } else {
                meta.type_ = "number".to_string();
            }
        }
        _ => {
            meta.type_ = "string".to_string();
            meta.precision = None;
        }
    }
    meta
}

fn cap_first(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        None => String::new(),
        Some(c) => c.to_uppercase().collect::<String>() + chars.as_str(),
    }
}

pub struct ExportOutcome {
    pub filename: String,
    pub content_type: &'static str,
    pub bytes: Vec<u8>,
}

/// streamEntityExport — validate FIRST (loud construction errors before any
/// response byte), derive the config from meta, generate through the engine.
/// Rows arrive as the stream closure's array result — the conformance echo
/// shape; the engine iterates them in order exactly like the reference
/// async iterable.
pub fn run_entity_export(
    entity_name: &str,
    meta: &Value,
    decl: &EntityExportDecl,
    query_pairs: &[(String, String)],
    rows: &[Value],
) -> Result<ExportOutcome, String> {
    // query params of interest — flat last-wins over the ordered pairs.
    let mut file_type = "";
    let mut locale = "en-GB";
    let mut timezone = "";
    for (k, v) in query_pairs {
        match k.as_str() {
            "file_type" => file_type = v.as_str(),
            "locale" => locale = v.as_str(),
            "timezone" => timezone = v.as_str(),
            _ => {}
        }
    }
    let locale = if locale.is_empty() { "en-GB" } else { locale };
    let default_timezone = if timezone.is_empty() {
        "Europe/Rome"
    } else {
        timezone
    };

    // --- meta-derived column set -------------------------------------------
    let cols_meta = meta_columns(meta);
    let cols: Vec<Value> = match &decl.columns {
        Some(allowlist) => {
            let mut filtered: Vec<Value> = cols_meta
                .iter()
                .filter(|c| {
                    col_str(c, "key")
                        .map(|k| allowlist.iter().any(|a| a == k))
                        .unwrap_or(false)
                })
                .cloned()
                .collect();
            filtered.sort_by(|a, b| {
                let pos_a = allowlist
                    .iter()
                    .position(|x| Some(x.as_str()) == col_str(a, "key"))
                    .unwrap_or(0);
                let pos_b = allowlist
                    .iter()
                    .position(|x| Some(x.as_str()) == col_str(b, "key"))
                    .unwrap_or(0);
                pos_a.cmp(&pos_b)
            });
            filtered
        }
        None => {
            let helpers = iana_helper_fields(meta);
            let mut filtered: Vec<Value> = cols_meta
                .iter()
                .filter(|c| {
                    let key = col_str(c, "key").unwrap_or("");
                    !never_exported(key) && !helpers.iter().any(|h| h == key)
                })
                .cloned()
                .collect();
            filtered.sort_by(|a, b| {
                col_order(a)
                    .partial_cmp(&col_order(b))
                    .unwrap_or(std::cmp::Ordering::Equal)
            });
            filtered
        }
    };

    // --- pattern validation FIRST — before any response header --------------
    for c in &cols {
        let key = col_str(c, "key").unwrap_or("");
        if let Some(dev_pattern) = decl.formats_fields.get(key) {
            let derived = export_field_metadata(c);
            if classify_export_pattern(dev_pattern) == "numeric" {
                let parsed = parse_numeric_pattern(dev_pattern, key)?;
                validate_numeric_for_column(&parsed, &derived.type_, key)?;
            } else {
                let parsed = parse_ldml_pattern(dev_pattern, key)?;
                validate_ldml_for_column(
                    &parsed,
                    &derived.type_,
                    derived.timezone_field.as_deref(),
                    key,
                )?;
            }
        }
    }

    // --- filename + content type --------------------------------------------
    let timestamp = iso_timestamp_dashed_now();
    let filename = format!("{entity_name}-export-{timestamp}.{file_type}");
    let content_type = match file_type {
        "xlsx" => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "html" => "text/html",
        _ => "text/csv",
    };

    // --- label resolution via the dictionary --------------------------------
    let dict = decl
        .dict_resolver
        .as_ref()
        .map(|resolve| resolve(locale))
        .unwrap_or_default();

    let mut translations: BTreeMap<String, String> = BTreeMap::new();
    let mut field_mapping: BTreeMap<String, String> = BTreeMap::new();
    let mut fields: BTreeMap<String, ExportFieldMeta> = BTreeMap::new();
    for c in &cols {
        let key = col_str(c, "key").unwrap_or("").to_string();
        field_mapping.insert(key.clone(), key.clone());
        let derived = export_field_metadata(c);
        let final_meta = if let Some(dev_pattern) = decl.formats_fields.get(&key) {
            let mut m = derived;
            m.pattern = Some(dev_pattern.clone());
            m
        } else {
            derived
        };
        fields.insert(key.clone(), final_meta);
        let label_key = col_str(c, "label_key").unwrap_or("");
        let label = dict
            .get(label_key)
            .cloned()
            .unwrap_or_else(|| humanize(&key));
        translations.insert(format!("col_{key}"), label);
    }

    let ens = meta
        .as_object()
        .and_then(|o| o.get("entities_ns"))
        .and_then(Value::as_str)
        .unwrap_or("system");
    let (singular, plural) = match &decl.entity_labels {
        Some((s, p)) => (s.clone(), p.clone()),
        None => {
            let singular = cap_first(
                &dict
                    .get(&format!("{ens}.entities.{entity_name}.singular"))
                    .cloned()
                    .unwrap_or_else(|| humanize(entity_name)),
            );
            let plural = cap_first(
                &dict
                    .get(&format!("{ens}.entities.{entity_name}.plural"))
                    .cloned()
                    .unwrap_or_else(|| format!("{}s", humanize(entity_name))),
            );
            (singular, plural)
        }
    };

    // FLE appendix — secured columns render as dynamic positions after the
    // template layout (the router already filtered per-viewer).
    let appendix_columns: Vec<String> = cols
        .iter()
        .filter(|c| {
            c.as_object()
                .and_then(|o| o.get("secured"))
                .and_then(Value::as_bool)
                .unwrap_or(false)
        })
        .filter_map(|c| col_str(c, "key").map(|s| s.to_string()))
        .collect();

    // user translations merge OVER the bundled base locale files — the engine
    // resolves template {?key} tags through the merged map.
    let merged = merge_translations(locale, &translations);

    let config = ExportConfigRs {
        locale: locale.to_string(),
        default_timezone: default_timezone.to_string(),
        entity_singular: singular,
        entity_plural: plural,
        translations: merged,
        field_mapping,
        fields,
        appendix_columns,
        csv: None,
    };

    // --- template resolution + generation -----------------------------------
    let bytes = if file_type == "html" {
        let template_path = decl
            .templates
            .as_ref()
            .and_then(|t| t.get("html"))
            .cloned()
            .unwrap_or_else(|| format!("templates/{entity_name}_export_template.html"));
        let template_text = std::fs::read_to_string(&template_path)
            .map_err(|e| format!("html template read failed: {e}"))?;
        generate_html(&template_text, rows, &config)?
    } else {
        let template_path = decl
            .templates
            .as_ref()
            .and_then(|t| t.get("xlsx"))
            .cloned()
            .unwrap_or_else(|| format!("templates/{entity_name}_export_template.xlsx"));
        let scan = scan_xlsx_template(&template_path, &config.field_mapping, &config.translations)?;
        if file_type == "csv" {
            generate_csv(&scan, rows, &config)?
        } else {
            generate_xlsx(&scan, rows, &config)?
        }
    };

    Ok(ExportOutcome {
        filename,
        content_type,
        bytes,
    })
}

/// the filename timestamp — ISO with colons/dots dashed, millis precision,
/// mirror of `new Date().toISOString().replace(/[:.]/g, "-")`.
fn iso_timestamp_dashed_now() -> String {
    let now = jiff::Timestamp::now();
    let zoned = now.to_zoned_datetime(jiff::tz::TimeZone::UTC);
    let millis = now.subsec_nanosecond() / 1_000_000;
    let iso = format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        zoned.year(),
        zoned.month(),
        zoned.day(),
        zoned.hour(),
        zoned.minute(),
        zoned.second(),
        millis
    );
    iso.replace([':', '.'], "-")
}
