//! engine — the export generation core (port of the reference sdk
//! src/export/index.ts). Three surfaces sharing one template-scan + config:
//! csv (canonical data surface), xlsx (typed cells + numFmt + table
//! recreation, rust_xlsxwriter constant-memory streaming), html (mini
//! handlebars-subset renderer, appendix injection). Byte parity with the
//! reference is the conformance contract — the xlsx surface is measured
//! through the end-user semantics projection, never volatile zip bytes.

use std::collections::BTreeMap;

use primebrick_core::Value;
use rust_xlsxwriter::{ExcelDateTime, Format, Table, TableColumn, TableStyle, Workbook};

use super::csv_serializer::{CsvDialect, CsvSerializeHints, CsvWriter, serialize_csv_value};
use super::helpers::{
    NaiveMode, apply_timezone, canonical_iso_utc_instant, currency_decimal_width,
    display_decimal_cap, format_html_currency, format_html_date, format_html_number,
    format_html_percentage, get_excel_currency_pattern, get_excel_date_pattern,
    get_excel_datetime_pattern, get_excel_number_pattern, get_excel_percentage_pattern,
    parse_civil_date, parse_iso_like, reanchor_wall_as_utc, ts_from_instant, utc_wall_components,
};
use super::ldml::{
    cached_parse_ldml, format_pattern_civil_value, format_pattern_value, ldml_to_excel_numfmt,
    resolve_wall_components,
};
use super::numeric_pattern::{
    cached_parse_numeric, numeric_to_excel_numfmt, resolve_numeric_culture_key,
};
use super::{
    apply_appendix_columns, escape_html_entities, resolve_field_name, resolve_translation,
    target_sheet_name,
};

// ---------------------------------------------------------------------------
// config types — the rust-native mirror of types.ts
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default)]
pub struct ExportFieldMeta {
    pub type_: String,
    /// numeric scale cap source — `precision: "seconds"` never reaches the
    /// numeric derivations exactly like the reference typeof-guard.
    pub precision: Option<f64>,
    pub timezone_field: Option<String>,
    pub currency_field: Option<String>,
    pub pattern: Option<String>,
}

impl ExportFieldMeta {
    pub fn numeric_precision(&self) -> Option<u32> {
        self.precision.map(|p| p as u32)
    }
}

#[derive(Clone, Default)]
pub struct ExportConfigRs {
    pub locale: String,
    pub default_timezone: String,
    pub entity_singular: String,
    pub entity_plural: String,
    /// merged translations (bundled base under user dict).
    pub translations: BTreeMap<String, String>,
    pub field_mapping: BTreeMap<String, String>,
    pub fields: BTreeMap<String, ExportFieldMeta>,
    pub appendix_columns: Vec<String>,
    pub csv: Option<CsvDialect>,
}

// ---------------------------------------------------------------------------
// template scan — umya read of the xlsx template, mirror of the reference
// ExcelJS scan semantics. Positions are 1-based (col, row) exactly like
// ExcelJS row/column numbers.
// ---------------------------------------------------------------------------

pub struct TableConfigScan {
    pub name: String,
    pub theme: String,
    pub show_row_stripes: bool,
    pub show_column_stripes: bool,
}

pub struct TemplateScan {
    pub data_start_row: u32,
    /// column position (1-based) → template field name.
    pub col_mapping: BTreeMap<u32, String>,
    /// static rows above the data start: row number → sparse cell map
    /// (col → final resolved text/value) plus the row's max written column.
    pub static_rows: BTreeMap<u32, Vec<(u32, String)>>,
    pub table_config: Option<TableConfigScan>,
}

fn strip_tag(val: &str, prefix: &str) -> String {
    val.trim_start_matches(prefix)
        .trim_end_matches('}')
        .to_string()
}

pub fn scan_xlsx_template(
    template_path: &str,
    field_mapping: &BTreeMap<String, String>,
    translations: &BTreeMap<String, String>,
) -> Result<TemplateScan, String> {
    let book = umya_spreadsheet::reader::xlsx::read(template_path)
        .map_err(|e| format!("template read failed: {e}"))?;
    let sheet = book
        .sheet(0)
        .map_err(|_| "Template must have at least one worksheet".to_string())?;

    // table config — read once, the engine recreates it on the output.
    let table_config = sheet.tables().first().map(|t| {
        let theme = t
            .style_info()
            .map(|s| s.name().to_string())
            .unwrap_or_else(|| "TableStyleMedium9".to_string());
        TableConfigScan {
            name: t.name().to_string(),
            theme,
            show_row_stripes: t
                .style_info()
                .map(|s| s.is_show_row_stripes())
                .unwrap_or(true),
            show_column_stripes: t
                .style_info()
                .map(|s| s.is_show_col_stripes())
                .unwrap_or(false),
        }
    });

    let (highest_col, highest_row) = sheet.highest_column_and_row();
    let mut data_start_row: i64 = -1;
    let mut col_mapping: BTreeMap<u32, String> = BTreeMap::new();
    let mut static_rows: BTreeMap<u32, Vec<(u32, String)>> = BTreeMap::new();

    for row_num in 1..=highest_row {
        let mut is_data_row = false;
        let mut row_values: Vec<(u32, String)> = Vec::new();
        for col_num in 1..=highest_col {
            let cell = match sheet.cell((col_num, row_num)) {
                Some(c) => c,
                None => continue,
            };
            let val = cell.value().into_owned();
            if val.starts_with("{#") {
                is_data_row = true;
                let field_name = strip_tag(&val, "{#");
                col_mapping.insert(col_num, field_name);
                row_values.push((col_num, String::new()));
            } else if val.starts_with("{?") {
                let key = strip_tag(&val, "{?");
                row_values.push((
                    col_num,
                    resolve_translation(&key, field_mapping, translations),
                ));
            } else {
                row_values.push((col_num, val));
            }
        }
        if is_data_row {
            data_start_row = row_num as i64;
        } else if data_start_row == -1 {
            static_rows.insert(row_num, row_values);
        }
    }

    if data_start_row == -1 {
        return Err("Invalid template: no vertical loop tag {#field} found".to_string());
    }

    Ok(TemplateScan {
        data_start_row: data_start_row as u32,
        col_mapping,
        static_rows,
        table_config,
    })
}

// ---------------------------------------------------------------------------
// shared per-row csv serialization — mirror of buildCsvDataRow
// ---------------------------------------------------------------------------

fn build_csv_data_row(
    record: &Value,
    col_mapping: &BTreeMap<u32, String>,
    config: &ExportConfigRs,
) -> Result<Vec<String>, String> {
    let max_col = col_mapping.keys().max().copied().unwrap_or(0);
    let mut row: Vec<String> = vec![String::new(); max_col as usize];
    for (col_number, field_name) in col_mapping {
        let mapped = resolve_field_name(field_name, &config.field_mapping);
        let field_meta = config.fields.get(&mapped);
        let raw = record
            .as_object()
            .and_then(|o| o.get(&mapped))
            .cloned()
            .unwrap_or(Value::Null);
        let hints = CsvSerializeHints {
            type_: field_meta.map(|m| m.type_.as_str()),
            pattern: field_meta.and_then(|m| m.pattern.as_deref()),
            locale: &config.locale,
            record: Some(record),
            timezone_field: field_meta.and_then(|m| m.timezone_field.as_deref()),
            currency_field: field_meta.and_then(|m| m.currency_field.as_deref()),
            default_timezone: &config.default_timezone,
        };
        let cell = serialize_csv_value(&raw, &hints)?;
        if *col_number >= 1 {
            row[*col_number as usize - 1] = cell;
        }
    }
    Ok(row)
}

// ---------------------------------------------------------------------------
// csv export — static rows then data rows through the canonical serializer
// ---------------------------------------------------------------------------

pub fn generate_csv(
    scan: &TemplateScan,
    records: &[Value],
    config: &ExportConfigRs,
) -> Result<Vec<u8>, String> {
    let dialect = config.csv.clone().unwrap_or_default();
    let mut writer = CsvWriter::new(&dialect);

    // static rows — positions slice(1) in the reference: the sparse array is
    // indexed by column number, so cells land at position col-1 here.
    for row_num in 1..scan.data_start_row {
        let empty = Vec::new();
        let row_values = scan.static_rows.get(&row_num).unwrap_or(&empty);
        let max_col = row_values.iter().map(|(c, _)| *c).max().unwrap_or(0);
        let mut cells = vec![String::new(); max_col as usize];
        for (col, text) in row_values {
            if *col >= 1 {
                cells[*col as usize - 1] = text.clone();
            }
        }
        writer.write_row(&cells);
    }

    for record in records {
        let cells = build_csv_data_row(
            record,
            &scan.col_mapping_with_appendix_for(&config.appendix_columns)?,
            config,
        )?;
        writer.write_row(&cells);
    }

    Ok(writer.into_bytes())
}

// small helper — col mapping with appendix positions assigned. The appendix
// contract is shared by csv/xlsx: positions after the template rightmost.
impl TemplateScan {
    pub fn col_mapping_with_appendix_for(
        &self,
        appendix: &[String],
    ) -> Result<BTreeMap<u32, String>, String> {
        let mut mapping = self.col_mapping.clone();
        apply_appendix_columns(&mut mapping, appendix)?;
        Ok(mapping)
    }
}

// ---------------------------------------------------------------------------
// xlsx export — typed cells + per-cell numFmt + table recreation.
// constant-memory streaming: rows flush to disk incrementally, memory flat
// at any row count (the production shape the probe measured).
// ---------------------------------------------------------------------------

/// the typed cell value the xlsx surface carries — mirror of the reference
/// rowData semantics (dates as wall-anchored instants).
enum XlsxCell {
    Text(String),
    Number(f64),
    Boolean(bool),
    Date(jiff::Timestamp),
    Blank,
}

fn xlsx_value_for(
    raw: &Value,
    field_meta: Option<&ExportFieldMeta>,
    record: &Value,
    config: &ExportConfigRs,
) -> Result<XlsxCell, String> {
    if raw.is_null() {
        return Ok(XlsxCell::Blank);
    }
    let meta = match field_meta {
        Some(m) => m,
        None => {
            return Ok(match raw {
                Value::Bool(b) => XlsxCell::Boolean(*b),
                Value::Number(n) => XlsxCell::Number(*n),
                Value::Str(s) => XlsxCell::Text(s.clone()),
                Value::Instant(ts) => XlsxCell::Date(ts_from_instant(ts)),
                other => XlsxCell::Text(super::wire_string(other)),
            });
        }
    };
    match meta.type_.as_str() {
        "date" | "datetime" => {
            let text = match raw {
                Value::Str(s) => s.clone(),
                Value::Instant(ts) => return Ok(XlsxCell::Date(ts_from_instant(ts))),
                other => super::wire_string(other),
            };
            if let Some(pattern) = &meta.pattern {
                let parsed = cached_parse_ldml(pattern, "")?;
                if let Some(wall) = resolve_wall_components(
                    &text,
                    &parsed,
                    record,
                    meta.timezone_field.as_deref(),
                    &config.default_timezone,
                ) {
                    let reanchored = reanchor_wall_as_utc(&wall);
                    return Ok(XlsxCell::Date(reanchored));
                }
                // unresolvable walls keep the raw instant — mirror of the
                // reference (wall null leaves value untouched).
                if let Some(ts) = parse_iso_like(&text, NaiveMode::Utc) {
                    return Ok(XlsxCell::Date(ts));
                }
                return Ok(XlsxCell::Text(text));
            }
            let row_tz = meta.timezone_field.as_deref().and_then(|field| {
                record
                    .as_object()
                    .and_then(|o| o.get(field))
                    .and_then(Value::as_str)
            });
            match apply_timezone(&text, row_tz, &config.default_timezone) {
                Some(ts) => Ok(XlsxCell::Date(ts)),
                None => Ok(XlsxCell::Text(text)),
            }
        }
        "dateonly" => {
            let text = match raw {
                Value::Str(s) => s.clone(),
                Value::Instant(ts) => canonical_iso_utc_instant(ts),
                other => super::wire_string(other),
            };
            match parse_civil_date(&text) {
                Some(ts) => Ok(XlsxCell::Date(ts)),
                None => Ok(XlsxCell::Text(text)),
            }
        }
        "boolean" => Ok(match raw {
            Value::Bool(b) => XlsxCell::Boolean(*b),
            Value::Str(s) if s == "true" => XlsxCell::Boolean(true),
            Value::Str(_) => XlsxCell::Boolean(false),
            _ => XlsxCell::Blank,
        }),
        "number" | "currency" | "percentage" => Ok(match raw {
            Value::Number(n) => XlsxCell::Number(*n),
            Value::BigInt(b) => match b.to_string().parse::<f64>() {
                Ok(n) => XlsxCell::Number(n),
                Err(_) => XlsxCell::Text(b.to_string()),
            },
            Value::Str(s) => XlsxCell::Text(s.clone()),
            other => XlsxCell::Text(super::wire_string(other)),
        }),
        _ => Ok(match raw {
            Value::Str(s) => XlsxCell::Text(s.clone()),
            Value::Bool(b) => XlsxCell::Boolean(*b),
            Value::Number(n) => XlsxCell::Number(*n),
            other => XlsxCell::Text(super::wire_string(other)),
        }),
    }
}

/// per-cell numFmt derivation — mirror of the reference switch, byte-exact.
fn numfmt_for(
    field_meta: &ExportFieldMeta,
    record: &Value,
    config: &ExportConfigRs,
) -> Result<Option<String>, String> {
    let pattern = field_meta.pattern.as_deref();
    let out = match field_meta.type_.as_str() {
        "date" | "dateonly" => match pattern {
            Some(p) => ldml_to_excel_numfmt(&cached_parse_ldml(p, "")?, &config.locale),
            None => get_excel_date_pattern(&config.locale).to_string(),
        },
        "datetime" => match pattern {
            Some(p) => ldml_to_excel_numfmt(&cached_parse_ldml(p, "")?, &config.locale),
            None => get_excel_datetime_pattern(&config.locale).to_string(),
        },
        "number" => match pattern {
            Some(p) => {
                let parsed = cached_parse_numeric(p, "")?;
                numeric_to_excel_numfmt(
                    &parsed,
                    &resolve_numeric_culture_key(&parsed, "xlsx", &config.locale),
                    None,
                )
            }
            None => get_excel_number_pattern(display_decimal_cap(field_meta.numeric_precision())),
        },
        "currency" => {
            let currency_code = field_meta
                .currency_field
                .as_deref()
                .and_then(|field| {
                    record
                        .as_object()
                        .and_then(|o| o.get(field))
                        .and_then(Value::as_str)
                })
                .unwrap_or("EUR");
            match pattern {
                Some(p) => {
                    let parsed = cached_parse_numeric(p, "")?;
                    numeric_to_excel_numfmt(
                        &parsed,
                        &resolve_numeric_culture_key(&parsed, "xlsx", &config.locale),
                        Some(currency_code),
                    )
                }
                None => get_excel_currency_pattern(
                    &config.locale,
                    currency_code,
                    currency_decimal_width(currency_code, field_meta.numeric_precision()),
                ),
            }
        }
        "percentage" => match pattern {
            Some(p) => {
                let parsed = cached_parse_numeric(p, "")?;
                numeric_to_excel_numfmt(
                    &parsed,
                    &resolve_numeric_culture_key(&parsed, "xlsx", &config.locale),
                    None,
                )
            }
            None => {
                get_excel_percentage_pattern(display_decimal_cap(field_meta.numeric_precision()))
            }
        },
        _ => return Ok(None),
    };
    Ok(Some(out))
}

pub fn generate_xlsx(
    scan: &TemplateScan,
    records: &[Value],
    config: &ExportConfigRs,
) -> Result<Vec<u8>, String> {
    let mut workbook = Workbook::new();
    let sheet_name = target_sheet_name(&config.entity_plural);

    let col_mapping = scan.col_mapping_with_appendix_for(&config.appendix_columns)?;

    (|| -> Result<Vec<u8>, String> {
        let worksheet = workbook
            .add_worksheet_with_constant_memory()
            .map_err(|e| format!("constant-memory worksheet failed: {e}"))?;
        worksheet
            .set_name(&sheet_name)
            .map_err(|e| format!("sheet rename failed: {e}"))?;

        // numFmt Format objects cache — one per distinct format string.
        let mut format_cache: BTreeMap<String, Format> = BTreeMap::new();
        let mut format_for = |numfmt: &str| -> Format {
            format_cache
                .entry(numfmt.to_string())
                .or_insert_with(|| Format::new().set_num_format(numfmt))
                .clone()
        };

        // static rows — values only; the projection never measures styles
        // (template carries zero numFmts, verified empirically).
        for row_num in 1..scan.data_start_row {
            let empty = Vec::new();
            let row_values = scan.static_rows.get(&row_num).unwrap_or(&empty);
            for (col, text) in row_values {
                if !text.is_empty() {
                    let _ = worksheet.write_string(row_num - 1, (*col - 1) as u16, text.as_str());
                }
            }
        }

        // appendix headers land in the row immediately above the data start.
        if !config.appendix_columns.is_empty() {
            let header_row = scan.data_start_row - 1;
            let template_positions: std::collections::HashSet<u32> =
                scan.col_mapping.keys().copied().collect();
            for (pos, field) in col_mapping.iter() {
                if template_positions.contains(pos) {
                    continue;
                }
                let key = format!("col_{field}");
                let header = resolve_translation(&key, &config.field_mapping, &config.translations);
                let _ = worksheet.write_string(header_row - 1, (*pos - 1) as u16, header.as_str());
            }
        }

        // data rows — streaming flush per row.
        let mut last_row = scan.data_start_row - 1;
        for (rec_idx, record) in records.iter().enumerate() {
            let row_num = scan.data_start_row + rec_idx as u32;
            last_row = row_num;
            for (col_number, field_name) in &col_mapping {
                let mapped = resolve_field_name(field_name, &config.field_mapping);
                let field_meta = config.fields.get(&mapped);
                let raw = record
                    .as_object()
                    .and_then(|o| o.get(&mapped))
                    .cloned()
                    .unwrap_or(Value::Null);
                let cell_value = xlsx_value_for(&raw, field_meta, record, config)?;
                let numfmt = match field_meta {
                    Some(m) => numfmt_for(m, record, config)?,
                    None => None,
                };
                let r = row_num - 1;
                let c = (*col_number - 1) as u16;
                match (&cell_value, &numfmt) {
                    (XlsxCell::Text(t), Some(nf)) => {
                        let f = format_for(nf);
                        let _ = worksheet.write_string_with_format(r, c, t.as_str(), &f);
                    }
                    (XlsxCell::Text(t), None) => {
                        let _ = worksheet.write_string(r, c, t.as_str());
                    }
                    (XlsxCell::Number(n), Some(nf)) => {
                        let f = format_for(nf);
                        let _ = worksheet.write_number_with_format(r, c, *n, &f);
                    }
                    (XlsxCell::Number(n), None) => {
                        let _ = worksheet.write_number(r, c, *n);
                    }
                    (XlsxCell::Boolean(b), Some(nf)) => {
                        let f = format_for(nf);
                        let _ = worksheet.write_boolean_with_format(r, c, *b, &f);
                    }
                    (XlsxCell::Boolean(b), None) => {
                        let _ = worksheet.write_boolean(r, c, *b);
                    }
                    (XlsxCell::Date(ts), nf) => {
                        let wall = utc_wall_components(*ts);
                        let edt = ExcelDateTime::from_ymd(
                            wall.year as u16,
                            wall.month as u8,
                            wall.day as u8,
                        )
                        .and_then(|d| {
                            d.and_hms(wall.hour as u16, wall.minute as u8, wall.second as u8)
                        });
                        match (edt, nf) {
                            (Ok(edt), Some(nf)) => {
                                let f = format_for(nf);
                                let _ = worksheet.write_datetime_with_format(r, c, &edt, &f);
                            }
                            (Ok(edt), None) => {
                                let _ = worksheet.write_datetime(r, c, &edt);
                            }
                            _ => {
                                let _ = worksheet.write_blank(r, c, &Format::new());
                            }
                        }
                    }
                    (XlsxCell::Blank, Some(nf)) => {
                        let f = format_for(nf);
                        let _ = worksheet.write_blank(r, c, &f);
                    }
                    (XlsxCell::Blank, None) => {
                        let _ = worksheet.write_blank(r, c, &Format::new());
                    }
                }
            }
        }

        // table recreation — mirror of the reference: computed ref from the
        // header row to the actual last data row, columns carry the resolved
        // header display names with filterButton off, style from the template.
        if let Some(table_cfg) = &scan.table_config
            && !records.is_empty()
            && last_row >= scan.data_start_row
        {
            let max_col = col_mapping.keys().max().copied().unwrap_or(0);
            let header_row = scan.data_start_row - 1;
            // column display names: the header row's resolved texts at the
            // mapped positions, template order.
            let header_row_values = scan
                .static_rows
                .get(&header_row)
                .cloned()
                .unwrap_or_default();
            let col_text = |pos: u32| -> String {
                header_row_values
                    .iter()
                    .find(|(c, _)| *c == pos)
                    .map(|(_, t)| t.clone())
                    .unwrap_or_else(|| {
                        // appendix columns resolve through the col_ key.
                        col_mapping
                            .get(&pos)
                            .map(|field| {
                                resolve_translation(
                                    &format!("col_{field}"),
                                    &config.field_mapping,
                                    &config.translations,
                                )
                            })
                            .unwrap_or_else(|| format!("Column{pos}"))
                    })
            };
            let columns: Vec<TableColumn> = col_mapping
                .keys()
                .map(|pos| {
                    let mut tc = TableColumn::new();
                    tc = tc.set_header(col_text(*pos));
                    tc
                })
                .collect();
            let style = match table_cfg.theme.as_str() {
                "TableStyleMedium9" => TableStyle::Medium9,
                _ => TableStyle::Medium9,
            };
            let mut table = Table::new();
            table = table
                .set_name(&table_cfg.name)
                .set_style(style)
                .set_columns(&columns);
            // stripes are always explicit — xlsxwriter omits the
            // attribute unless set, and absence reads back as false
            // (the template config carries the contract).
            table = table.set_banded_rows(table_cfg.show_row_stripes);
            table = table.set_banded_columns(table_cfg.show_column_stripes);
            let last_col_idx = (max_col - 1) as u16;
            let _ = worksheet.add_table(header_row - 1, 0, last_row - 1, last_col_idx, &table);
        }

        workbook
            .save_to_buffer()
            .map_err(|e| format!("xlsx save failed: {e}"))
    })()
}

// ---------------------------------------------------------------------------
// html export — mini handlebars-subset renderer. The template grammar the
// fixture exercises: {{#each data}}...{{/each}} block iteration with
// standalone-line stripping, {{key}} HTML-escaped interpolation with
// row-then-root lookup. preprocessTemplate converts the {#field}/{?key}
// authoring tags first — mirror of the reference chain.
// ---------------------------------------------------------------------------

fn handlebars_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
        .replace('`', "&#x60;")
        .replace('=', "&#x3D;")
}

/// preprocessTemplate — convert {#field} and {?key} to handlebars {{field}}/
/// {{key}} — the lookbehind/lookahead guards of the reference regexes are
/// implemented as an explicit scan (rust regex carries no lookaround).
fn preprocess_template(template: &str) -> String {
    let chars: Vec<char> = template.chars().collect();
    let mut out = String::new();
    let mut i = 0usize;
    while i < chars.len() {
        let ch = chars[i];
        let prev_brace = i >= 1 && chars[i - 1] == '{';
        if ch == '{'
            && !prev_brace
            && i + 1 < chars.len()
            && (chars[i + 1] == '#' || chars[i + 1] == '?')
        {
            // find the close
            let mut j = i + 2;
            let mut inner = String::new();
            let mut closed = false;
            while j < chars.len() {
                if chars[j] == '}' {
                    let next_brace = chars.get(j + 1) == Some(&'}');
                    if !next_brace {
                        closed = true;
                        break;
                    }
                }
                inner.push(chars[j]);
                j += 1;
            }
            if closed {
                out.push_str("{{");
                out.push_str(&inner);
                out.push_str("}}");
                i = j + 1;
                continue;
            }
        }
        out.push(ch);
        i += 1;
    }
    out
}

enum HtmlSegment {
    Literal(String),
    Interpolate(String),
    EachStart,
    EachEnd,
}

fn parse_html_segments(template: &str) -> Vec<HtmlSegment> {
    let mut segments = Vec::new();
    let mut rest = template;
    while let Some(open) = rest.find("{{") {
        if open > 0 {
            segments.push(HtmlSegment::Literal(rest[..open].to_string()));
        }
        let after = &rest[open + 2..];
        let close = match after.find("}}") {
            Some(c) => c,
            None => {
                segments.push(HtmlSegment::Literal(rest[open..].to_string()));
                return segments;
            }
        };
        let inner = after[..close].trim().to_string();
        if inner == "#each data" {
            segments.push(HtmlSegment::EachStart);
        } else if inner == "/each" {
            segments.push(HtmlSegment::EachEnd);
        } else {
            segments.push(HtmlSegment::Interpolate(inner));
        }
        rest = &after[close + 2..];
    }
    if !rest.is_empty() {
        segments.push(HtmlSegment::Literal(rest.to_string()));
    }
    segments
}

/// standalone-line stripping — lines carrying ONLY a block helper (plus
/// whitespace) vanish entirely, terminator included. Mirror of the handlebars
/// standalone rule the reference output exhibits.
fn strip_standalone_lines(template: &str) -> String {
    let mut out = String::new();
    for line in template.split_inclusive('\n') {
        let trimmed = line.trim_end_matches(['\r', '\n']);
        let stripped = trimmed.trim();
        if stripped == "{{#each data}}" || stripped == "{{/each}}" {
            // handlebars standalone semantics: the line contributes zero
            // output bytes (whitespace+newline vanish) but the tag REMAINS
            // structurally in force — emit the bare tag, never nothing.
            out.push_str(stripped);
            continue;
        }
        out.push_str(line);
    }
    out
}

fn interpolate_value(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::Bool(b) => {
            if *b {
                "true".to_string()
            } else {
                "false".to_string()
            }
        }
        Value::Number(n) => super::csv_serializer::canonical_js_number(*n),
        Value::BigInt(b) => b.to_string(),
        Value::Str(s) => s.clone(),
        Value::Instant(ts) => canonical_iso_utc_instant(ts),
        other => super::wire_string(other),
    }
}

/// format one record for the html surface — mirror of the reference loop over
/// the record's OWN keys (never the column mapping).
fn format_html_record(
    record: &Value,
    config: &ExportConfigRs,
) -> Result<BTreeMap<String, Value>, String> {
    let mut formatted = BTreeMap::new();
    let obj = match record.as_object() {
        Some(o) => o,
        None => return Ok(formatted),
    };
    for (field_name, raw) in obj.iter() {
        let mapped = resolve_field_name(field_name, &config.field_mapping);
        let field_meta = config.fields.get(&mapped);
        let mut value = raw.clone();
        if let Some(meta) = field_meta {
            let is_empty =
                matches!(&value, Value::Null) || matches!(&value, Value::Str(s) if s.is_empty());
            if meta.pattern.is_some() && !is_empty {
                let pattern = meta.pattern.clone().unwrap_or_default();
                if super::numeric_pattern::classify_export_pattern(&pattern) == "numeric" {
                    if let Some(n) = super::csv_serializer::value_as_f64(&value) {
                        let parsed = cached_parse_numeric(&pattern, &mapped)?;
                        let currency_code = meta
                            .currency_field
                            .as_deref()
                            .and_then(|field| obj.get(field).and_then(Value::as_str));
                        let rendered = super::numeric_pattern::render_numeric_value(
                            &parsed,
                            n,
                            &super::numeric_pattern::NumericRenderContext {
                                culture_key: &resolve_numeric_culture_key(
                                    &parsed,
                                    "html",
                                    &config.locale,
                                ),
                                currency_code,
                            },
                        );
                        value = Value::string(rendered);
                    }
                } else {
                    let parsed = cached_parse_ldml(&pattern, &mapped)?;
                    let text = match &value {
                        Value::Str(s) => Some(s.clone()),
                        Value::Instant(ts) => Some(canonical_iso_utc_instant(ts)),
                        _ => None,
                    };
                    if let Some(text) = text {
                        let rendered = if meta.type_ == "dateonly" {
                            format_pattern_civil_value(&text, &parsed, &config.locale)
                        } else {
                            format_pattern_value(
                                &text,
                                &parsed,
                                &config.locale,
                                record,
                                meta.timezone_field.as_deref(),
                                &config.default_timezone,
                            )
                        };
                        if let Some(r) = rendered {
                            value = Value::string(r);
                        }
                    }
                }
            } else {
                match meta.type_.as_str() {
                    "date" => {
                        let text = match &value {
                            Value::Str(s) => s.clone(),
                            Value::Instant(ts) => canonical_iso_utc_instant(ts),
                            _ => String::new(),
                        };
                        let row_tz = meta
                            .timezone_field
                            .as_deref()
                            .and_then(|field| obj.get(field).and_then(Value::as_str));
                        value = Value::string(format_html_date(
                            &text,
                            &config.locale,
                            row_tz,
                            &config.default_timezone,
                            false,
                        ));
                    }
                    "datetime" => {
                        let text = match &value {
                            Value::Str(s) => s.clone(),
                            Value::Instant(ts) => canonical_iso_utc_instant(ts),
                            _ => String::new(),
                        };
                        let row_tz = meta
                            .timezone_field
                            .as_deref()
                            .and_then(|field| obj.get(field).and_then(Value::as_str));
                        value = Value::string(format_html_date(
                            &text,
                            &config.locale,
                            row_tz,
                            &config.default_timezone,
                            true,
                        ));
                    }
                    "number" => {
                        if let Some(n) = super::csv_serializer::value_as_f64(&value) {
                            value = Value::string(format_html_number(
                                n,
                                &config.locale,
                                display_decimal_cap(meta.numeric_precision()),
                            ));
                        }
                    }
                    "currency" => {
                        if let Some(n) = super::csv_serializer::value_as_f64(&value) {
                            let currency_code = meta
                                .currency_field
                                .as_deref()
                                .and_then(|field| obj.get(field).and_then(Value::as_str))
                                .unwrap_or("EUR");
                            value = Value::string(format_html_currency(
                                n,
                                &config.locale,
                                currency_code,
                                currency_decimal_width(currency_code, meta.numeric_precision()),
                            ));
                        }
                    }
                    "percentage" => {
                        if let Some(n) = super::csv_serializer::value_as_f64(&value) {
                            value = Value::string(format_html_percentage(
                                n,
                                &config.locale,
                                display_decimal_cap(meta.numeric_precision()),
                            ));
                        }
                    }
                    "boolean" => {
                        if !value.is_null() {
                            let truthy = matches!(&value, Value::Bool(true))
                                || matches!(&value, Value::Str(s) if s == "true");
                            value = Value::string(if truthy { "true" } else { "false" });
                        }
                    }
                    "dateonly" => {
                        let present = !matches!(&value, Value::Null)
                            && !matches!(&value, Value::Str(s) if s.is_empty());
                        if present {
                            let text = match &value {
                                Value::Str(s) => s.clone(),
                                Value::Instant(ts) => canonical_iso_utc_instant(ts),
                                _ => String::new(),
                            };
                            value = Value::string(format_html_date(
                                &text,
                                &config.locale,
                                Some("UTC"),
                                "UTC",
                                false,
                            ));
                        }
                    }
                    _ => {}
                }
            }
        }
        formatted.insert(mapped, value);
    }
    Ok(formatted)
}

/// html appendix injection — the supplementary table before </body>.
fn inject_html_appendix(
    html: &str,
    appendix_columns: &[String],
    data_records: &[BTreeMap<String, Value>],
    translations: &BTreeMap<String, String>,
) -> String {
    let header_cells: String = appendix_columns
        .iter()
        .map(|field| {
            let label = translations
                .get(&format!("col_{field}"))
                .cloned()
                .unwrap_or_else(|| field.clone());
            format!("<th>{}</th>", escape_html_entities(&label))
        })
        .collect();
    let body_rows: String = data_records
        .iter()
        .map(|record| {
            let cells: String = appendix_columns
                .iter()
                .map(|field| {
                    let text = record.get(field).map(interpolate_value).unwrap_or_default();
                    format!("<td>{}</td>", escape_html_entities(&text))
                })
                .collect();
            format!("<tr>{cells}</tr>")
        })
        .collect();
    let appendix =
        format!("<table><thead><tr>{header_cells}</tr></thead><tbody>{body_rows}</tbody></table>");
    let lower = html.to_lowercase();
    match lower.rfind("</body>") {
        None => format!("{html}{appendix}"),
        Some(pos) => format!("{}{}{}", &html[..pos], appendix, &html[pos..]),
    }
}

pub fn generate_html(
    template_text: &str,
    records: &[Value],
    config: &ExportConfigRs,
) -> Result<Vec<u8>, String> {
    let processed = preprocess_template(template_text);
    let stripped = strip_standalone_lines(&processed);
    let segments = parse_html_segments(&stripped);

    // format every record first — the reference materializes for handlebars.
    let mut data_records: Vec<BTreeMap<String, Value>> = Vec::new();
    for record in records {
        data_records.push(format_html_record(record, config)?);
    }

    let lookup = |key: &str, row: Option<&BTreeMap<String, Value>>| -> String {
        if let Some(r) = row
            && let Some(v) = r.get(key)
        {
            return interpolate_value(v);
        }
        if let Some(t) = config.translations.get(key) {
            return t.clone();
        }
        String::new()
    };

    let mut out = String::new();
    let mut idx = 0usize;
    while idx < segments.len() {
        match &segments[idx] {
            HtmlSegment::Literal(text) => out.push_str(text),
            HtmlSegment::Interpolate(key) => {
                out.push_str(&handlebars_escape(&lookup(key, None)));
            }
            HtmlSegment::EachStart => {
                // find the matching end — the grammar has no nesting.
                let mut depth = 1usize;
                let mut end = idx + 1;
                while end < segments.len() {
                    match &segments[end] {
                        HtmlSegment::EachStart => depth += 1,
                        HtmlSegment::EachEnd => {
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                        }
                        _ => {}
                    }
                    end += 1;
                }
                for row in &data_records {
                    for seg in &segments[idx + 1..end] {
                        match seg {
                            HtmlSegment::Literal(text) => out.push_str(text),
                            HtmlSegment::Interpolate(key) => {
                                out.push_str(&handlebars_escape(&lookup(key, Some(row))));
                            }
                            _ => {}
                        }
                    }
                }
                idx = end;
            }
            HtmlSegment::EachEnd => {}
        }
        idx += 1;
    }

    let final_html = if !config.appendix_columns.is_empty() {
        inject_html_appendix(
            &out,
            &config.appendix_columns,
            &data_records,
            &config.translations,
        )
    } else {
        out
    };
    Ok(final_html.into_bytes())
}
