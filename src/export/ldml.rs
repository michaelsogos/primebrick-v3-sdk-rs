//! ldml — the dev pattern-override engine for export formatting (port of the
//! reference sdk src/export/ldml.ts — Fase 3a, ratified F6/F7). Byte parity
//! with the reference is the conformance contract: every error message is
//! byte-identical, the month name tables are the probe-derived statics of the
//! python mirror (themselves measured against the node Intl/ICU reference).

use jiff::Timestamp;
use jiff::tz::TimeZone;
use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};

use super::helpers::{
    NaiveMode, WallComponents, parse_iso_like, reanchor_wall_as_utc, utc_wall_components,
    wall_components_in,
};

// ---------------------------------------------------------------------------
// parsing
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
pub enum LdmlZoneSpec {
    Utc,
    Iana(String),
    Offset(i64),
    RecordIana,
}

#[derive(Clone, Debug, PartialEq)]
pub enum LdmlTokenKind {
    Year4,
    Year2,
    Month2,
    MonthShort,
    MonthLong,
    Day2,
    Hour2,
    Minute2,
    Second2,
    Literal,
}

#[derive(Clone, Debug)]
pub struct LdmlToken {
    pub kind: LdmlTokenKind,
    pub text: Option<String>,
}

#[derive(Clone, Debug)]
pub struct ParsedLdmlPattern {
    pub tokens: Vec<LdmlToken>,
    pub zone: LdmlZoneSpec,
    /// the pattern with the zone suffix stripped — the pure LDML part.
    pub body: String,
}

const TOKEN_TABLE: &[(&str, LdmlTokenKind)] = &[
    // longest-first ordering makes the scan greedy-unambiguous
    ("yyyy", LdmlTokenKind::Year4),
    ("yy", LdmlTokenKind::Year2),
    ("MMMM", LdmlTokenKind::MonthLong),
    ("MMM", LdmlTokenKind::MonthShort),
    ("MM", LdmlTokenKind::Month2),
    ("dd", LdmlTokenKind::Day2),
    ("HH", LdmlTokenKind::Hour2),
    ("mm", LdmlTokenKind::Minute2),
    ("ss", LdmlTokenKind::Second2),
];

fn is_time_kind(kind: &LdmlTokenKind) -> bool {
    matches!(
        kind,
        LdmlTokenKind::Hour2 | LdmlTokenKind::Minute2 | LdmlTokenKind::Second2
    )
}

/// Validate an IANA zone name through the same machinery that will perform
/// the conversion — invalid names fail at construction, never mid-stream.
fn assert_valid_iana(name: &str) -> Result<(), String> {
    TimeZone::get(name)
        .map(|_| ())
        .map_err(|_| format!("invalid IANA timezone \"{name}\" in export pattern zone suffix"))
}

/// Split the trailing `:{...}` zone suffix off the raw pattern, honoring LDML
/// quoting — a brace inside '...' literals is content, never syntax.
fn split_zone_suffix(pattern: &str) -> (String, Option<String>) {
    let chars: Vec<char> = pattern.chars().collect();
    let mut in_quote = false;
    let mut suffix_start: i64 = -1;
    let mut i = 0usize;
    while i < chars.len() {
        let ch = chars[i];
        if ch == '\'' {
            // LDML escape: '' is a literal quote — skip both
            if chars.get(i + 1) == Some(&'\'') {
                i += 2;
                continue;
            }
            in_quote = !in_quote;
            i += 1;
            continue;
        }
        if !in_quote && ch == '{' && i >= 1 && chars[i - 1] == ':' && suffix_start == -1 {
            // candidate only if it closes at the very end
            if pattern.ends_with('}') {
                suffix_start = i as i64 - 1;
            }
        }
        i += 1;
    }
    if suffix_start == -1 {
        return (pattern.to_string(), None);
    }
    let start = suffix_start as usize;
    // inner = chars between `:{` and the final `}` — byte slicing is safe:
    // the delimiters are ASCII at known char positions, and char boundaries
    // align because every char index tracks a boundary.
    let char_count = chars.len();
    let byte_of = |char_idx: usize| -> usize {
        if char_idx >= char_count {
            return pattern.len();
        }
        pattern
            .char_indices()
            .nth(char_idx)
            .map(|(b, _)| b)
            .unwrap_or(pattern.len())
    };
    let body_byte_end = byte_of(start);
    let inner_byte_start = byte_of(start + 2);
    let body = pattern[..body_byte_end].to_string();
    let inner = pattern[inner_byte_start..pattern.len() - 1].to_string();
    (body, Some(inner))
}

fn parse_zone_spec(suffix: Option<&str>) -> Result<LdmlZoneSpec, String> {
    match suffix {
        None => Ok(LdmlZoneSpec::Utc),
        Some("iana") => Ok(LdmlZoneSpec::RecordIana),
        Some(s) => {
            let re = regex::Regex::new(r"^([+-])(\d{2}):(\d{2})$").expect("offset re");
            if let Some(m) = re.captures(s) {
                let sign = if m.get(1).expect("sign").as_str() == "-" {
                    -1i64
                } else {
                    1i64
                };
                let hh: i64 = m.get(2).expect("hh").as_str().parse().unwrap_or(0);
                let mm: i64 = m.get(3).expect("mm").as_str().parse().unwrap_or(0);
                return Ok(LdmlZoneSpec::Offset(sign * (hh * 60 + mm)));
            }
            assert_valid_iana(s)?;
            Ok(LdmlZoneSpec::Iana(s.to_string()))
        }
    }
}

/// Parse + validate the dev pattern. Every malformation is a loud
/// construction error naming the column — never a silent degradation.
pub fn parse_ldml_pattern(pattern: &str, column_key: &str) -> Result<ParsedLdmlPattern, String> {
    if pattern.is_empty() {
        return Err(format!(
            "export pattern for column \"{column_key}\" must be a non-empty string"
        ));
    }
    let (body, suffix) = split_zone_suffix(pattern);
    let zone = parse_zone_spec(suffix.as_deref())?;

    let chars: Vec<char> = body.chars().collect();
    let mut tokens: Vec<LdmlToken> = Vec::new();
    let mut i = 0usize;
    let mut literal = String::new();
    macro_rules! flush_literal {
        () => {
            if !literal.is_empty() {
                tokens.push(LdmlToken {
                    kind: LdmlTokenKind::Literal,
                    text: Some(std::mem::take(&mut literal)),
                });
            }
        };
    }
    while i < chars.len() {
        let ch = chars[i];
        if ch == '\'' {
            if chars.get(i + 1) == Some(&'\'') {
                literal.push('\'');
                i += 2;
                continue;
            }
            // ICU quoting semantics: inside a quoted section a doubled '' is
            // a literal apostrophe, NOT the close — the quote closes only at
            // a single undoubled '.
            let mut j = i + 1;
            let mut segment_closed = false;
            while j < chars.len() {
                if chars[j] == '\'' {
                    if chars.get(j + 1) == Some(&'\'') {
                        literal.push('\'');
                        j += 2;
                        continue;
                    }
                    segment_closed = true;
                    break;
                }
                literal.push(chars[j]);
                j += 1;
            }
            if !segment_closed {
                return Err(format!(
                    "export pattern for column \"{column_key}\": unterminated quoted literal in \"{pattern}\""
                ));
            }
            i = j + 1;
            continue;
        }
        let remaining: String = chars[i..].iter().collect();
        let hit = TOKEN_TABLE
            .iter()
            .find(|(tok, _)| remaining.starts_with(tok));
        if let Some((tok, kind)) = hit {
            flush_literal!();
            tokens.push(LdmlToken {
                kind: kind.clone(),
                text: None,
            });
            i += tok.chars().count();
            continue;
        }
        if ch.is_ascii_alphabetic() {
            return Err(format!(
                "export pattern for column \"{column_key}\": unknown token letter \"{ch}\" in \"{pattern}\" — the supported subset is yyyy yy MMMM MMM MM dd HH mm ss (letters never pass silently: typo-guard)"
            ));
        }
        literal.push(ch);
        i += 1;
    }
    flush_literal!();
    if tokens.iter().all(|t| t.kind == LdmlTokenKind::Literal) {
        return Err(format!(
            "export pattern for column \"{column_key}\" carries no date tokens at all — \"{pattern}\""
        ));
    }
    Ok(ParsedLdmlPattern { tokens, zone, body })
}

static PARSE_CACHE: LazyLock<Mutex<HashMap<String, ParsedLdmlPattern>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

pub fn cached_parse_ldml(pattern: &str, column_key: &str) -> Result<ParsedLdmlPattern, String> {
    if let Some(hit) = PARSE_CACHE.lock().expect("ldml cache").get(pattern) {
        return Ok(hit.clone());
    }
    let parsed = parse_ldml_pattern(pattern, column_key)?;
    PARSE_CACHE
        .lock()
        .expect("ldml cache")
        .insert(pattern.to_string(), parsed.clone());
    Ok(parsed)
}

/// Validate the parsed pattern against the column's meta-derived export type.
/// Throws the construction error — byte-mirror of the reference.
pub fn validate_ldml_for_column(
    parsed: &ParsedLdmlPattern,
    export_type: &str,
    timezone_field: Option<&str>,
    column_key: &str,
) -> Result<(), String> {
    if !matches!(export_type, "datetime" | "date" | "dateonly") {
        return Err(format!(
            "export pattern for column \"{column_key}\": datetime-family pattern on type \"{export_type}\" — the pattern family must match the column type family (datetime patterns apply to datetime/date/dateonly)"
        ));
    }
    if export_type == "dateonly" {
        let time_token = parsed.tokens.iter().find(|t| is_time_kind(&t.kind));
        if time_token.is_some() {
            return Err(format!(
                "export pattern for column \"{column_key}\": time tokens on a dateonly civil-date column are a construction error — a calendar date has no hours and is never a fake midnight"
            ));
        }
        if parsed.zone != LdmlZoneSpec::Utc {
            return Err(format!(
                "export pattern for column \"{column_key}\": a zone suffix on a dateonly civil-date column is meaningless — a calendar date belongs to no timezone"
            ));
        }
    }
    if parsed.zone == LdmlZoneSpec::RecordIana && timezone_field.is_none() {
        return Err(format!(
            "export pattern for column \"{column_key}\": {{iana}} requires the meta-derived timezoneField — the column carries no datetime_iana_toggle sibling, so per-row conversion has no source (never silent)"
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// culture tables — probe-derived statics (python mirror byte-exact; en-GB
// September is "Sept" — a measured CLDR fact, not a typo). Unknown locales
// fall back to en-GB — the platform default.
// ---------------------------------------------------------------------------

pub struct CultureNames {
    pub long: [&'static str; 12],
    pub short: [&'static str; 12],
}

static MONTH_EN: CultureNames = CultureNames {
    long: [
        "January",
        "February",
        "March",
        "April",
        "May",
        "June",
        "July",
        "August",
        "September",
        "October",
        "November",
        "December",
    ],
    short: [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sept", "Oct", "Nov", "Dec",
    ],
};

static MONTH_IT: CultureNames = CultureNames {
    long: [
        "gennaio",
        "febbraio",
        "marzo",
        "aprile",
        "maggio",
        "giugno",
        "luglio",
        "agosto",
        "settembre",
        "ottobre",
        "novembre",
        "dicembre",
    ],
    short: [
        "gen", "feb", "mar", "apr", "mag", "giu", "lug", "ago", "set", "ott", "nov", "dic",
    ],
};

pub fn month_names(locale: &str) -> &'static CultureNames {
    match locale {
        "it-IT" => &MONTH_IT,
        _ => &MONTH_EN,
    }
}

// ---------------------------------------------------------------------------
// zone resolution + component extraction
// ---------------------------------------------------------------------------

/// Resolve the wall-clock components the pattern renders. Zone resolution is
/// ENTIRELY dev-declared (F6): naked pattern = UTC; declared suffixes
/// convert; record-iana reads the row's own sibling (missing sibling value
/// falls back to the request default zone).
pub fn resolve_wall_components(
    value: &str,
    parsed: &ParsedLdmlPattern,
    record: &primebrick_core::Value,
    timezone_field: Option<&str>,
    default_timezone: &str,
) -> Option<WallComponents> {
    let instant = parse_iso_like(value.trim(), NaiveMode::Utc)?;
    resolve_wall_from_instant(instant, parsed, record, timezone_field, default_timezone)
}

/// shared zone math once the instant is resolved — the ldml parse chain reads
/// naive forms as UTC (the Z-append doctrine of the reference parseInstant).
pub fn resolve_wall_from_instant(
    instant: Timestamp,
    parsed: &ParsedLdmlPattern,
    record: &primebrick_core::Value,
    timezone_field: Option<&str>,
    default_timezone: &str,
) -> Option<WallComponents> {
    match &parsed.zone {
        LdmlZoneSpec::Utc => Some(utc_wall_components(instant)),
        LdmlZoneSpec::Offset(minutes) => {
            let shifted = instant + jiff::SignedDuration::from_secs(minutes * 60);
            Some(utc_wall_components(shifted))
        }
        LdmlZoneSpec::Iana(name) => {
            let tz = TimeZone::get(name).ok()?;
            let wall = wall_components_in(instant, &tz);
            // re-anchor then re-extract — mirrors the reference chain where
            // applyTimezone returns a UTC-anchored instant whose UTC wall IS
            // the target wall, and componentsOf reads the UTC fields.
            let reanchored = reanchor_wall_as_utc(&wall);
            Some(utc_wall_components(reanchored))
        }
        LdmlZoneSpec::RecordIana => {
            let row_tz = timezone_field.and_then(|field| {
                record
                    .as_object()
                    .and_then(|o| o.get(field))
                    .and_then(primebrick_core::Value::as_str)
            });
            let tz_name = row_tz.unwrap_or(default_timezone);
            let tz = TimeZone::get(tz_name).ok()?;
            let wall = wall_components_in(instant, &tz);
            let reanchored = reanchor_wall_as_utc(&wall);
            Some(utc_wall_components(reanchored))
        }
    }
}

/// Civil-date components — face value, zone-free by construction.
pub fn civil_components(value: &str) -> Option<WallComponents> {
    let text = value.trim();
    let re = regex::Regex::new(r"^(\d{4})-(\d{2})-(\d{2})").expect("civil re");
    let m = re.captures(text)?;
    Some(WallComponents {
        year: m.get(1).expect("y").as_str().parse().ok()?,
        month: m.get(2).expect("m").as_str().parse().ok()?,
        day: m.get(3).expect("d").as_str().parse().ok()?,
        hour: 0,
        minute: 0,
        second: 0,
    })
}

// ---------------------------------------------------------------------------
// rendering — csv/html byte-exact in the request culture
// ---------------------------------------------------------------------------

pub fn render_ldml(tokens: &[LdmlToken], wall: &WallComponents, locale: &str) -> String {
    let names = month_names(locale);
    let mut out = String::new();
    for t in tokens {
        match t.kind {
            LdmlTokenKind::Year4 => out.push_str(&format!("{:04}", wall.year)),
            LdmlTokenKind::Year2 => out.push_str(&format!("{:02}", wall.year.rem_euclid(100))),
            LdmlTokenKind::Month2 => out.push_str(&format!("{:02}", wall.month)),
            LdmlTokenKind::MonthShort => out.push_str(names.short[(wall.month - 1) as usize]),
            LdmlTokenKind::MonthLong => out.push_str(names.long[(wall.month - 1) as usize]),
            LdmlTokenKind::Day2 => out.push_str(&format!("{:02}", wall.day)),
            LdmlTokenKind::Hour2 => out.push_str(&format!("{:02}", wall.hour)),
            LdmlTokenKind::Minute2 => out.push_str(&format!("{:02}", wall.minute)),
            LdmlTokenKind::Second2 => out.push_str(&format!("{:02}", wall.second)),
            LdmlTokenKind::Literal => out.push_str(t.text.as_deref().unwrap_or("")),
        }
    }
    out
}

// ---------------------------------------------------------------------------
// xlsx conversion — LDML → Excel numFmt with culture pinning (F7 ratified)
// ---------------------------------------------------------------------------

fn excel_token(kind: &LdmlTokenKind) -> &'static str {
    match kind {
        LdmlTokenKind::Year4 => "yyyy",
        LdmlTokenKind::Year2 => "yy",
        LdmlTokenKind::Month2 => "mm",
        LdmlTokenKind::MonthShort => "mmm",
        LdmlTokenKind::MonthLong => "mmmm",
        LdmlTokenKind::Day2 => "dd",
        LdmlTokenKind::Hour2 => "hh",
        LdmlTokenKind::Minute2 => "mm",
        LdmlTokenKind::Second2 => "ss",
        LdmlTokenKind::Literal => "",
    }
}

/// numFmt literals: date/time separators pass verbatim (probe-verified);
/// anything letter-bearing is double-quoted the Excel way.
fn excel_literal(text: &str) -> String {
    let verbatim_re = regex::Regex::new(r"^[\s/.:\-]+$").expect("verbatim re");
    if verbatim_re.is_match(text) {
        return text.to_string();
    }
    format!("\"{}\"", text.replace('"', "\"\""))
}

pub fn ldml_to_excel_numfmt(parsed: &ParsedLdmlPattern, locale: &str) -> String {
    let mut out = String::new();
    let mut textual = false;
    for t in &parsed.tokens {
        if t.kind == LdmlTokenKind::Literal {
            out.push_str(&excel_literal(t.text.as_deref().unwrap_or("")));
            continue;
        }
        if matches!(t.kind, LdmlTokenKind::MonthShort | LdmlTokenKind::MonthLong) {
            textual = true;
        }
        out.push_str(excel_token(&t.kind));
    }
    if textual {
        format!("[$-{locale}]{out}")
    } else {
        out
    }
}

/// One-call convenience for the consumption layers: format a datetime-family
/// value through the dev pattern to its final byte form (csv/html).
pub fn format_pattern_value(
    value: &str,
    parsed: &ParsedLdmlPattern,
    locale: &str,
    record: &primebrick_core::Value,
    timezone_field: Option<&str>,
    default_timezone: &str,
) -> Option<String> {
    let wall = resolve_wall_components(value, parsed, record, timezone_field, default_timezone)?;
    Some(render_ldml(&parsed.tokens, &wall, locale))
}

/// Civil-date variant — face value, never any zone math.
pub fn format_pattern_civil_value(
    value: &str,
    parsed: &ParsedLdmlPattern,
    locale: &str,
) -> Option<String> {
    let wall = civil_components(value)?;
    Some(render_ldml(&parsed.tokens, &wall, locale))
}
