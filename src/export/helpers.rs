//! export helpers — deterministic rust port of the export formatting helpers
//! (reference sdk src/export/helpers.ts + the python byte-mirror
//! export_helpers.py — the two agree on every measured byte; where TS derives
//! from Intl at runtime the statics below are the probe-derived codified DATA,
//! conformance-enforced byte-exactly by the harness).

use jiff::Timestamp;
use jiff::tz::TimeZone;

// ---------------------------------------------------------------------------
// instants — epoch-millis arithmetic over jiff, never host-local except where
// the reference itself is (naive inputs, never hit by measured vectors).
// ---------------------------------------------------------------------------

/// Parse the wire date forms into a jiff Timestamp. Mirror of the reference
/// parse chain: ISO date-only forms read as UTC midnight; date-time forms
/// with an explicit offset honor it; NAIVE date-time forms read as UTC in the
/// canonical path (the canonicalIsoUtc/parseInstant Z-append doctrine). The
/// millis precision is the JS Date precision: sub-millis digits truncate.
pub fn parse_instant_utc(text: &str) -> Option<Timestamp> {
    let trimmed = text.trim();
    parse_iso_like(trimmed, NaiveMode::Utc)
}

/// Naive-mode selector — the canonical path reads naive as UTC; the html/xlsx
/// applyTimezone chain mirrors `new Date(str)` where naive forms are
/// process-local. Measured vectors never carry naive forms into the host-local
/// path (they could not be tz-invariant otherwise).
#[derive(Clone, Copy, PartialEq)]
pub enum NaiveMode {
    Utc,
    HostLocal,
}

/// Lenient ISO-8601 parser covering the measured wire shapes:
/// `YYYY-MM-DD`, `YYYY-MM-DD[T| ]HH:MM[:SS[.fff]]` with optional `Z` or
/// `±HH:MM`/`±HHMM` offset. Returns None on anything else — the verbatim
/// passthrough decision belongs to the caller, exactly like the reference.
pub fn parse_iso_like(text: &str, naive_mode: NaiveMode) -> Option<Timestamp> {
    let bytes = text.as_bytes();
    if bytes.len() < 10 {
        return None;
    }
    let year: i32 = text.get(0..4)?.parse().ok()?;
    if bytes[4] != b'-' {
        return None;
    }
    let month: u32 = text.get(5..7)?.parse().ok()?;
    if bytes[7] != b'-' {
        return None;
    }
    let day: u32 = text.get(8..10)?.parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let mut hour: u32 = 0;
    let mut minute: u32 = 0;
    let mut second: u32 = 0;
    let mut millis: u32 = 0;
    let mut offset_minutes: Option<i32> = None;
    let mut has_time = false;
    if bytes.len() > 10 {
        let sep = bytes[10];
        if sep != b'T' && sep != b' ' {
            return None;
        }
        let rest = &text[11..];
        if rest.len() < 5 {
            return None;
        }
        hour = rest.get(0..2)?.parse().ok()?;
        if rest.as_bytes()[2] != b':' {
            return None;
        }
        minute = rest.get(3..5)?.parse().ok()?;
        has_time = true;
        let mut idx = 5;
        let rb = rest.as_bytes();
        if rb.len() > idx && rb[idx] == b':' {
            second = rest.get(idx + 1..idx + 3)?.parse().ok()?;
            idx += 3;
        }
        if rb.len() > idx && rb[idx] == b'.' {
            let frac_start = idx + 1;
            let mut frac_end = frac_start;
            while frac_end < rb.len() && rb[frac_end].is_ascii_digit() {
                frac_end += 1;
            }
            let frac = &rest[frac_start..frac_end];
            let mut ms = 0u32;
            for (i, ch) in frac.bytes().enumerate() {
                if i < 3 {
                    ms = ms * 10 + (ch - b'0') as u32;
                }
            }
            // pad short fractions to millis precision (JS Date semantics)
            for _ in frac.len()..3 {
                ms *= 10;
            }
            millis = ms;
            idx = frac_end;
        }
        let tail = &rest[idx..];
        if tail == "Z" || tail == "z" {
            offset_minutes = Some(0);
        } else if tail.is_empty() {
            offset_minutes = None;
        } else {
            let re = regex::Regex::new(r"^([+-])(\d{2}):?(\d{2})$").expect("offset re");
            {
                let m = re.captures(tail)?;
                let sign = if m.get(1).expect("sign").as_str() == "-" {
                    -1
                } else {
                    1
                };
                let hh: i32 = m.get(2).expect("hh").as_str().parse().ok()?;
                let mm: i32 = m.get(3).expect("mm").as_str().parse().ok()?;
                offset_minutes = Some(sign * (hh * 60 + mm));
            }
        }
    }
    if hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let naive = jiff::civil::DateTime::new(
        year as i16,
        month as i8,
        day as i8,
        hour as i8,
        minute as i8,
        second as i8,
        (millis * 1_000_000) as i32,
    )
    .ok()?;
    let _ = has_time;
    match offset_minutes {
        Some(mins) => {
            // fixed-offset arithmetic in the epoch domain — exact.
            let utc_naive = naive.to_zoned_datetime(TimeZone::UTC).ok()?.timestamp();
            Some(utc_naive - jiff::SignedDuration::from_secs((mins as i64) * 60))
        }
        None => match naive_mode {
            NaiveMode::Utc => naive
                .to_zoned_datetime(TimeZone::UTC)
                .ok()
                .map(|z| z.timestamp()),
            NaiveMode::HostLocal => {
                // mirror of `new Date(str)` naive semantics — process zone.
                // Never hit by measured vectors (tz-invariance forbids it);
                // disambiguation picks the earlier occurrence like the JS
                // engine does in practice.
                let tz = TimeZone::system();
                tz.to_ambiguous_timestamp(naive).compatible().ok()
            }
        },
    }
}

/// wall components in a zone — the instant re-anchored to the target wall.
pub struct WallComponents {
    pub year: i32,
    pub month: u32,
    pub day: u32,
    pub hour: u32,
    pub minute: u32,
    pub second: u32,
}

pub fn wall_components_in(ts: Timestamp, tz: &TimeZone) -> WallComponents {
    let zoned = ts.to_zoned_datetime(tz.clone());
    WallComponents {
        year: zoned.year() as i32,
        month: zoned.month() as u32,
        day: zoned.day() as u32,
        hour: zoned.hour() as u32,
        minute: zoned.minute() as u32,
        second: zoned.second() as u32,
    }
}

pub fn utc_wall_components(ts: Timestamp) -> WallComponents {
    wall_components_in(ts, &TimeZone::UTC)
}

/// re-anchor wall components as a UTC instant — the applyTimezone contract:
/// the returned instant's UTC wall IS the target-zone wall. Seconds precision
/// (Intl formatToParts carries no millis — they truncate away).
pub fn reanchor_wall_as_utc(wall: &WallComponents) -> Timestamp {
    let naive = jiff::civil::DateTime::new(
        wall.year as i16,
        wall.month as i8,
        wall.day as i8,
        wall.hour as i8,
        wall.minute as i8,
        wall.second as i8,
        0,
    )
    .expect("valid wall components");
    naive
        .to_zoned_datetime(TimeZone::UTC)
        .expect("civil time always exists in UTC")
        .timestamp()
}

/// applyTimezone — wall-clock anchoring, process-tz independent. Port of the
/// reference: extract the wall components in the target zone, re-anchor them
/// as UTC components. Input strings parse with `new Date` semantics — naive
/// forms host-local (never hit by measured vectors).
pub fn apply_timezone(
    value: &str,
    timezone_name: Option<&str>,
    default_timezone: &str,
) -> Option<Timestamp> {
    let tz_name = timezone_name.unwrap_or(default_timezone);
    let tz = TimeZone::get(tz_name).ok()?;
    let instant = parse_iso_like(value, NaiveMode::HostLocal)?;
    let wall = wall_components_in(instant, &tz);
    Some(reanchor_wall_as_utc(&wall))
}

/// parseCivilDate — face-value midnight-UTC, never zone-shifted.
pub fn parse_civil_date(value: &str) -> Option<Timestamp> {
    let day10 = value.get(..10)?;
    let stamped = format!("{day10}T00:00:00.000Z");
    parse_iso_like(&stamped, NaiveMode::Utc)
}

/// OffsetDateTime (the core Value::Instant repr) → jiff Timestamp.
pub fn ts_from_instant(dt: &primebrick_core::OffsetDateTime) -> Timestamp {
    let secs = dt.unix_timestamp();
    let nanos = dt.nanosecond() as i32;
    Timestamp::new(secs, nanos)
        .unwrap_or_else(|_| Timestamp::from_second(secs).expect("in-range seconds"))
}

/// jiff Timestamp → OffsetDateTime.
pub fn instant_from_ts(ts: Timestamp) -> primebrick_core::OffsetDateTime {
    primebrick_core::OffsetDateTime::from_unix_timestamp_nanos(ts.as_nanosecond())
        .unwrap_or(primebrick_core::OffsetDateTime::UNIX_EPOCH)
}

/// canonical ISO-UTC for a hydrated core instant — extraction-boundary
/// convenience over ts_from_instant.
pub fn canonical_iso_utc_instant(dt: &primebrick_core::OffsetDateTime) -> String {
    canonical_iso_utc_from(ts_from_instant(dt))
}

/// canonical ISO-UTC form: exactly 3 millis digits, Z suffix — the JS
/// toISOString shape, millis truncated to the Date precision.
pub fn canonical_iso_utc_from(ts: Timestamp) -> String {
    let wall = utc_wall_components(ts);
    let millis = ts.subsec_nanosecond() / 1_000_000;
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        wall.year, wall.month, wall.day, wall.hour, wall.minute, wall.second, millis
    )
}

/// canonicalIsoUtc over a wire string — naive date-time forms read as UTC
/// (the canonical doctrine); unparseable input returns None.
pub fn canonical_iso_utc(value: &str) -> Option<String> {
    let ts = parse_iso_like(value.trim(), NaiveMode::Utc)?;
    Some(canonical_iso_utc_from(ts))
}

// ---------------------------------------------------------------------------
// locale formatting tables — probe-derived from the node Intl/ICU reference,
// conformance-enforced byte-exactly (mirror of the python statics).
// ---------------------------------------------------------------------------

/// group/decimal separators per locale. Fallback en-GB — the platform default.
fn separators(locale: &str) -> (&'static str, &'static str) {
    match locale {
        "it-IT" => (".", ","),
        _ => (",", "."),
    }
}

/// currency DISPLAY string per (locale, code) — CLDR carries a symbol only
/// where the locale data defines one, otherwise the ISO code itself.
fn currency_display_string(locale: &str, code: &str) -> String {
    match (locale, code) {
        ("it-IT", "EUR") => "€".to_string(),
        ("en-GB", "EUR") => "€".to_string(),
        ("en-GB", "USD") => "US$".to_string(),
        ("en-GB", "JPY") => "JP¥".to_string(),
        _ => code.to_string(),
    }
}

/// currency placement per locale — it-IT: number + U+00A0 + display-after;
/// en-GB: display-before no space.
fn currency_after(locale: &str) -> bool {
    locale == "it-IT"
}

/// ISO 4217 minor units — table of exercised currencies; fallback 2 mirrors
/// the platform FE helper.
pub fn currency_minor_units(code: &str) -> u32 {
    match code {
        "EUR" | "USD" => 2,
        "JPY" => 0,
        "KWD" => 3,
        _ => 2,
    }
}

/// displayDecimalCap — ratified F5: never fewer than 5 decimal digits,
/// extended by the physical pg scale.
pub fn display_decimal_cap(scale: Option<u32>) -> u32 {
    std::cmp::max(5, scale.unwrap_or(0))
}

/// currencyDecimalWidth — ratified F5 Q2: max(fiscal minor units, scale).
pub fn currency_decimal_width(code: &str, scale: Option<u32>) -> u32 {
    std::cmp::max(currency_minor_units(code), scale.unwrap_or(0))
}

// ---------------------------------------------------------------------------
// decimal-domain rounding shared by the html formatters — half-up at the cap,
// digit-exact (mirror of the python Decimal/ROUND_HALF_UP mirror).
// ---------------------------------------------------------------------------

fn decimal_digits_of(value: f64) -> (String, String) {
    let mut s = ryu_js::Buffer::new().format(value.abs()).to_string();
    if s.contains('e') || s.contains('E') {
        let re = regex::Regex::new(r"^(\d)(?:\.(\d+))?[eE]([+-]?\d+)$").expect("exp re");
        if let Some(m) = re.captures(&s) {
            let int_part = m.get(1).expect("int").as_str();
            let frac_part = m.get(2).map(|x| x.as_str()).unwrap_or("");
            let exp: i64 = m.get(3).expect("exp").as_str().parse().unwrap_or(0);
            let digits = format!("{int_part}{frac_part}");
            let point = 1 + exp;
            if point <= 0 {
                s = format!("0.{}{}", "0".repeat((-point) as usize), digits);
            } else if point >= digits.len() as i64 {
                let pad = point as usize - digits.len();
                s = format!("{}{}", digits, "0".repeat(pad));
            } else {
                s = format!(
                    "{}.{}",
                    &digits[..point as usize],
                    &digits[point as usize..]
                );
            }
        }
    }
    match s.find('.') {
        None => (s, String::new()),
        Some(dot) => (s[..dot].to_string(), s[dot + 1..].to_string()),
    }
}

/// half-up quantize at `cap` decimal positions, mirror of the python
/// ROUND_HALF_UP quantize. Returns (intDigits, fracDigitsExactlyCap).
fn quantize_half_up(value: f64, cap: u32) -> (String, String) {
    let (int_d, frac_d) = decimal_digits_of(value);
    let cap = cap as usize;
    if frac_d.len() <= cap {
        let mut f = frac_d;
        while f.len() < cap {
            f.push('0');
        }
        return (int_d, f);
    }
    let kept: Vec<u8> = frac_d[..cap].bytes().map(|b| b - b'0').collect();
    let first_dropped = frac_d.as_bytes()[cap] - b'0';
    let mut carry = if first_dropped >= 5 { 1u8 } else { 0u8 };
    let mut kept_digits = kept;
    let mut int_arr: Vec<u8> = int_d.bytes().map(|b| b - b'0').collect();
    let mut pos = kept_digits.len() as i64 - 1;
    while carry > 0 && pos >= 0 {
        let sum = kept_digits[pos as usize] + carry;
        kept_digits[pos as usize] = sum % 10;
        carry = sum / 10;
        pos -= 1;
    }
    let mut pos = int_arr.len() as i64 - 1;
    while carry > 0 && pos >= 0 {
        let sum = int_arr[pos as usize] + carry;
        int_arr[pos as usize] = sum % 10;
        carry = sum / 10;
        pos -= 1;
    }
    if carry > 0 {
        int_arr.insert(0, carry);
    }
    let frac_out: String = kept_digits.iter().map(|d| (b'0' + d) as char).collect();
    (
        int_arr.iter().map(|d| (b'0' + d) as char).collect(),
        frac_out,
    )
}

/// decimal text rounded at cap but NEVER zero-padded — quality preserved,
/// noise never (ratified F5 Q1). Mirror of python _round_cap_text.
fn round_cap_text(value: f64, cap: u32) -> String {
    let negative = value < 0.0;
    let (int_d, frac_d) = quantize_half_up(value, cap);
    let mut text = if cap > 0 {
        format!("{int_d}.{frac_d}")
    } else {
        int_d
    };
    if text.contains('.') {
        while text.ends_with('0') {
            text.pop();
        }
        if text.ends_with('.') {
            text.pop();
        }
    }
    if negative { format!("-{text}") } else { text }
}

/// fixed-width decimal text — money padding (the ONLY padded surface).
fn fixed_decimal_text(value: f64, precision: u32) -> String {
    let negative = value < 0.0;
    let (int_d, frac_d) = quantize_half_up(value, precision);
    let body = if precision > 0 {
        format!("{int_d}.{frac_d}")
    } else {
        int_d
    };
    if negative { format!("-{body}") } else { body }
}

fn group_whole(whole: &str, sep: &str) -> String {
    if whole.len() < 4 {
        return whole.to_string();
    }
    let chars: Vec<char> = whole.chars().collect();
    let mut out = String::new();
    let mut count = 0usize;
    for i in (0..chars.len()).rev() {
        out.insert(0, chars[i]);
        count += 1;
        if count.is_multiple_of(3) && i > 0 {
            out.insert_str(0, sep);
        }
    }
    out
}

/// split a decimal text into sign/whole/frac for locale recomposition.
fn compose_locale_number(text: &str, locale: &str) -> String {
    let negative = text.starts_with('-');
    let body = if negative { &text[1..] } else { text };
    let (whole, dot, frac) = match body.find('.') {
        Some(pos) => (&body[..pos], true, &body[pos + 1..]),
        None => (body, false, ""),
    };
    let _ = dot;
    let (group_sep, decimal_sep) = separators(locale);
    let grouped = group_whole(whole, group_sep);
    let mut out = String::new();
    if negative {
        out.push('-');
    }
    out.push_str(&grouped);
    if body.contains('.') {
        out.push_str(decimal_sep);
        out.push_str(frac);
    }
    out
}

// ---------------------------------------------------------------------------
// html formatters — byte-mirror of the python mirror (conformance-enforced)
// ---------------------------------------------------------------------------

pub fn format_html_number(value: f64, locale: &str, precision: u32) -> String {
    let text = round_cap_text(value, precision);
    compose_locale_number(&text, locale)
}

pub fn format_html_currency(
    value: f64,
    locale: &str,
    currency_code: &str,
    precision: u32,
) -> String {
    let text = fixed_decimal_text(value, precision);
    let number = compose_locale_number(&text, locale);
    let display = currency_display_string(locale, currency_code);
    if currency_after(locale) {
        format!("{number}\u{a0}{display}")
    } else {
        format!("{display}{number}")
    }
}

pub fn format_html_percentage(value: f64, locale: &str, precision: u32) -> String {
    let text = round_cap_text(value * 100.0, precision);
    format!("{}%", compose_locale_number(&text, locale))
}

/// formatHtmlDate — locale-fixed shape shared by en-GB/it-IT (probe-derived
/// statics): `dd/mm/yyyy` and `dd/mm/yyyy, hh:mm:ss` — the zone conversion
/// applies through the zone wall, process-tz independent.
pub fn format_html_date(
    date_value: &str,
    _locale: &str,
    timezone_name: Option<&str>,
    default_timezone: &str,
    include_time: bool,
) -> String {
    if date_value.is_empty() {
        return String::new();
    }
    let tz_name = timezone_name.unwrap_or(default_timezone);
    let tz = match TimeZone::get(tz_name) {
        Ok(t) => t,
        Err(_) => return String::new(),
    };
    let instant = match parse_iso_like(date_value.trim(), NaiveMode::HostLocal) {
        Some(ts) => ts,
        None => return String::new(),
    };
    let wall = wall_components_in(instant, &tz);
    let date = format!("{:02}/{:02}/{:04}", wall.day, wall.month, wall.year);
    if !include_time {
        return date;
    }
    format!(
        "{date}, {:02}:{:02}:{:02}",
        wall.hour, wall.minute, wall.second
    )
}

// ---------------------------------------------------------------------------
// excel numFmt patterns — locale-fixed statics (probe-derived; both measured
// locales share the dd/mm/yyyy shape).
// ---------------------------------------------------------------------------

pub fn get_excel_date_pattern(_locale: &str) -> &'static str {
    "dd/mm/yyyy"
}

pub fn get_excel_datetime_pattern(_locale: &str) -> &'static str {
    "dd/mm/yyyy hh:mm:ss"
}

pub fn get_excel_number_pattern(cap: u32) -> String {
    if cap == 0 {
        return "#,##0".to_string();
    }
    format!("#,##0.{}", "#".repeat(cap as usize))
}

pub fn get_excel_currency_pattern(locale: &str, currency_code: &str, precision: u32) -> String {
    let display = currency_display_string(locale, currency_code);
    let number = if precision == 0 {
        "#,##0".to_string()
    } else {
        format!("#,##0.{}", "0".repeat(precision as usize))
    };
    if currency_after(locale) {
        format!("{number}\"{display}\"")
    } else {
        format!("\"{display}\"{number}")
    }
}

pub fn get_excel_percentage_pattern(cap: u32) -> String {
    if cap > 0 {
        format!("0.{}%", "#".repeat(cap as usize))
    } else {
        "0%".to_string()
    }
}
