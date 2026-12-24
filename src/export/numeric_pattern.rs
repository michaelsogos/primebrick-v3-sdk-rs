//! numeric_pattern — the dev numeric pattern override (port of the reference
//! sdk src/export/numeric-pattern.ts, Fase 3b/B.8+F8). The closed ICU decimal
//! subset: `0` digit-always, `#` digit-optional, `.` decimal point, `,`
//! grouping, `%` percent (x100 in the decimal domain), `;` optional negative
//! subpattern, `'...'` LDML quoting, `¤`/`¤¤` currency symbol/ISO-code
//! resolved PER-ROW. Everything else is a loud construction error.
//!
//! Rounding is half-up in the DECIMAL domain owned by this module — never
//! delegated to library luck. Byte parity with the reference is the
//! conformance contract; the culture tables are the probe-derived statics of
//! the reference itself (closed measured set), kept in declaration order.

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};

// ---------------------------------------------------------------------------
// culture tables — probe-derived from Intl (reference statics, verbatim).
// declaration order is semantic: measuredCultureTags enumerates by insertion
// in the reference — the array keeps that order byte-exact.
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct NumericCulture {
    pub decimal: &'static str,
    pub grouping: &'static str,
    pub currency: &'static [(&'static str, &'static str)],
}

pub static NUMERIC_CULTURES: &[(&str, NumericCulture)] = &[
    (
        "invariant",
        NumericCulture {
            decimal: ".",
            grouping: ",",
            currency: &[],
        },
    ),
    (
        "en-GB",
        NumericCulture {
            decimal: ".",
            grouping: ",",
            currency: &[("EUR", "€"), ("USD", "US$"), ("GBP", "£"), ("JPY", "JP¥")],
        },
    ),
    (
        "it-IT",
        NumericCulture {
            decimal: ",",
            grouping: ".",
            currency: &[("EUR", "€"), ("GBP", "£")],
        },
    ),
];

pub const RAW_CULTURE_KEYWORD: &str = "raw";

pub fn measured_culture_tags() -> Vec<&'static str> {
    NUMERIC_CULTURES
        .iter()
        .map(|(k, _)| *k)
        .filter(|k| *k != "invariant")
        .collect()
}

fn culture_of(key: &str) -> &'static NumericCulture {
    NUMERIC_CULTURES
        .iter()
        .find(|(k, _)| *k == key)
        .map(|(_, c)| c)
        .unwrap_or(&NUMERIC_CULTURES[0].1)
}

// ---------------------------------------------------------------------------
// pattern structure
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
pub enum AffixPart {
    Lit(String),
    CurrencySymbol,
    CurrencyCode,
}

#[derive(Clone, Debug)]
pub struct NumericSubpattern {
    pub prefix: Vec<AffixPart>,
    pub suffix: Vec<AffixPart>,
    pub grouping: bool,
    pub min_frac: usize,
    pub max_frac: usize,
    pub percent: bool,
    /// the digit region byte-exactly as written — 0 # . , carry identical
    /// meaning in Excel numFmt, so the conversion passes them verbatim.
    pub region_text: String,
}

#[derive(Clone, Debug, PartialEq)]
pub enum NumericCultureSpec {
    Naked,
    Raw,
    Declared(String),
}

#[derive(Clone, Debug)]
pub struct ParsedNumericPattern {
    pub positive: NumericSubpattern,
    pub negative: Option<NumericSubpattern>,
    pub culture: NumericCultureSpec,
    pub has_currency: bool,
}

fn error_at(column_key: &str, why: &str) -> String {
    format!("export pattern for column \"{column_key}\": {why}")
}

struct ScanChar {
    ch: char,
    digit: bool,
}

fn is_digit_token(ch: char) -> bool {
    ch == '0' || ch == '#'
}

fn is_digit_region_char(ch: char) -> bool {
    is_digit_token(ch) || ch == '.' || ch == ','
}

/// Quote-aware scan of one subpattern — mirror of the reference parseSubpattern.
fn parse_subpattern(text: &str, column_key: &str) -> Result<NumericSubpattern, String> {
    let src: Vec<char> = text.chars().collect();
    let mut chars: Vec<ScanChar> = Vec::new();
    let mut i = 0usize;
    let mut in_quote = false;
    while i < src.len() {
        let ch = src[i];
        if in_quote {
            if ch == '\'' {
                if src.get(i + 1) == Some(&'\'') {
                    chars.push(ScanChar {
                        ch: '\'',
                        digit: false,
                    });
                    i += 2;
                    continue;
                }
                in_quote = false;
                i += 1;
                continue;
            }
            chars.push(ScanChar { ch, digit: false });
            i += 1;
            continue;
        }
        if ch == '\'' {
            if src.get(i + 1) == Some(&'\'') {
                chars.push(ScanChar {
                    ch: '\'',
                    digit: false,
                });
                i += 2;
                continue;
            }
            in_quote = true;
            i += 1;
            continue;
        }
        chars.push(ScanChar {
            ch,
            digit: is_digit_token(ch),
        });
        i += 1;
    }
    if in_quote {
        return Err(error_at(
            column_key,
            &format!(
                "unterminated quoted literal in numeric pattern \"{text}\" — the closing apostrophe is mandatory"
            ),
        ));
    }

    // structural scan: the digit region is anchored on actual digit tokens.
    let mut first_digit: i64 = -1;
    let mut last_digit: i64 = -1;
    for (idx, c) in chars.iter().enumerate() {
        if c.digit {
            if first_digit == -1 {
                first_digit = idx as i64;
            }
            last_digit = idx as i64;
        }
    }
    if first_digit == -1 {
        return Err(error_at(
            column_key,
            &format!(
                "numeric pattern \"{text}\" carries no digit tokens at all — 0 and # are the digit grammar"
            ),
        ));
    }
    // regionStart is exactly the first digit — the reference scan loop breaks
    // unconditionally (leading separators are prefix content, never absorbed).
    let region_start = first_digit as usize;
    // regionEnd absorbs trailing . and , after the last digit — the dangling
    // separator validation below then rejects them byte-exactly.
    let mut region_end = last_digit as usize;
    while region_end + 1 < chars.len()
        && is_digit_region_char(chars[region_end + 1].ch)
        && !is_digit_token(chars[region_end + 1].ch)
    {
        region_end += 1;
    }

    let prefix_end = region_start;
    let suffix_start = region_end + 1;

    // build affix parts; % and ¤ are affix tokens. percent/currency state is
    // per-SUBPATTERN — shared across prefix and suffix exactly like the
    // reference closure.
    let mut percent = false;
    let mut saw_currency = false;
    let build_affix = |part_chars: &[ScanChar],
                       percent: &mut bool,
                       saw_currency: &mut bool|
     -> Result<Vec<AffixPart>, String> {
        let mut parts: Vec<AffixPart> = Vec::new();
        let mut buf = String::new();
        macro_rules! flush {
            () => {
                if !buf.is_empty() {
                    parts.push(AffixPart::Lit(std::mem::take(&mut buf)));
                }
            };
        }
        let mut k = 0usize;
        while k < part_chars.len() {
            let ch = part_chars[k].ch;
            if ch == '%' {
                if *percent {
                    return Err(error_at(
                        column_key,
                        &format!(
                            "percent token appears twice in numeric pattern \"{text}\" — one percent per subpattern"
                        ),
                    ));
                }
                *percent = true;
                buf.push('%');
                k += 1;
                continue;
            }
            if ch == '¤' {
                flush!();
                let doubled = part_chars.get(k + 1).map(|c| c.ch) == Some('¤');
                if *saw_currency {
                    return Err(error_at(
                        column_key,
                        &format!(
                            "currency token appears twice in numeric pattern \"{text}\" — one currency position per subpattern"
                        ),
                    ));
                }
                *saw_currency = true;
                parts.push(if doubled {
                    AffixPart::CurrencyCode
                } else {
                    AffixPart::CurrencySymbol
                });
                if doubled {
                    k += 1;
                }
                k += 1;
                continue;
            }
            buf.push(ch);
            k += 1;
        }
        flush!();
        Ok(parts)
    };

    let prefix = build_affix(&chars[..prefix_end], &mut percent, &mut saw_currency)?;
    let suffix = build_affix(&chars[suffix_start..], &mut percent, &mut saw_currency)?;

    // digit region structure
    let region_text: String = chars[region_start..=region_end]
        .iter()
        .map(|c| c.ch)
        .collect();
    let dot_count = region_text.matches('.').count();
    if dot_count > 1 {
        return Err(error_at(
            column_key,
            &format!(
                "numeric pattern \"{text}\" carries more than one decimal point — malformed digit region"
            ),
        ));
    }
    if region_text.ends_with('.') || region_text.ends_with(',') {
        return Err(error_at(
            column_key,
            &format!(
                "numeric pattern \"{text}\" ends with a dangling separator — malformed digit region"
            ),
        ));
    }
    let mut split = region_text.splitn(2, '.');
    let int_part = split.next().unwrap_or("");
    let frac_part = split.next().unwrap_or("");
    // /^[0#]+$/ — nonempty pure digit tokens; empty fracPart passes vacuously.
    let frac_is_pure_digits = !frac_part.is_empty() && frac_part.chars().all(is_digit_token);
    if !frac_part.is_empty() && !frac_is_pure_digits {
        return Err(error_at(
            column_key,
            &format!(
                "numeric pattern \"{text}\": grouping separators after the decimal point are malformed"
            ),
        ));
    }
    // /^[0#]([0#,]*[0#])?$/ — first the single-or-multi digit-region shape.
    let int_shape_ok = {
        let b: Vec<char> = int_part.chars().collect();
        if b.is_empty() {
            false
        } else if b.len() == 1 {
            is_digit_token(b[0])
        } else {
            is_digit_token(b[0])
                && is_digit_token(b[b.len() - 1])
                && b[1..b.len() - 1]
                    .iter()
                    .all(|c| is_digit_token(*c) || *c == ',')
        }
    };
    if !int_shape_ok {
        return Err(error_at(
            column_key,
            &format!("numeric pattern \"{text}\": malformed integer digit region \"{int_part}\""),
        ));
    }
    let grouping = int_part.contains(',');
    let zeros_frac = frac_part.matches('0').count();
    let hashes_frac = frac_part.matches('#').count();
    if zeros_frac > 0
        && hashes_frac > 0
        && let (Some(first_hash), Some(last_zero)) = (frac_part.find('#'), frac_part.rfind('0'))
        && first_hash < last_zero
    {
        return Err(error_at(
            column_key,
            &format!(
                "numeric pattern \"{text}\": mandatory digits after optional ones in the fraction — 0# order is fixed"
            ),
        ));
    }

    Ok(NumericSubpattern {
        prefix,
        suffix,
        grouping,
        min_frac: zeros_frac,
        max_frac: zeros_frac + hashes_frac,
        percent,
        region_text,
    })
}

pub fn parse_numeric_pattern(
    pattern: &str,
    column_key: &str,
) -> Result<ParsedNumericPattern, String> {
    // zone/culture suffix split — same trailing `:{...}` shape as datetime.
    let mut body = pattern.to_string();
    let mut culture = NumericCultureSpec::Naked;
    let suffix_re = regex::Regex::new(r"^(.*):\{([^}]*)\}\s*$").expect("suffix re");
    if let Some(m) = suffix_re.captures(pattern) {
        body = m.get(1).expect("body").as_str().to_string();
        let content = m.get(2).expect("content").as_str();
        if content == RAW_CULTURE_KEYWORD {
            culture = NumericCultureSpec::Raw;
        } else {
            let bcp = regex::Regex::new(r"^[a-zA-Z]{2,3}(-[a-zA-Z0-9]+)*$").expect("bcp re");
            if bcp.is_match(content) {
                if !measured_culture_tags().contains(&content) {
                    return Err(error_at(
                        column_key,
                        &format!(
                            "culture \"{content}\" is outside the measured culture set [{}, raw] — adding a culture means measuring the reference and extending the tables, never a silent fallback",
                            measured_culture_tags().join(", ")
                        ),
                    ));
                }
                culture = NumericCultureSpec::Declared(content.to_string());
            } else {
                return Err(error_at(
                    column_key,
                    &format!(
                        "\"{content}\" is not a valid culture declaration — the numeric suffix grammar is :{{raw}} or :{{<bcp47>}} (zones are meaningless on numbers)"
                    ),
                ));
            }
        }
    }

    // typo-guard: quote-aware scan for letters OUTSIDE quoted literals.
    {
        let bchars: Vec<char> = body.chars().collect();
        let mut in_q = false;
        let mut k = 0usize;
        while k < bchars.len() {
            let ch = bchars[k];
            if in_q {
                if ch == '\'' {
                    if bchars.get(k + 1) == Some(&'\'') {
                        k += 1;
                        continue;
                    }
                    in_q = false;
                }
                k += 1;
                continue;
            }
            if ch == '\'' {
                if bchars.get(k + 1) == Some(&'\'') {
                    k += 1;
                    continue;
                }
                in_q = true;
                k += 1;
                continue;
            }
            if ch.is_ascii_alphabetic() {
                if ch.eq_ignore_ascii_case(&'e') {
                    return Err(error_at(
                        column_key,
                        &format!(
                            "scientific notation is outside the closed numeric subset — \"E\" in \"{body}\" is a construction error, never silent"
                        ),
                    ));
                }
                return Err(error_at(
                    column_key,
                    &format!(
                        "unknown token letter \"{ch}\" in numeric pattern \"{body}\" — the supported subset is 0 # . , % ¤ ; with quoted literals"
                    ),
                ));
            }
            k += 1;
        }
    }

    let sections: Vec<&str> = body.split(';').collect();
    if sections.len() > 2 {
        return Err(error_at(
            column_key,
            &format!(
                "numeric pattern \"{body}\" carries more than one negative-section separator \";\" — malformed"
            ),
        ));
    }
    let positive = parse_subpattern(sections[0], column_key)?;
    let negative = if sections.len() == 2 {
        Some(parse_subpattern(sections[1], column_key)?)
    } else {
        None
    };
    let has_currency = positive
        .prefix
        .iter()
        .chain(positive.suffix.iter())
        .chain(
            negative
                .as_ref()
                .map(|n| n.prefix.iter().chain(n.suffix.iter()).collect::<Vec<_>>())
                .unwrap_or_default(),
        )
        .any(|p| matches!(p, AffixPart::CurrencySymbol | AffixPart::CurrencyCode));
    Ok(ParsedNumericPattern {
        positive,
        negative,
        culture,
        has_currency,
    })
}

static PARSE_CACHE: LazyLock<Mutex<HashMap<String, ParsedNumericPattern>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

pub fn cached_parse_numeric(
    pattern: &str,
    column_key: &str,
) -> Result<ParsedNumericPattern, String> {
    if let Some(hit) = PARSE_CACHE.lock().expect("numeric cache").get(pattern) {
        return Ok(hit.clone());
    }
    let parsed = parse_numeric_pattern(pattern, column_key)?;
    PARSE_CACHE
        .lock()
        .expect("numeric cache")
        .insert(pattern.to_string(), parsed.clone());
    Ok(parsed)
}

// ---------------------------------------------------------------------------
// validation — the construction-error surface
// ---------------------------------------------------------------------------

pub fn validate_numeric_for_column(
    parsed: &ParsedNumericPattern,
    export_type: &str,
    column_key: &str,
) -> Result<(), String> {
    if !matches!(export_type, "number" | "currency" | "percentage") {
        return Err(error_at(
            column_key,
            &format!(
                "numeric pattern on type \"{export_type}\" — the pattern family must match the column type family (numeric patterns apply to number/currency/percentage)"
            ),
        ));
    }
    if parsed.has_currency && export_type != "currency" {
        return Err(error_at(
            column_key,
            "the currency token ¤ requires currency meta — this column carries no per-row currency data to resolve (never silent)",
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// rendering — decimal-domain arithmetic, half-up rounding, culture fill
// ---------------------------------------------------------------------------

/// Shortest-round-trip decimal digits of a finite positive number —
/// exponential notation expanded away. Returns (intDigits, fracDigits).
fn decimal_digits(value: f64) -> (String, String) {
    let mut s = ryu_js::Buffer::new().format(value).to_string();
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

/// half-up rounding in the decimal-digit domain: scale fracDigits to
/// maxFrac positions; a first-dropped digit >= 5 rounds up with carry
/// propagation into the integer digits.
fn round_half_up(int_digits: &str, frac_digits: &str, max_frac: usize) -> (String, String) {
    // JS replace(/^0+(?=\d)/,'') — strip the leading zero run only when at
    // least one digit follows it.
    let int_d: String = {
        let chars: Vec<char> = int_digits.chars().collect();
        let mut zeros = 0usize;
        while zeros < chars.len() && chars[zeros] == '0' {
            zeros += 1;
        }
        if zeros > 0 && zeros < chars.len() {
            chars[zeros..].iter().collect()
        } else {
            int_digits.to_string()
        }
    };
    let frac_d = frac_digits.to_string();
    if frac_d.len() <= max_frac {
        let mut f = frac_d;
        while f.len() < max_frac {
            f.push('0');
        }
        return (int_d, f);
    }
    let kept: Vec<u8> = frac_d[..max_frac].bytes().map(|b| b - b'0').collect();
    let first_dropped = frac_d.as_bytes()[max_frac] - b'0';
    let mut carry = if first_dropped >= 5 { 1u8 } else { 0u8 };
    // exactly-5 rounds up regardless of what follows — half-up, not
    // half-even, by design (fiscal truth).
    let mut kept_digits: Vec<u8> = kept;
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
    let frac_out = if max_frac == 0 {
        String::new()
    } else {
        let mut f: String = kept_digits.iter().map(|d| (b'0' + d) as char).collect();
        while f.len() < max_frac {
            f.push('0');
        }
        f
    };
    (
        int_arr.iter().map(|d| (b'0' + d) as char).collect(),
        frac_out,
    )
}

/// decimal-point shift for percent: multiply by 100 in the digit domain —
/// never in binary FP, where 0.075*100 is not exactly 7.5.
fn shift_two_right(int_digits: &str, frac_digits: &str) -> (String, String) {
    let all = format!("{int_digits}{frac_digits}");
    let point_pos = int_digits.len() + 2;
    if point_pos >= all.len() {
        let mut padded = all;
        while padded.len() < point_pos {
            padded.push('0');
        }
        return (padded, String::new());
    }
    (all[..point_pos].to_string(), all[point_pos..].to_string())
}

fn group_int(int_digits: &str, sep: &str) -> String {
    let chars: Vec<char> = int_digits.chars().collect();
    let mut out: String = String::new();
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

fn currency_display(culture: &NumericCulture, code: &str) -> String {
    culture
        .currency
        .iter()
        .find(|(c, _)| *c == code)
        .map(|(_, s)| s.to_string())
        .unwrap_or_else(|| code.to_string())
}

fn render_affix(
    parts: &[AffixPart],
    culture: &NumericCulture,
    currency_code: Option<&str>,
) -> String {
    let mut out = String::new();
    for p in parts {
        match p {
            AffixPart::Lit(text) => out.push_str(text),
            AffixPart::CurrencyCode => out.push_str(currency_code.unwrap_or("")),
            AffixPart::CurrencySymbol => {
                out.push_str(&currency_display(culture, currency_code.unwrap_or("")))
            }
        }
    }
    out
}

/// render one subpattern's digits with culture separators.
fn render_digits(sub: &NumericSubpattern, abs_value: f64, culture: &NumericCulture) -> String {
    let (mut int_d, mut frac_d) = decimal_digits(abs_value);
    if sub.percent {
        let shifted = shift_two_right(&int_d, &frac_d);
        int_d = shifted.0;
        frac_d = shifted.1;
    }
    let rounded = round_half_up(&int_d, &frac_d, sub.max_frac);
    int_d = rounded.0;
    frac_d = rounded.1;
    // strip optional-fraction trailing zeros down to the mandatory width —
    // '#' is digit-if-significant, never a zero-padding token.
    while frac_d.len() > sub.min_frac && frac_d.ends_with('0') {
        frac_d.pop();
    }
    // pad fraction to the declared mandatory width
    while frac_d.len() < sub.min_frac {
        frac_d.push('0');
    }
    // ICU/Excel behavior: optional-only fractions drop the separator when
    // the fraction is empty — the clean-render rule.
    let int_out = if sub.grouping {
        group_int(&int_d, culture.grouping)
    } else {
        int_d
    };
    if !frac_d.is_empty() {
        format!("{int_out}{}{frac_d}", culture.decimal)
    } else {
        int_out
    }
}

pub struct NumericRenderContext<'a> {
    /// the resolved culture key — invariant or a measured tag.
    pub culture_key: &'a str,
    /// the row's own currency code — per-row resolution, never ambient.
    pub currency_code: Option<&'a str>,
}

pub fn render_numeric_value(
    parsed: &ParsedNumericPattern,
    value: f64,
    ctx: &NumericRenderContext,
) -> String {
    let culture = culture_of(ctx.culture_key);
    let negative = value < 0.0;
    let abs = value.abs();
    let sub = if negative {
        parsed.negative.as_ref().unwrap_or(&parsed.positive)
    } else {
        &parsed.positive
    };
    let digits = render_digits(sub, abs, culture);
    if negative && parsed.negative.is_none() {
        return format!(
            "-{}{}{}",
            render_affix(&parsed.positive.prefix, culture, ctx.currency_code),
            digits,
            render_affix(&parsed.positive.suffix, culture, ctx.currency_code)
        );
    }
    format!(
        "{}{}{}",
        render_affix(&sub.prefix, culture, ctx.currency_code),
        digits,
        render_affix(&sub.suffix, culture, ctx.currency_code)
    )
}

// ---------------------------------------------------------------------------
// xlsx numFmt conversion — mechanical; the file is culture-neutral by
// construction. Currency literals resolve per-row at conversion time.
// ---------------------------------------------------------------------------

fn excel_affix(
    parts: &[AffixPart],
    culture: &NumericCulture,
    currency_code: Option<&str>,
) -> String {
    let mut out = String::new();
    let verbatim_re = regex::Regex::new(r"^[\s/.:\-%]+$").expect("verbatim re");
    for p in parts {
        match p {
            AffixPart::Lit(text) => {
                if verbatim_re.is_match(text) {
                    out.push_str(text);
                } else {
                    out.push_str(&format!("\"{}\"", text.replace('"', "\"\"")));
                }
            }
            AffixPart::CurrencyCode => {
                let code = currency_code.unwrap_or("");
                out.push_str(&format!("\"{}\"", code.replace('"', "\"\"")));
            }
            AffixPart::CurrencySymbol => {
                let symbol = currency_display(culture, currency_code.unwrap_or(""));
                out.push_str(&format!("\"{}\"", symbol.replace('"', "\"\"")));
            }
        }
    }
    out
}

pub fn numeric_to_excel_numfmt(
    parsed: &ParsedNumericPattern,
    culture_key: &str,
    currency_code: Option<&str>,
) -> String {
    let culture = culture_of(culture_key);
    let pos = &parsed.positive;
    let positive = format!(
        "{}{}{}",
        excel_affix(&pos.prefix, culture, currency_code),
        pos.region_text,
        excel_affix(&pos.suffix, culture, currency_code)
    );
    if parsed.negative.is_none() {
        return positive;
    }
    let neg = parsed.negative.as_ref().expect("negative");
    let negative = format!(
        "{}{}{}",
        excel_affix(&neg.prefix, culture, currency_code),
        neg.region_text,
        excel_affix(&neg.suffix, culture, currency_code)
    );
    format!("{positive};{negative}")
}

// ---------------------------------------------------------------------------
// culture resolution — F8 ratified matrix: naked follows the surface nature,
// the suffix pins explicitly. raw = invariant everywhere.
// ---------------------------------------------------------------------------

pub fn resolve_numeric_culture_key(
    parsed: &ParsedNumericPattern,
    surface: &str,
    request_locale: &str,
) -> String {
    match &parsed.culture {
        NumericCultureSpec::Raw => "invariant".to_string(),
        NumericCultureSpec::Declared(tag) => tag.clone(),
        NumericCultureSpec::Naked => {
            if surface == "html" {
                request_locale.to_string()
            } else {
                "invariant".to_string()
            }
        }
    }
}

// ---------------------------------------------------------------------------
// family classification — the two grammars are disjoint by construction:
// numeric digit tokens 0/# decide; everything else routes datetime so the
// Fase-3a error surface stays byte-exact.
// ---------------------------------------------------------------------------

pub fn classify_export_pattern(pattern: &str) -> &'static str {
    let strip_re = regex::Regex::new(r":\{[^}]*\}\s*$").expect("strip re");
    let body = strip_re.replace(pattern, "").to_string();
    let chars: Vec<char> = body.chars().collect();
    let mut in_q = false;
    let mut k = 0usize;
    while k < chars.len() {
        let ch = chars[k];
        if in_q {
            if ch == '\'' {
                if chars.get(k + 1) == Some(&'\'') {
                    k += 1;
                    continue;
                }
                in_q = false;
            }
            k += 1;
            continue;
        }
        if ch == '\'' {
            if chars.get(k + 1) == Some(&'\'') {
                k += 1;
                continue;
            }
            in_q = true;
            k += 1;
            continue;
        }
        if is_digit_token(ch) {
            return "numeric";
        }
        k += 1;
    }
    "datetime"
}
