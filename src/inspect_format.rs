//! inspect-format — the deterministic meta-object formatter, byte-exact
//! mirror of `primebrick-v3-sdk/src/lifecycle/inspect-format.ts` (logger-fix
//! wave Finding 5: the byte contract is a DESIGNED format, never the
//! runtime's inspect).
//!
//! Contract shape: keys plain; strings single-quoted green32/39; numbers,
//! bigints and booleans yellow33/39; null plain; objects/arrays always
//! multiline, indent +2 per depth, commas ONLY between entries, closing
//! bracket at the key's indent; protective caps arrays>50 / strings>2000.

use primebrick_core::Value;

const GREEN: &str = "\x1b[32m";
const YELLOW: &str = "\x1b[33m";
const RESET_FG: &str = "\x1b[39m";

const MAX_ARRAY_LENGTH: usize = 50;
const MAX_STRING_LENGTH: usize = 2000;

fn paint_scalar(text: &str, code: &str, colors: bool) -> String {
    if colors {
        format!("{code}{text}{RESET_FG}")
    } else {
        text.to_string()
    }
}

fn format_string_value(value: &str, colors: bool) -> String {
    let truncated = if value.chars().count() > MAX_STRING_LENGTH {
        format!(
            "{}...",
            value.chars().take(MAX_STRING_LENGTH).collect::<String>()
        )
    } else {
        value.to_string()
    };
    // single-quote escaping node-shaped: backslash first, then the quote —
    // control chars stay as-is (diagnostic text, byte fidelity is the point).
    let escaped = truncated.replace('\\', "\\\\").replace('\'', "\\'");
    paint_scalar(&format!("'{escaped}'"), GREEN, colors)
}

fn scalar(value: &Value, colors: bool) -> Option<String> {
    match value {
        Value::Str(s) => Some(format_string_value(s, colors)),
        Value::Number(n) => Some(paint_scalar(
            ryu_js::Buffer::new().format(*n),
            YELLOW,
            colors,
        )),
        Value::BigInt(b) => Some(paint_scalar(&b.to_string(), YELLOW, colors)),
        Value::Bool(b) => Some(paint_scalar(
            if *b { "true" } else { "false" },
            YELLOW,
            colors,
        )),
        Value::Null => Some("null".to_string()),
        _ => None,
    }
}

/// Render a plain-object/array value in the contract shape at the given
/// depth. Non-plain variants degrade to their string form single-quoted —
/// meta is JSON-shaped by contract; the degradation is visible, never silent.
pub fn format_meta_object(value: &Value, colors: bool, depth: usize) -> String {
    if let Some(s) = scalar(value, colors) {
        return s;
    }
    let indent = "  ".repeat(depth);
    let inner = "  ".repeat(depth + 1);

    if let Value::Array(items) = value {
        if items.is_empty() {
            return "[]".to_string();
        }
        let shown: Vec<&Value> = items.iter().take(MAX_ARRAY_LENGTH).collect();
        let mut lines: Vec<String> = shown
            .iter()
            .map(|item| format!("{inner}{}", format_meta_object(item, colors, depth + 1)))
            .collect();
        if items.len() > shown.len() {
            lines.push(format!(
                "{inner}... {} more items",
                items.len() - shown.len()
            ));
        }
        return format!("[\n{}\n{indent}]", lines.join(",\n"));
    }

    if let Value::Object(obj) = value {
        if obj.is_empty() {
            return "{}".to_string();
        }
        let lines: Vec<String> = obj
            .iter()
            .map(|(k, v)| format!("{inner}{k}: {}", format_meta_object(v, colors, depth + 1)))
            .collect();
        return format!("{{\n{}\n{indent}}}", lines.join(",\n"));
    }

    format_string_value(&format!("{value:?}"), colors)
}
