//! host logger line formatting — byte-exact mirror of `formatLine` in
//! `primebrick-v3-sdk/src/lifecycle/logger.ts` (logger-format surface).
//!
//! Pure formatting only: the buffered async writer, console bridge, OTel
//! sink and trace correlation of the reference are runtime machinery outside
//! the measured surface — what the golden corpus fixes is the byte shape of
//! one pretty line, and that shape lives here.

use primebrick_core::Value;
use primebrick_core::logger_format::{FLOOR_PALETTE, TAG_COLUMN_WIDTH};

use crate::inspect_format::format_meta_object;

const AMBER: &str = "\x1b[38;5;214m";

fn paint(code: &str, s: &str, color: bool) -> String {
    if color {
        format!("{code}{s}\x1b[0m")
    } else {
        s.to_string()
    }
}

fn host_level_color(level: &str) -> &'static str {
    match level {
        "debug" => FLOOR_PALETTE.gray,
        "info" => FLOOR_PALETTE.cyan,
        "done" => "\x1b[32m",
        "warn" => FLOOR_PALETTE.yellow,
        _ => FLOOR_PALETTE.red,
    }
}

/// Format one host pretty line exactly like the reference formatLine:
/// `<blue>ts<reset> <levelcolor>level-pad5<reset> <tag>[tags] <msg><metapart>\n`.
///
/// The tag column is the shared service-tag byte shape (core logger_format);
/// the message column starts after ONE separator space following the padded
/// tag — the byte difference from the floor line is part of the contract.
/// `meta` carries the reserved `tags` key (extracted, never rendered in the
/// meta body); a string `stack` key renders as raw indented lines painted
/// gray as ONE block, after the object body.
pub fn format_host_line(
    level: &str,
    msg: &str,
    meta: Option<&Value>,
    service: &str,
    version: Option<&str>,
    color: bool,
    timestamp_iso: &str,
) -> String {
    // reserved tags key — filtered to string entries, extracted from the body
    let mut tags: Vec<String> = Vec::new();
    let mut body_entries: Vec<(String, Value)> = Vec::new();
    let mut stack: Option<String> = None;
    if let Some(Value::Object(obj)) = meta {
        for (k, v) in obj.iter() {
            if k == "tags" {
                if let Value::Array(arr) = v {
                    for t in arr {
                        if let Value::Str(s) = t {
                            tags.push(s.clone());
                        }
                    }
                }
            } else {
                body_entries.push((k.to_string(), v.clone()));
            }
        }
    }

    let mut meta_part = String::new();
    if !body_entries.is_empty() {
        // the stack key renders outside the object body — raw indented lines
        let mut clean: Vec<(String, Value)> = Vec::new();
        for (k, v) in body_entries {
            if k == "stack" {
                if let Value::Str(s) = v {
                    stack = Some(s);
                }
            } else {
                clean.push((k, v));
            }
        }
        if !clean.is_empty() {
            let mut obj = primebrick_core::OrderedObject::new();
            for (k, v) in clean {
                obj.insert(k, v);
            }
            let rendered = format_meta_object(&Value::Object(obj), color, 0);
            let indented: Vec<String> = rendered.split('\n').map(|l| format!("  {l}")).collect();
            meta_part.push('\n');
            meta_part.push_str(&indented.join("\n"));
        }
        if let Some(st) = stack {
            let lines: Vec<String> = st.split('\n').map(|l| format!("  {l}")).collect();
            meta_part.push('\n');
            meta_part.push_str(&paint(FLOOR_PALETTE.gray, &lines.join("\n"), color));
        }
    }

    // the tag column — shared byte shape with the floor logger
    let tag = primebrick_core::logger_format::format_service_tag(service, version, color);
    let _ = TAG_COLUMN_WIDTH;

    let tags_part = if tags.is_empty() {
        String::new()
    } else {
        let rendered: Vec<String> = tags
            .iter()
            .map(|t| paint(AMBER, &format!("[{t}]"), color))
            .collect();
        format!(" {}", rendered.join(" "))
    };

    let level_padded = format!("{level:<5}");
    format!(
        "{} {} {tag}{tags_part} {msg}{meta_part}\n",
        paint(FLOOR_PALETTE.blue, timestamp_iso, color),
        paint(host_level_color(level), &level_padded, color),
    )
}
