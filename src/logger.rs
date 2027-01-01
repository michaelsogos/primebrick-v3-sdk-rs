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

// ── runtime facade (RS-P3) ──────────────────────────────────────────────────
//
// The process-global level-gated logger — port of the reference lifecycle
// logger's LEVEL semantics: a minimum level applied LIVE (never a restart
// concern), lines emitted through format_host_line byte-exactly. The shared
// config plane writes the level; the request machinery reads the gate.
// Priority ladder: debug < info = done < warn < error — a line passes when
// its priority is at least the configured floor. Default floor info: debug
// lines exist in the binary but stay silent until config says otherwise.

use std::sync::RwLock;

const PRIORITY_DEBUG: u8 = 10;
const PRIORITY_INFO: u8 = 20;
const PRIORITY_WARN: u8 = 30;
const PRIORITY_ERROR: u8 = 40;

fn priority_of(level: &str) -> u8 {
    match level {
        "debug" => PRIORITY_DEBUG,
        "info" | "done" => PRIORITY_INFO,
        "warn" => PRIORITY_WARN,
        _ => PRIORITY_ERROR,
    }
}

static LEVEL_FLOOR: RwLock<u8> = RwLock::new(PRIORITY_INFO);
static SERVICE_TAG: RwLock<(String, Option<String>)> = RwLock::new((String::new(), None));

/// Boot-time identity install — the tag column of every emitted line. Called
/// once by the microservice factory; a second call is a construction bug
/// never a runtime condition, mirroring the reference singleton.
pub fn init_host_log(service: &str, version: Option<&str>) {
    let mut guard = SERVICE_TAG.write().expect("service tag lock poisoned");
    *guard = (service.to_string(), version.map(|v| v.to_string()));
}

/// Live level application — the config hot-reload write path. Unknown level
/// names are ignored loud (a garbage config row must never silence the log).
pub fn set_log_level(level: &str) {
    match level {
        "debug" | "info" | "warn" | "error" => {
            let mut guard = LEVEL_FLOOR.write().expect("level lock poisoned");
            *guard = priority_of(level);
        }
        other => eprintln!("[logger] ignoring unknown log_level \"{other}\""),
    }
}

/// The gate — cheap read on the hot path.
pub fn level_enabled(level: &str) -> bool {
    let floor = *LEVEL_FLOOR.read().expect("level lock poisoned");
    priority_of(level) >= floor
}

/// The configured floor name — observability for the reload path.
pub fn current_log_level() -> &'static str {
    let floor = *LEVEL_FLOOR.read().expect("level lock poisoned");
    match floor {
        PRIORITY_DEBUG => "debug",
        PRIORITY_INFO => "info",
        PRIORITY_WARN => "warn",
        _ => "error",
    }
}

/// ISO-8601 UTC timestamp with milliseconds — hand-rolled civil arithmetic
/// (Howard Hinnant's public-domain algorithm), the lane-ratified pattern
/// (plan R8: strict hand-rolled RFC3339 instead of new dependency surface).
pub fn iso_now_millis() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let total_ms = now.as_millis() as i64;
    let secs = total_ms.div_euclid(1000);
    let ms = total_ms.rem_euclid(1000);
    let days = secs.div_euclid(86400);
    let day_secs = secs.rem_euclid(86400);
    let (y, m, d) = civil_from_days(days);
    let hh = day_secs / 3600;
    let mm = (day_secs % 3600) / 60;
    let ss = day_secs % 60;
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}.{ms:03}Z")
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Emit one line through the gate — stdout IS the operator surface in
/// docker-land. Color off: container logs are consumed as text.
///
/// RS-W75: after the gate the line ALSO rides the telemetry logs pipeline
/// — the exact mirror of the reference emit (logger.ts:311-317: the gate
/// precedes the sink, a filtered line never exports). Telemetry disabled
/// means one read lock of cost — the noop contract of the plane.
pub fn host_log(level: &str, msg: &str, meta: Option<&Value>) {
    if !level_enabled(level) {
        return;
    }
    let (service, version) = {
        let guard = SERVICE_TAG.read().expect("service tag lock poisoned");
        guard.clone()
    };
    let line = format_host_line(
        level,
        msg,
        meta,
        if service.is_empty() { "svc" } else { &service },
        version.as_deref(),
        false,
        &iso_now_millis(),
    );
    print!("{line}");
    use std::io::Write;
    let _ = std::io::stdout().flush();
    crate::telemetry::emit_log_record(level, msg, meta);
}

pub fn debug(msg: &str) {
    host_log("debug", msg, None);
}
pub fn info(msg: &str) {
    host_log("info", msg, None);
}
pub fn done(msg: &str) {
    host_log("done", msg, None);
}
pub fn warn(msg: &str) {
    host_log("warn", msg, None);
}
