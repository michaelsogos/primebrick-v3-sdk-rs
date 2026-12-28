//! instance_identity — the physical name of THIS running replica.
//!
//! Faithful port of `primebrick-v3-sdk-py/src/primebrick_sdk/instance_identity.py`
//! (itself the byte-exact semantic mirror of the TS reference
//! `sdk/src/service/instance-identity.ts`):
//!
//! - inside a container the hostname IS the container id — unique per
//!   replica by docker construction, stable across restarts;
//! - on a bare host several replicas share the machine hostname, so a
//!   per-boot random suffix disambiguates them (host execution is the
//!   transitional world — the fabric target is containers everywhere).
//!
//! The identity is self-evident: the process reads it from the operating
//! system, never from configuration — nothing to seed, nothing to collide.
//! Same sanitize grammar, same container detection, same 8-hex per-boot
//! suffix on host execution.

use std::sync::OnceLock;

/// NATS tokens: lowercase alphanumeric + dash — anything else collapses,
/// dash runs collapse, edges strip. Byte-exact with the reference grammar.
fn sanitize_token(raw: &str) -> String {
    let mut collapsed = String::with_capacity(raw.len());
    let mut prev_dash = false;
    for c in raw.to_lowercase().chars() {
        let valid = c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-';
        let c = if valid { c } else { '-' };
        if c == '-' {
            if prev_dash {
                continue;
            }
            prev_dash = true;
        } else {
            prev_dash = false;
        }
        collapsed.push(c);
    }
    collapsed.trim_matches('-').to_string()
}

/// docker always writes /.dockerenv; k8s injects KUBERNETES_SERVICE_HOST.
/// Platform detection, not a runtime setting — env policy untouched.
fn is_containerized() -> bool {
    std::path::Path::new("/.dockerenv").exists()
        || std::env::var_os("KUBERNETES_SERVICE_HOST").is_some()
}

fn raw_hostname() -> String {
    // the reference reads the OS hostname (node:os / socket); the TS port
    // probes HOSTNAME then COMPUTERNAME. Rust std exposes no hostname API —
    // the env probes cover containers (docker always injects HOSTNAME) and
    // the Windows dev host (COMPUTERNAME always set); on bare linux without
    // the env, /proc is the same kernel truth socket.gethostname() reads.
    if let Some(h) = std::env::var_os("HOSTNAME") {
        return h.to_string_lossy().into_owned();
    }
    if let Some(h) = std::env::var_os("COMPUTERNAME") {
        return h.to_string_lossy().into_owned();
    }
    if let Ok(h) = std::fs::read_to_string("/proc/sys/kernel/hostname") {
        return h.trim().to_string();
    }
    String::new()
}

/// The ONE canonical pin header name, shared by every plane: the HTTP
/// proxy reads it off the request (`x-pb-instance-pin`), job trigger lanes
/// carry it on the triggering event. Transport-level routing metadata —
/// never sensitive identity, so it travels as a cleartext transport header
/// by the codec's own classification (like user-agent). The value grammar
/// is the instance-identity grammar itself: lowercase alphanumeric + dash.
/// Byte-exact port of the reference `INSTANCE_PIN_HEADER`.
pub const INSTANCE_PIN_HEADER: &str = "x-pb-instance-pin";

/// The instance-pinned shadow subject for a canonical subject, explicit
/// instance. Pinned traffic is ephemeral core NATS by construction: stream
/// captures are per-subject exact and no platform stream ever captures
/// `pin.>`, so a pinned message can never persist into a durable it does
/// not belong to. Byte-exact port of the reference `pinSubjectFor`.
pub fn pin_subject_for_instance(subject: &str, instance_id: &str) -> String {
    format!("pin.{instance_id}.{subject}")
}

/// The shadow subject for THIS replica — the reference default
/// `pinSubjectFor(subject)` with the self identity.
pub fn pin_subject_for(subject: &str) -> String {
    pin_subject_for_instance(subject, get_instance_id())
}

/// The cached per-process instance id — computed once, stable for the boot.
pub fn get_instance_id() -> &'static str {
    static CACHED: OnceLock<String> = OnceLock::new();
    CACHED.get_or_init(|| {
        let host = {
            let sanitized = sanitize_token(&raw_hostname());
            if sanitized.is_empty() {
                "host".to_string()
            } else {
                sanitized
            }
        };
        if is_containerized() {
            host
        } else {
            // 4 random bytes as lowercase hex — 8 chars, exactly like the reference.
            format!("{}-{}", host, primebrick_core::os_random::random_hex(4))
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_collapses_to_token_grammar() {
        assert_eq!(sanitize_token("My-Host_Name.1"), "my-host-name-1");
        assert_eq!(sanitize_token("--lead--trail--"), "lead-trail");
        assert_eq!(sanitize_token("abc"), "abc");
        assert_eq!(sanitize_token("a___b"), "a-b");
        assert_eq!(sanitize_token(""), "");
    }

    #[test]
    fn pin_subject_grammar_matches_reference_shape() {
        assert_eq!(
            pin_subject_for_instance("herald.send.email", "abc123def456"),
            "pin.abc123def456.herald.send.email"
        );
        let own = pin_subject_for("svc.subject");
        let want = format!("pin.{}.svc.subject", get_instance_id());
        assert_eq!(own, want);
        assert!(own.starts_with("pin."));
    }

    #[test]
    fn pin_header_name_is_the_canonical_contract() {
        assert_eq!(INSTANCE_PIN_HEADER, "x-pb-instance-pin");
    }

    #[test]
    fn instance_id_is_nonempty_token_shaped_and_cached() {
        let id = get_instance_id();
        assert!(!id.is_empty());
        assert!(
            id.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        );
        assert_eq!(get_instance_id(), id);
    }
}
