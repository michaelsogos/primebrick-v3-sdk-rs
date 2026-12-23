//! Traffic enforcement units — Rust transcription of the reference
//! (`primebrick_sdk/traffic.py`). The Redis-backed port internals live behind
//! the TrafficPort interface and are the infrastructure lane — never here.
//! What this module ports faithfully: ip-key derivation (canonicalization,
//! trusted-proxy CIDR matching, XFF rightmost composition) and the strict
//! shared-config validation the chain depends on — a config error inside the
//! chain means fail-open, so validation strictness is contractual.

use primebrick_core::Value;

#[derive(Debug)]
pub struct TrafficConfigError {
    pub message: String,
}

impl std::fmt::Display for TrafficConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

fn finite_positive(
    raw: Option<&Value>,
    name: &str,
    integer: bool,
) -> Result<f64, TrafficConfigError> {
    let valid = match raw {
        Some(Value::Number(n)) if n.is_finite() && *n > 0.0 => !(integer && n.fract() != 0.0),
        _ => false,
    };
    if !valid {
        return Err(TrafficConfigError {
            message: format!(
                "{name} must be a positive {}",
                if integer { "integer" } else { "number" }
            ),
        });
    }
    match raw {
        Some(Value::Number(n)) => Ok(*n),
        _ => unreachable!(),
    }
}

pub struct TrafficConfig {
    pub behind_reverse_proxy: bool,
    pub trusted_proxies: String,
}

/// Strict validation mirror of readSecurityRateLimitConfig — the chain calls
/// this on every auth-public request; any error is caught fail-open. Only the
/// two chain-visible fields are materialized natively; the remaining keys are
/// validated for strictness exactly like the reference because a malformed
/// config must throw here, never pass silently.
pub fn read_security_rate_limit_config(raw: &Value) -> Result<TrafficConfig, TrafficConfigError> {
    let obj = raw.as_object();
    let get = |key: &str| obj.and_then(|o| o.get(key));
    finite_positive(
        get("security_rate_limit_auth_public_user_points"),
        "security_rate_limit_auth_public_user_points",
        true,
    )?;
    finite_positive(
        get("security_rate_limit_auth_public_user_duration_sec"),
        "security_rate_limit_auth_public_user_duration_sec",
        false,
    )?;
    finite_positive(
        get("security_rate_limit_auth_public_user_block_sec"),
        "security_rate_limit_auth_public_user_block_sec",
        false,
    )?;
    finite_positive(
        get("security_rate_limit_auth_public_ip_points"),
        "security_rate_limit_auth_public_ip_points",
        true,
    )?;
    finite_positive(
        get("security_rate_limit_auth_public_ip_duration_sec"),
        "security_rate_limit_auth_public_ip_duration_sec",
        false,
    )?;
    let steps_ok = match get("security_rate_limit_ip_escalation_steps_sec") {
        Some(Value::Array(items)) if !items.is_empty() => items
            .iter()
            .all(|v| matches!(v, Value::Number(n) if n.is_finite() && *n > 0.0)),
        _ => false,
    };
    if !steps_ok {
        return Err(TrafficConfigError {
            message: "security_rate_limit_ip_escalation_steps_sec must be a non-empty number array"
                .to_string(),
        });
    }
    finite_positive(
        get("security_rate_limit_ip_escalation_reset_sec"),
        "security_rate_limit_ip_escalation_reset_sec",
        false,
    )?;
    let behind = match get("security_rate_limit_behind_reverse_proxy") {
        Some(Value::Bool(b)) => *b,
        _ => {
            return Err(TrafficConfigError {
                message: "security_rate_limit_behind_reverse_proxy must be boolean".to_string(),
            });
        }
    };
    let trusted = match get("security_rate_limit_trusted_proxies") {
        Some(Value::Str(s)) => s.clone(),
        _ => {
            return Err(TrafficConfigError {
                message: "security_rate_limit_trusted_proxies must be a string".to_string(),
            });
        }
    };
    Ok(TrafficConfig {
        behind_reverse_proxy: behind,
        trusted_proxies: trusted,
    })
}

fn parse_ipv4(ip: &str) -> Option<Vec<u8>> {
    let parts: Vec<&str> = ip.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut out = Vec::new();
    for part in parts {
        // Mirror of the reference exactly: digit-only octets, value <= 255.
        if part.is_empty() || !part.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
        let value: u32 = part.parse().ok()?;
        if value > 255 {
            return None;
        }
        out.push(value as u8);
    }
    Some(out)
}

/// Parse to (version, bytes) — ipv4-mapped ipv6 unwraps to version 4,
/// mirroring the reference exactly.
fn parse_ip_bytes(ip_input: &str) -> Option<(u8, Vec<u8>)> {
    let ip = ip_input.trim().to_lowercase();
    if let Some(v4) = parse_ipv4(&ip) {
        return Some((4, v4));
    }
    let without_zone = match ip.find('%') {
        Some(pos) => &ip[..pos],
        None => ip.as_str(),
    };
    let v6: std::net::Ipv6Addr = without_zone.parse().ok()?;
    let raw = v6.octets();
    let ipv4_mapped = raw[..10].iter().all(|b| *b == 0) && raw[10] == 0xFF && raw[11] == 0xFF;
    if ipv4_mapped {
        return Some((4, raw[12..].to_vec()));
    }
    Some((6, raw.to_vec()))
}

fn canonical_ip(ip: &str) -> String {
    if let Some((4, bytes)) = parse_ip_bytes(ip) {
        return bytes
            .iter()
            .map(|b| b.to_string())
            .collect::<Vec<_>>()
            .join(".");
    }
    ip.trim().to_lowercase()
}

fn cidr_matches(ip_bytes: &[u8], network_bytes: &[u8], bits: u32) -> bool {
    if ip_bytes.len() != network_bytes.len() {
        return false;
    }
    for bit in 0..bits {
        let byte_index = (bit / 8) as usize;
        if byte_index >= ip_bytes.len() {
            return false;
        }
        let mask = 0x80u8 >> (bit % 8);
        if (ip_bytes[byte_index] & mask) != (network_bytes[byte_index] & mask) {
            return false;
        }
    }
    true
}

/// Returns (rules, invalid) — invalid=true degrades to socket-only counting.
fn parse_proxy_rules(value: &str) -> (Vec<(Vec<u8>, u32)>, bool) {
    let entries: Vec<String> = value
        .split(',')
        .map(|e| e.trim().to_lowercase())
        .filter(|e| !e.is_empty())
        .collect();
    if entries.is_empty() {
        return (Vec::new(), true);
    }
    let mut rules = Vec::new();
    for entry in entries {
        let pieces: Vec<&str> = entry.split('/').collect();
        let ip_part = pieces[0];
        let bits_part = if pieces.len() == 2 {
            Some(pieces[1])
        } else {
            None
        };
        let Some(parsed) = parse_ip_bytes(ip_part) else {
            return (Vec::new(), true);
        };
        if bits_part.is_none() {
            rules.push((parsed.1.clone(), (parsed.1.len() * 8) as u32));
            continue;
        }
        let bits_str = bits_part.unwrap_or("");
        if bits_str.is_empty() || !bits_str.chars().all(|c| c.is_ascii_digit()) || pieces.len() != 2
        {
            return (Vec::new(), true);
        }
        let bits: u32 = match bits_str.parse() {
            Ok(b) => b,
            Err(_) => return (Vec::new(), true),
        };
        if bits > (parsed.1.len() * 8) as u32 {
            return (Vec::new(), true);
        }
        rules.push((parsed.1, bits));
    }
    (rules, false)
}

pub struct IpKeyDerivation {
    pub ip_key: String,
    #[allow(dead_code)]
    pub proxy_config_invalid: bool,
}

/// Mirror of deriveTrafficIpKey — socket canonical first; trusted-proxy XFF
/// rightmost composes `socketIp:canonicalXff`; invalid proxy config degrades
/// to socket-only.
pub fn derive_traffic_ip_key(
    remote_address: Option<&str>,
    x_forwarded_for: Option<&str>,
    config: &TrafficConfig,
) -> IpKeyDerivation {
    let socket_ip = canonical_ip(remote_address.unwrap_or("unknown"));
    if !config.behind_reverse_proxy {
        return IpKeyDerivation {
            ip_key: socket_ip,
            proxy_config_invalid: false,
        };
    }
    let (rules, invalid) = parse_proxy_rules(&config.trusted_proxies);
    if invalid {
        return IpKeyDerivation {
            ip_key: socket_ip,
            proxy_config_invalid: true,
        };
    }
    let socket_bytes = parse_ip_bytes(&socket_ip);
    let trusted = socket_bytes
        .as_ref()
        .map(|(_, bytes)| {
            rules
                .iter()
                .any(|(network, bits)| cidr_matches(bytes, network, *bits))
        })
        .unwrap_or(false);
    if !trusted {
        return IpKeyDerivation {
            ip_key: socket_ip,
            proxy_config_invalid: false,
        };
    }
    let rightmost = x_forwarded_for
        .and_then(|xff| xff.split(',').next_back())
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty());
    match rightmost {
        None => IpKeyDerivation {
            ip_key: socket_ip,
            proxy_config_invalid: false,
        },
        Some(r) => IpKeyDerivation {
            ip_key: format!("{}:{}", socket_ip, canonical_ip(&r)),
            proxy_config_invalid: false,
        },
    }
}
