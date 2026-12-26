//! Internal HTTP provenance — proof-of-possession signing and sensitive-header
//! sealing for every service-to-service HTTP call. Port of the reference
//! `primebrick-v3-sdk/src/auth/http-signing.ts` through its python mirror,
//! measured byte-exact against golden/http-provenance (RS-W35) and consumed
//! by the server gate measured in golden/http-server-boot (RS-W16).
//!
//! Doctrine: never transmit the secret, transmit a proof of possessing it.
//! Key derivation reuses the vault-backed message-key material per generation:
//!
//!   signing_key(service, gen) = HMAC(message_key(gen), "http-sign:"+service+":"+gen)
//!   sealing_key(gen)          = HMAC(message_key(gen), "http-seal:"+gen)

use std::sync::RwLock;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::aes::cipher::consts::U12;
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, Mac};
use primebrick_core::{Value, ext_json_parse, ext_json_stringify};
use sha2::{Digest, Sha256};

use crate::auth_gateway::get_loaded_auth_config;

type HmacSha256 = Hmac<Sha256>;

pub const SIGNING_HEADER_SERVICE: &str = "x-pb-service";
pub const SIGNING_HEADER_KEYGEN: &str = "x-pb-keygen";
pub const SIGNING_HEADER_TIMESTAMP: &str = "x-pb-timestamp";
pub const SIGNING_HEADER_NONCE: &str = "x-pb-nonce";
pub const SIGNING_HEADER_SIGNATURE: &str = "x-pb-signature";
pub const SIGNING_HEADER_SEALED: &str = "x-pb-sealed";

/// Clock-skew window for timestamp acceptance (±30s) — contractual.
pub const SIGNATURE_SKEW_MS: f64 = 30_000.0;

const IV_BYTES: usize = 12;

/// Provenance failure carrying the contractual internal code — the one shared
/// AuthError taxonomy exactly like the reference.
#[derive(Debug, Clone)]
pub struct AuthSignError {
    pub internal_code: String,
    pub message: String,
}

fn auth_error(code: &str, message: &str) -> AuthSignError {
    AuthSignError {
        internal_code: code.to_string(),
        message: format!("{code}: {message}"),
    }
}

/// Sensitive-internal-header classification — ONE definition shared by the
/// publisher (seal), the edge (strip cleartext + merge unsealed) and any
/// future funnel. x-user-* plus the auth headers configured for gateway mode.
pub fn is_sensitive_internal_header(name: &str) -> bool {
    let lower = name.to_lowercase();
    if lower.starts_with("x-user-") {
        return true;
    }
    if let Some(config) = get_loaded_auth_config()
        && let Some(headers) = config
            .as_object()
            .and_then(|o| o.get("gateway"))
            .and_then(|g| g.as_object())
            .and_then(|g| g.get("headers"))
            .and_then(|h| h.as_object())
    {
        for (_, v) in headers.iter() {
            if let Some(configured) = v.as_str()
                && configured.to_lowercase() == lower
            {
                return true;
            }
        }
    }
    false
}

// ── key derivation ──────────────────────────────────────────────────────────

/// The message-key material source the signing chain derives from — the
/// provider surface is the nats-events one (RS-W12): same vault-backed
/// material, one fabric-wide generation window.
pub trait MessageKeySource: Send + Sync {
    fn key_for_generation(&self, generation: i64) -> Option<Vec<u8>>;
    fn current_key(&self) -> Option<(Vec<u8>, i64)>;
}

static MESSAGE_KEY_SOURCE: RwLock<Option<std::sync::Arc<dyn MessageKeySource>>> = RwLock::new(None);

pub fn set_message_key_source(source: std::sync::Arc<dyn MessageKeySource>) {
    *MESSAGE_KEY_SOURCE.write().expect("message key source lock") = Some(source);
}

fn message_key_for_generation(generation: i64) -> Option<Vec<u8>> {
    MESSAGE_KEY_SOURCE
        .read()
        .expect("message key source lock")
        .as_ref()
        .and_then(|s| s.key_for_generation(generation))
}

fn message_key_current() -> Option<(Vec<u8>, i64)> {
    MESSAGE_KEY_SOURCE
        .read()
        .expect("message key source lock")
        .as_ref()
        .and_then(|s| s.current_key())
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac =
        <HmacSha256 as KeyInit>::new_from_slice(key).expect("hmac accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex_encode(&h.finalize())
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

fn hmac_hex(key: &[u8], data: &str) -> String {
    hex_encode(&hmac_sha256(key, data.as_bytes()))
}

fn derive_signing_key(service: &str, generation: i64) -> Option<Vec<u8>> {
    let material = message_key_for_generation(generation)?;
    Some(hmac_sha256(
        &material,
        format!("http-sign:{service}:{generation}").as_bytes(),
    ))
}

fn derive_sealing_key(generation: i64) -> Option<Vec<u8>> {
    let material = message_key_for_generation(generation)?;
    Some(hmac_sha256(
        &material,
        format!("http-seal:{generation}").as_bytes(),
    ))
}

// ── canonical string ────────────────────────────────────────────────────────

/// Canonical string the signature commits to — order and separators are the
/// contract.
pub fn build_canonical(
    method: &str,
    path: &str,
    timestamp: &str,
    nonce: &str,
    body: Option<&[u8]>,
    sealed: &str,
) -> String {
    let body_hash = sha256_hex(body.unwrap_or(b""));
    let sealed_hash = sha256_hex(sealed.as_bytes());
    format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        method.to_uppercase(),
        path,
        timestamp,
        nonce,
        body_hash,
        sealed_hash
    )
}

// ── sensitive header sealing ────────────────────────────────────────────────

/// Open a transport blob. Fails on tampering — GCM authentication is the
/// integrity proof.
pub fn open_sensitive_headers(
    blob: &str,
    generation: i64,
) -> Result<Vec<(String, String)>, AuthSignError> {
    let Some(key) = derive_sealing_key(generation) else {
        return Err(auth_error(
            "AUTH_KEY_GENERATION_UNKNOWN",
            &format!("no sealing key for generation {generation}"),
        ));
    };
    let Some(dot) = blob.find('.') else {
        return Err(auth_error(
            "AUTH_SEALED_MALFORMED",
            "sealed header blob is malformed",
        ));
    };
    if dot == 0 {
        return Err(auth_error(
            "AUTH_SEALED_MALFORMED",
            "sealed header blob is malformed",
        ));
    }
    let iv = URL_SAFE_NO_PAD
        .decode(&blob[..dot])
        .map_err(|_| auth_error("AUTH_SEALED_MALFORMED", "sealed header blob is malformed"))?;
    let sealed = URL_SAFE_NO_PAD
        .decode(&blob[dot + 1..])
        .map_err(|_| auth_error("AUTH_SEALED_MALFORMED", "sealed header blob is malformed"))?;
    let cipher = Aes256Gcm::new_from_slice(&key).expect("sealing key is 32 bytes");
    let iv12: [u8; 12] = iv
        .try_into()
        .map_err(|_| auth_error("AUTH_SEALED_MALFORMED", "sealed header blob is malformed"))?;
    let nonce = Nonce::<U12>::from(iv12);
    let plaintext = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: &sealed,
                aad: b"",
            },
        )
        .map_err(|_| {
            auth_error(
                "AUTH_SEALED_INTEGRITY",
                "sealed headers failed GCM authentication — tampered or foreign",
            )
        })?;
    let text = String::from_utf8(plaintext).map_err(|_| {
        auth_error(
            "AUTH_SEALED_INTEGRITY",
            "sealed headers failed GCM authentication — tampered or foreign",
        )
    })?;
    let parsed = ext_json_parse(&text).map_err(|_| {
        auth_error(
            "AUTH_SEALED_INTEGRITY",
            "sealed headers failed GCM authentication — tampered or foreign",
        )
    })?;
    let mut out = Vec::new();
    if let Some(obj) = parsed.as_object() {
        for (k, v) in obj.iter() {
            if let Value::Str(s) = v {
                out.push((k.to_string(), s.clone()));
            }
        }
    }
    Ok(out)
}

/// Seal sensitive headers into the transport blob — publisher side. None when
/// key material is unavailable.
pub fn seal_sensitive_headers(headers: &[(String, String)], generation: i64) -> Option<String> {
    let key = derive_sealing_key(generation)?;
    let mut obj = primebrick_core::OrderedObject::new();
    for (k, v) in headers {
        obj.insert(k, Value::string(v));
    }
    let plaintext = ext_json_stringify(&Value::Object(obj), None);
    let mut iv = [0u8; IV_BYTES];
    let iv_vec = primebrick_core::os_random::random_bytes(IV_BYTES);
    iv.copy_from_slice(&iv_vec);
    let cipher = Aes256Gcm::new_from_slice(&key).expect("sealing key is 32 bytes");
    let sealed = cipher
        .encrypt(
            &Nonce::<U12>::from(iv),
            Payload {
                msg: plaintext.as_bytes(),
                aad: b"",
            },
        )
        .ok()?;
    Some(format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(iv),
        URL_SAFE_NO_PAD.encode(sealed)
    ))
}

// ── publisher side ─────────────────────────────────────────────────────────

/// Sign an outbound internal request — the proof-of-possession header set.
/// Fail-closed by contract: no key material means NO unsigned request ever
/// leaves the service (boot ordering broken is a boot bug, never a runtime
/// degradation).
pub fn sign_internal_request(
    service: &str,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    sensitive_headers: Option<&[(String, String)]>,
    nonce: Option<&str>,
    timestamp_ms: Option<f64>,
) -> Result<Vec<(String, String)>, AuthSignError> {
    let Some((_material, generation)) = message_key_current() else {
        return Err(auth_error(
            "AUTH_SIGNING_KEY_UNAVAILABLE",
            "refusing to emit an unsigned internal request — vault key material not provisioned (boot ordering broken)",
        ));
    };
    let Some(signing_key) = derive_signing_key(service, generation) else {
        return Err(auth_error(
            "AUTH_SIGNING_KEY_UNAVAILABLE",
            &format!("no signing key derivable for service {service}"),
        ));
    };
    let timestamp = match timestamp_ms {
        Some(t) => format!("{t:.0}"),
        None => format!(
            "{:.0}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs_f64() * 1000.0)
                .unwrap_or(0.0)
        ),
    };
    let nonce = match nonce {
        Some(n) => n.to_string(),
        None => random_uuid(),
    };
    let mut sealed = String::new();
    if let Some(sensitive) = sensitive_headers
        && !sensitive.is_empty()
    {
        let Some(blob) = seal_sensitive_headers(sensitive, generation) else {
            return Err(auth_error(
                "AUTH_SIGNING_KEY_UNAVAILABLE",
                "no sealing key available for sensitive headers",
            ));
        };
        sealed = blob;
    }
    let canonical = build_canonical(method, path, &timestamp, &nonce, body, &sealed);
    let signature = hmac_hex(&signing_key, &canonical);
    let mut headers = vec![
        (SIGNING_HEADER_SERVICE.to_string(), service.to_string()),
        (SIGNING_HEADER_KEYGEN.to_string(), generation.to_string()),
        (SIGNING_HEADER_TIMESTAMP.to_string(), timestamp),
        (SIGNING_HEADER_NONCE.to_string(), nonce),
        (SIGNING_HEADER_SIGNATURE.to_string(), signature),
    ];
    if !sealed.is_empty() {
        headers.push((SIGNING_HEADER_SEALED.to_string(), sealed));
    }
    Ok(headers)
}

fn random_uuid() -> String {
    let bytes = primebrick_core::os_random::random_bytes(16);
    let mut b = <[u8; 16]>::try_from(bytes.as_slice()).unwrap_or([0u8; 16]);
    // uuid v4 shape — version nibble 4, variant bits 10xx
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

// ── verifier side ───────────────────────────────────────────────────────────

const WRITE_METHODS: [&str; 4] = ["POST", "PUT", "PATCH", "DELETE"];

pub struct VerifiedProvenance {
    pub service: String,
    /// Insertion-ordered — the sealed payload order is the contract surface.
    pub sensitive_headers: Vec<(String, String)>,
}

/// Verify the provenance proof on an inbound internal request. Ordering is
/// the contract — every failure is a distinct 401 code:
/// missing-headers → skew → replay (write methods only) → keygen malformed →
/// key derivable → signature mismatch → unseal.
pub fn verify_internal_request(
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    get_header: impl Fn(&str) -> Option<String>,
    mut is_nonce_replay: impl FnMut(&str, &str) -> bool,
    now_ms: f64,
) -> Result<VerifiedProvenance, AuthSignError> {
    let service = get_header(SIGNING_HEADER_SERVICE);
    let keygen = get_header(SIGNING_HEADER_KEYGEN);
    let timestamp = get_header(SIGNING_HEADER_TIMESTAMP);
    let nonce = get_header(SIGNING_HEADER_NONCE);
    let signature = get_header(SIGNING_HEADER_SIGNATURE);
    let (Some(service), Some(keygen), Some(timestamp), Some(nonce), Some(signature)) =
        (service, keygen, timestamp, nonce, signature)
    else {
        return Err(auth_error(
            "AUTH_SIGNATURE_MISSING",
            "internal provenance headers missing",
        ));
    };
    let ts: f64 = timestamp.parse().unwrap_or(f64::NAN);
    if !ts.is_finite() || (now_ms - ts).abs() > SIGNATURE_SKEW_MS {
        return Err(auth_error(
            "AUTH_SIGNATURE_STALE",
            "internal provenance timestamp outside the accepted skew window",
        ));
    }
    if WRITE_METHODS.contains(&method.to_uppercase().as_str()) && is_nonce_replay(&service, &nonce)
    {
        return Err(auth_error(
            "AUTH_REPLAY_DETECTED",
            "internal provenance nonce already seen — replay rejected",
        ));
    }
    let generation_f: f64 = keygen.parse().unwrap_or(f64::NAN);
    if !generation_f.is_finite() {
        return Err(auth_error(
            "AUTH_KEY_GENERATION_UNKNOWN",
            "malformed key generation header",
        ));
    }
    let generation = generation_f as i64;
    let Some(signing_key) = derive_signing_key(&service, generation) else {
        return Err(auth_error(
            "AUTH_KEY_GENERATION_UNKNOWN",
            &format!("no signing key for generation {generation}"),
        ));
    };
    let sealed = get_header(SIGNING_HEADER_SEALED).unwrap_or_default();
    let canonical = build_canonical(method, path, &timestamp, &nonce, body, &sealed);
    let expected = hmac_hex(&signing_key, &canonical);
    let expected_bytes = hex_decode(&expected).unwrap_or_default();
    let provided_bytes = hex_decode(&signature).unwrap_or_default();
    if expected_bytes.len() != provided_bytes.len()
        || !constant_time_eq(&expected_bytes, &provided_bytes)
    {
        return Err(auth_error(
            "AUTH_SIGNATURE_INVALID",
            "internal provenance signature mismatch — forged or tampered",
        ));
    }
    let sensitive_headers = if sealed.is_empty() {
        Vec::new()
    } else {
        open_sensitive_headers(&sealed, generation)?
    };
    Ok(VerifiedProvenance {
        service,
        sensitive_headers,
    })
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
