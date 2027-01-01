//! brick_enrollment — the rust port of the wave-3/4 module-certification
//! client machinery (reference: primebrick-v3-sdk src/brick/enrollment.ts,
//! ported byte-for-byte in semantics; the algebra itself lives in
//! primebrick-core brick_certification, conformance-measured 18/18 in RS-W76c).
//!
//! The anatomy (ratified Q1=B 2026-12-30): the brick generates its own
//! runtime keypair in-process — the private key NEVER moves anywhere, not
//! once. Only public data travels: the signed brick manifest, the runtime
//! public key, and the certificate the KMS issues after proof. Therefore
//! the bootstrap channel is a plaintext core-NATS subject (ratified Q2=A):
//! confidentiality is never a requirement because nothing secret ever
//! transits; integrity comes from ed25519 signatures, never from transport.
//!
//! THE PLAINTEXT SEAM IS GOVERNED BY CONSTRUCTION: the message codec
//! refuses plaintext by construction, so this module never touches the
//! codec at all. It speaks raw core-NATS request/reply on the hardcoded
//! subject `service.enroll` — the subject is a constant, not a parameter,
//! so no caller can widen the seam. Everything else on the bus stays
//! encrypted exactly as before.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use primebrick_core::{
    Ed25519InputError, OrderedObject, Value, artifact_hash_of_manifest, ed25519_fingerprint_hex,
    ed25519_public_from_seed, ext_json_parse, ext_json_stringify, os_random::random_bytes,
    sign_enrollment_pop, spki_wrap_ed25519,
};

// ─── governed seam constants — never parameterizable ────────────────────
pub const ENROLL_SUBJECT: &str = "service.enroll";
pub const ENROLL_QUEUE: &str = "galahad-enroll";

// ─── keypair — the private key never leaves the process ─────────────────
pub struct RuntimeKeypair {
    /// The ed25519 seed — sign-only, never serialized over any wire, never
    /// leaves the process (the brick-state volume file is the ONLY custody
    /// exception, ratified §2.6).
    pub seed: Vec<u8>,
    pub public_key_spki_base64: String,
    pub public_key_raw: [u8; 32],
    pub fingerprint: String,
}

/// Derive the full runtime keypair shape from a seed — the single producer
/// for both fresh generation and persistence adoption: the seed IS the
/// identity, everything else is derived, never trusted from storage.
pub fn runtime_keypair_from_seed(seed: &[u8]) -> Result<RuntimeKeypair, Ed25519InputError> {
    let raw_pub = ed25519_public_from_seed(seed)?;
    let spki = spki_wrap_ed25519(&raw_pub);
    Ok(RuntimeKeypair {
        seed: seed.to_vec(),
        public_key_spki_base64: B64.encode(spki),
        public_key_raw: raw_pub,
        fingerprint: ed25519_fingerprint_hex(&raw_pub)?,
    })
}

pub fn generate_runtime_keypair() -> RuntimeKeypair {
    // infallible by construction: os_random returns exactly the requested
    // length and 32 bytes is always a valid ed25519 seed.
    runtime_keypair_from_seed(&random_bytes(32)).expect("32-byte os-random seed always derives")
}

// ─── the single construction path ────────────────────────────────────────
/// Build the enrollment request — enforcement by construction: no caller
/// can build a valid unsigned-or-forgotten-pop request because the pop is
/// not optional in the shape this returns. Mirrors the reference
/// buildEnrollmentRequest field-for-field.
pub fn build_enrollment_request(
    manifest: &Value,
    keypair: &RuntimeKeypair,
) -> Result<Value, String> {
    let module_code = manifest
        .as_object()
        .and_then(|o| o.get("brick"))
        .and_then(|b| b.as_object())
        .and_then(|b| b.get("code"))
        .and_then(|c| c.as_str())
        .ok_or_else(|| "manifest.brick.code missing or not a string".to_string())?;

    let mut unsigned = OrderedObject::new();
    unsigned.insert("version", Value::bigint(1));
    unsigned.insert("module_code", Value::string(module_code));
    unsigned.insert(
        "artifact_hash",
        Value::string(artifact_hash_of_manifest(manifest)),
    );
    unsigned.insert(
        "runtime_public_key",
        Value::string(&keypair.public_key_spki_base64),
    );
    unsigned.insert("manifest", manifest.clone());
    let unsigned_for_signing = Value::Object(unsigned.clone());
    let pop = sign_enrollment_pop(&unsigned_for_signing, &keypair.seed)
        .map_err(|e| format!("pop signing failed: {e}"))?;
    unsigned.insert("pop_signature", Value::string(pop));
    Ok(Value::Object(unsigned))
}

// ─── the plaintext seam — client side ────────────────────────────────────
/// Raw core-NATS request on the hardcoded enrollment subject. NEVER routed
/// through the message codec: nothing secret transits by design, so the
/// codec's encryption is neither needed nor available (the uncertified
/// brick has no bus keys yet — that circularity is exactly why this seam
/// exists). Returns None on timeout/transport failure — "no answer",
/// distinct from a typed rejection: the caller can tell dead-KMS apart
/// from refused.
pub async fn enrollment_request(
    nc: &async_nats::Client,
    payload: &Value,
    timeout: std::time::Duration,
) -> Option<Value> {
    let body = ext_json_stringify(payload, None).into_bytes();
    let reply = tokio::time::timeout(timeout, nc.request(ENROLL_SUBJECT.to_string(), body.into()))
        .await
        .ok()?
        .ok()?;
    let text = std::str::from_utf8(&reply.payload).ok()?;
    ext_json_parse(text).ok()
}
