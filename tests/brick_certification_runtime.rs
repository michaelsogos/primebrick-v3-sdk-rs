//! brick_certification_runtime — RS-W77-a spec (batch A).
//!
//! The end-user contract measured here: a rust brick boots, generates (or
//! adopts) its runtime keypair in-process — the private key never leaves
//! the process, never travels — builds the enrollment request through the
//! ONE governed construction path, and persists the identity in the brick
//! private volume with the exact custody semantics of the reference
//! (runtime-identity.ts): atomic write, first-writer-wins, foreign-module
//! identities never adopted and never overwritten, corrupt files loudly
//! regenerated, ephemeral fallback never fatal.
//!
//! Measured end-user truths:
//!   1. keypair derivation is byte-exact against the golden anchor —
//!      seed 0b0b…32 → the pinned raw pubkey, spki envelope and fingerprint
//!      (golden/brick-certification keypair-spki/runtime);
//!   2. `build_enrollment_request` is the single construction path: the
//!      shape carries version 1, module_code from brick.code, artifact_hash
//!      of the unsigned canonical manifest, the spki envelope — and the pop
//!      signature verifies against the very key being certified (CSR
//!      semantics, round-trip through core verify);
//!   3. first boot persists `runtime-identity.json` and a second load
//!      adopts the SAME seed — replicas of one module are one identity;
//!   4. a foreign module identity in the volume is never adopted and never
//!      overwritten — the evidence survives, the brick runs ephemeral;
//!   5. a corrupt identity file is regenerated (the previous identity is
//!      lost, the file is replaced);
//!   6. `read_brick_manifest` returns None for missing/malformed artifacts
//!      and Some for the signed shape — observe-mode by construction.

use primebrick_core::{OrderedObject, Value, verify_enrollment_pop};
use primebrick_sdk::brick_enrollment::{
    build_enrollment_request, generate_runtime_keypair, runtime_keypair_from_seed,
};
use primebrick_sdk::brick_runtime_identity::{
    KeypairPersistence, load_or_generate_runtime_keypair, read_brick_manifest,
};

fn seed_0b() -> Vec<u8> {
    vec![0x0b_u8; 32]
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn test_manifest() -> Value {
    let mut brick = OrderedObject::new();
    brick.insert("code", Value::string("test_brick"));
    brick.insert("name", Value::string("Test Brick"));
    brick.insert("version", Value::string("1.0.0"));
    brick.insert("author", Value::string("test-author"));
    let mut manifest = OrderedObject::new();
    manifest.insert("version", Value::bigint(1));
    manifest.insert("brick", Value::Object(brick));
    manifest.insert("key_id", Value::string("test-key"));
    manifest.insert("algo", Value::string("sig:v1"));
    manifest.insert("issued_at", Value::string("2027-01-01T00:00:00.000Z"));
    manifest.insert("files", Value::Object(OrderedObject::new()));
    manifest.insert(
        "public_key",
        Value::string("MCowBQYDK2VwAyEAZr5+Myx6RTMyvZ0Kf32wVfXF7xoGraZtmLOftoEMRzo="),
    );
    manifest.insert("signature", Value::string("placeholder-not-verified-here"));
    Value::Object(manifest)
}

// ── 1. keypair byte-exactness — the golden anchor ────────────────────────

#[test]
fn keypair_from_seed_is_byte_exact_against_golden_anchor() {
    let kp = runtime_keypair_from_seed(&seed_0b()).expect("32-byte seed must derive");
    assert_eq!(
        hex_encode(&kp.public_key_raw),
        "66be7e332c7a453332bd9d0a7f7db055f5c5ef1a06ada66d98b39fb6810c473a",
        "raw pubkey diverges from the golden vector"
    );
    assert_eq!(
        kp.public_key_spki_base64, "MCowBQYDK2VwAyEAZr5+Myx6RTMyvZ0Kf32wVfXF7xoGraZtmLOftoEMRzo=",
        "spki envelope diverges — the RFC8410 prefix or the base64 shape is wrong"
    );
    assert_eq!(
        kp.fingerprint, "fdf72a088f18f7399e8c52bce448441501f759a595a86980e5d9a422a01e5d55",
        "fingerprint diverges — sha256 of the raw pubkey, lowercase hex"
    );
}

#[test]
fn generate_runtime_keypair_produces_32_byte_seed_and_consistent_derivation() {
    let kp = generate_runtime_keypair();
    assert_eq!(kp.seed.len(), 32);
    let rederived = runtime_keypair_from_seed(&kp.seed).expect("own seed must rederive");
    assert_eq!(
        kp.public_key_spki_base64, rederived.public_key_spki_base64,
        "the seed IS the identity — everything else derives, never trusted"
    );
}

// ── 2. the single construction path ──────────────────────────────────────

#[test]
fn build_enrollment_request_shape_and_pop_roundtrip() {
    let kp = runtime_keypair_from_seed(&seed_0b()).expect("seed");
    let manifest = test_manifest();
    let request = build_enrollment_request(&manifest, &kp).expect("construction");

    let obj = request.as_object().expect("request is an object");
    assert_eq!(
        obj.get("version").and_then(|v| v.as_bigint()),
        Some(&primebrick_core::BigInt::from(1)),
        "wire version pinned 1"
    );
    assert_eq!(
        obj.get("module_code").and_then(|v| v.as_str()),
        Some("test_brick"),
        "module code from brick.code"
    );
    assert_eq!(
        obj.get("runtime_public_key").and_then(|v| v.as_str()),
        Some(kp.public_key_spki_base64.as_str()),
        "the very key being certified travels in the spki envelope"
    );
    let artifact_hash = obj
        .get("artifact_hash")
        .and_then(|v| v.as_str())
        .expect("hash present");
    assert_eq!(artifact_hash.len(), 64, "sha256 hex");
    assert!(
        obj.get("pop_signature").and_then(|v| v.as_str()).is_some(),
        "the pop is not optional in the shape this returns — enforcement by construction"
    );
    // CSR semantics: the proof verifies against the key being certified —
    // the round-trip through the SAME core algebra the harness measured 18/18.
    assert!(
        verify_enrollment_pop(&request),
        "the pop must verify — a replayed request certifies a key the impostor does not own"
    );
}

// ── 3/4/5. persistence custody ───────────────────────────────────────────

fn unique_state_dir(tag: &str) -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    std::env::temp_dir().join(format!("pb-w77-{tag}-{nanos}"))
}

#[test]
fn first_boot_persists_and_second_boot_adopts_the_same_identity() {
    let dir = unique_state_dir("adopt");
    let first = load_or_generate_runtime_keypair(&dir, Some("test_brick"));
    assert_eq!(first.persistence, KeypairPersistence::GeneratedFresh);
    let identity_file = dir.join("runtime-identity.json");
    assert!(
        identity_file.exists(),
        "the custody file must exist after first boot"
    );

    let second = load_or_generate_runtime_keypair(&dir, Some("test_brick"));
    assert_eq!(second.persistence, KeypairPersistence::AdoptedExisting);
    assert_eq!(
        first.keypair.public_key_spki_base64, second.keypair.public_key_spki_base64,
        "replicas of one module ARE one identity — the same key across boots"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn foreign_module_identity_never_adopted_never_overwritten() {
    let dir = unique_state_dir("foreign");
    let first = load_or_generate_runtime_keypair(&dir, Some("brick_alpha"));
    assert_eq!(first.persistence, KeypairPersistence::GeneratedFresh);
    let identity_file = dir.join("runtime-identity.json");
    let bytes_before = std::fs::read(&identity_file).expect("identity file readable");

    let intruder = load_or_generate_runtime_keypair(&dir, Some("brick_beta"));
    assert_eq!(
        intruder.persistence,
        KeypairPersistence::EphemeralFallback,
        "a miswired volume degrades to ephemeral — fail-closed, loud, never fatal"
    );
    assert_ne!(
        intruder.keypair.public_key_spki_base64, first.keypair.public_key_spki_base64,
        "never adopt another module's identity"
    );
    let bytes_after = std::fs::read(&identity_file).expect("identity file still readable");
    assert_eq!(
        bytes_before, bytes_after,
        "the evidence survives — never overwritten"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn corrupt_identity_file_is_regenerated() {
    let dir = unique_state_dir("corrupt");
    std::fs::create_dir_all(&dir).expect("state dir");
    std::fs::write(dir.join("runtime-identity.json"), "{not json at all").expect("plant corrupt");

    let loaded = load_or_generate_runtime_keypair(&dir, Some("test_brick"));
    assert_eq!(
        loaded.persistence,
        KeypairPersistence::GeneratedFresh,
        "corrupt file → regenerate (the previous identity is lost)"
    );
    let repaired =
        std::fs::read_to_string(dir.join("runtime-identity.json")).expect("file replaced");
    assert!(
        repaired.contains("seed_base64url"),
        "the replacement carries the persisted shape"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

// ── 6. manifest reading — observe-mode by construction ───────────────────

#[test]
fn read_brick_manifest_missing_malformed_valid() {
    let dir = unique_state_dir("manifest");
    std::fs::create_dir_all(&dir).expect("cwd");
    assert!(
        read_brick_manifest(&dir).is_none(),
        "missing artifact → None"
    );

    std::fs::write(dir.join("brick-manifest.json"), "{broken").expect("plant malformed");
    assert!(
        read_brick_manifest(&dir).is_none(),
        "malformed → None — never a boot error"
    );

    std::fs::write(
        dir.join("brick-manifest.json"),
        "{\"version\":1,\"brick\":{\"code\":\"test_brick\",\"name\":\"T\",\"version\":\"1.0.0\",\"author\":\"a\"},\"algo\":\"sig:v1\"}",
    )
    .expect("plant valid");
    let parsed = read_brick_manifest(&dir);
    assert!(parsed.is_some(), "the signed shape parses");
    let obj = parsed.expect("present");
    assert_eq!(
        obj.as_object()
            .and_then(|o| o.get("algo"))
            .and_then(|v| v.as_str()),
        Some("sig:v1")
    );

    let _ = std::fs::remove_dir_all(&dir);
}
