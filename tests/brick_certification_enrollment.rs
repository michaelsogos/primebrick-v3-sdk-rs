//! brick_certification_enrollment — RS-W77-b spec (batch B), behavioral.
//!
//! The end-user contract measured here, against the LIVE spec-env broker
//! (127.0.0.1:4229 — never a mock transport): a rust brick that carries a
//! signed artifact enrolls against galahad over the governed plaintext seam
//! and its registration payload becomes a certified continuous credential —
//! while a brick without identity travels unsigned, never an error.
//!
//! Measured end-user truths:
//!   1. attach-proof is the ONE seam: the payload is signed VERBATIM before
//!      the proof fields land — stripping exactly `certificate`+
//!      `payload_signature` reproduces the original byte-for-byte, and the
//!      proof verifies in both legs (payload under the certified runtime
//!      key, certificate under the KMS certification key);
//!   2. absent identity the payload travels unsigned — observe-mode by
//!      construction, the gate decision lives in the verifier never here;
//!   3. the enrollment loop lands the identity against a truthful fake
//!      galahad (the responder verifies the pop honestly before issuing) —
//!      the certificate echoes module/artifact/runtime-key of the request;
//!   4. a typed rejection is a VERDICT: exactly one request over a long
//!      window — the loop never churns audit rows;
//!   5. galahad unreachable at first attempt is not fatal: the loop retries
//!      and the identity lands when the responder appears;
//!   6. reenroll re-certifies the SAME boot key against the new mesh
//!      generation — never a fresh keypair.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use primebrick_core::{
    OrderedObject, Value, sign_certificate, verify_certificate_offline, verify_enrollment_pop,
    verify_service_payload_proof,
};
use primebrick_sdk::brick_enrollment::{ENROLL_QUEUE, ENROLL_SUBJECT, runtime_keypair_from_seed};
use primebrick_sdk::brick_runtime_identity::start_enrollment_loop_with_cadence;
use primebrick_sdk::service_registrar::attach_proof;

/// The behavioral measures share ONE broker — parallel execution would
/// cross-contaminate the queue group (a request of test B answered by the
/// responder of test A). This lock serializes them; the responder teardown
/// (Drop) guarantees no subscription outlives its test.
static SERIAL: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();

fn serial() -> &'static tokio::sync::Mutex<()> {
    SERIAL.get_or_init(|| tokio::sync::Mutex::new(()))
}

const NATS_URL: &str = "127.0.0.1:4229";
const FAST: Duration = Duration::from_millis(150);

fn seed_bytes(tag: u8) -> Vec<u8> {
    vec![tag; 32]
}

fn test_manifest(code: &str) -> Value {
    let mut brick = OrderedObject::new();
    brick.insert("code", Value::string(code));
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
    manifest.insert("signature", Value::string("placeholder"));
    Value::Object(manifest)
}

struct FakeGalahad {
    requests: Arc<Mutex<Vec<Value>>>,
    generation: Arc<Mutex<i64>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for FakeGalahad {
    fn drop(&mut self) {
        // teardown governato — mai una sottoscrizione che sopravvive al test.
        self.task.abort();
    }
}

/// Spawn a truthful fake galahad: verifies the pop honestly before issuing,
/// signs the certificate with the test KMS seed through the SAME core
/// algebra the real KMS consumes. Returns the request log handle.
async fn spawn_fake_galahad(nc: &async_nats::Client, rejection: Option<String>) -> FakeGalahad {
    let requests: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(vec![]));
    let generation = Arc::new(Mutex::new(1_i64));

    let requests_task = Arc::clone(&requests);
    let generation_task = Arc::clone(&generation);
    let nc_task = nc.clone();
    let kms_seed_task = seed_bytes(0x42);
    let task = tokio::spawn(async move {
        let mut sub = nc_task
            .queue_subscribe(ENROLL_SUBJECT.to_string(), ENROLL_QUEUE.to_string())
            .await
            .expect("queue subscribe");
        use futures_util::StreamExt;
        while let Some(msg) = sub.next().await {
            let text = std::str::from_utf8(&msg.payload).expect("utf8");
            let req = primebrick_core::ext_json_parse(text).expect("parse");
            requests_task.lock().expect("lock").push(req.clone());

            let response = if let Some(code) = &rejection {
                let mut r = OrderedObject::new();
                r.insert("ok", Value::Bool(false));
                r.insert("error_code", Value::string(code.clone()));
                Value::Object(r)
            } else {
                // honest gate: the pop must verify against the key being
                // certified — the impostor path dies here exactly like the
                // real galahad.
                if !verify_enrollment_pop(&req) {
                    let mut r = OrderedObject::new();
                    r.insert("ok", Value::Bool(false));
                    r.insert("error_code", Value::string("enroll_bad_pop"));
                    Value::Object(r)
                } else {
                    let obj = req.as_object().expect("request object");
                    let mut cert = OrderedObject::new();
                    cert.insert("version", Value::bigint(1));
                    cert.insert("cert_type", Value::string("brick-runtime-v1"));
                    cert.insert("module_code", obj.get("module_code").expect("mc").clone());
                    cert.insert(
                        "artifact_hash",
                        obj.get("artifact_hash").expect("ah").clone(),
                    );
                    cert.insert(
                        "runtime_public_key",
                        obj.get("runtime_public_key").expect("rpk").clone(),
                    );
                    cert.insert("key_fingerprint", Value::string("ff".repeat(32)));
                    cert.insert(
                        "mesh_generation",
                        Value::bigint(*generation_task.lock().expect("gen")),
                    );
                    cert.insert("issued_at", Value::string("2027-01-01T00:00:00.000Z"));
                    let unsigned = Value::Object(cert);
                    let signed = sign_certificate(&unsigned, &kms_seed_task).expect("sign");
                    let mut cert_obj = unsigned.as_object().expect("obj").clone();
                    cert_obj.insert("signature", Value::string(signed));
                    let mut r = OrderedObject::new();
                    r.insert("ok", Value::Bool(true));
                    r.insert("certificate", Value::Object(cert_obj));
                    Value::Object(r)
                }
            };

            if let Some(reply) = msg.reply {
                let body = primebrick_core::ext_json_stringify(&response, None).into_bytes();
                nc_task
                    .publish(reply, body.into())
                    .await
                    .expect("publish reply");
            }
        }
    });
    // subscription must reach the broker before the first request — flush
    // forces the round-trip.
    nc.flush().await.expect("flush");
    FakeGalahad {
        requests,
        generation,
        task,
    }
}

fn kms_public() -> [u8; 32] {
    primebrick_core::ed25519_public_from_seed(&seed_bytes(0x42)).expect("kms pub")
}

// ── 1/2. the attach-proof seam ───────────────────────────────────────────

#[test]
fn attach_proof_signs_verbatim_and_verifies_both_legs() {
    let kp = runtime_keypair_from_seed(&seed_bytes(0x07)).expect("keypair");
    // a certificate bound to THIS runtime key, signed by the test KMS seed
    let mut cert = OrderedObject::new();
    cert.insert("version", Value::bigint(1));
    cert.insert("cert_type", Value::string("brick-runtime-v1"));
    cert.insert("module_code", Value::string("test_brick"));
    cert.insert("artifact_hash", Value::string("aa".repeat(32)));
    cert.insert(
        "runtime_public_key",
        Value::string(&kp.public_key_spki_base64),
    );
    cert.insert("key_fingerprint", Value::string(&kp.fingerprint));
    cert.insert("mesh_generation", Value::bigint(1));
    cert.insert("issued_at", Value::string("2027-01-01T00:00:00.000Z"));
    let unsigned_cert = Value::Object(cert);
    let sig = sign_certificate(&unsigned_cert, &seed_bytes(0x42)).expect("cert sign");
    let mut cert_obj = unsigned_cert.as_object().expect("obj").clone();
    cert_obj.insert("signature", Value::string(sig));
    let certificate = Value::Object(cert_obj);

    let mut payload = OrderedObject::new();
    payload.insert("code", Value::string("test_brick"));
    payload.insert("base_url", Value::string("http://brick:3000"));
    payload.insert("health", Value::Bool(true));
    let payload = Value::Object(payload);

    let attached = attach_proof(&payload, Some((&kp.seed, &certificate)));
    let obj = attached.as_object().expect("attached object");
    let payload_signature = obj
        .get("payload_signature")
        .and_then(|v| v.as_str())
        .expect("signature present");
    assert!(
        obj.get("certificate").is_some(),
        "certificate travels beside the signature"
    );

    // strip exactly the two proof fields — the rest is byte-for-byte the
    // original payload (canonical-json equality IS byte equality here).
    let mut stripped = OrderedObject::new();
    for (k, v) in obj.iter() {
        if k != "certificate" && k != "payload_signature" {
            stripped.insert(k, v.clone());
        }
    }
    assert_eq!(
        primebrick_core::canonical_json(&Value::Object(stripped)),
        primebrick_core::canonical_json(&payload),
        "the payload is signed VERBATIM — every volatile bit covered exactly as sent"
    );

    // leg 1: the payload proof verifies against the certified runtime key.
    assert!(
        verify_service_payload_proof(&payload, payload_signature, &certificate),
        "leg 1 — payload signature under the runtime key"
    );
    // leg 2: the certificate itself verifies against the KMS key.
    assert!(
        verify_certificate_offline(&certificate, &kms_public()),
        "leg 2 — certificate under the KMS certification key"
    );
}

#[test]
fn absent_identity_travels_unsigned_observe_mode() {
    let mut payload = OrderedObject::new();
    payload.insert("code", Value::string("test_brick"));
    let payload = Value::Object(payload);
    let out = attach_proof(&payload, None);
    let obj = out.as_object().expect("object");
    assert!(
        obj.get("certificate").is_none(),
        "no certificate without identity"
    );
    assert!(
        obj.get("payload_signature").is_none(),
        "no signature without identity"
    );
}

// ── 3/4/5/6. the enrollment loop, behavioral ─────────────────────────────

fn unique_state_dir(tag: &str) -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    std::env::temp_dir().join(format!("pb-w77b-{tag}-{nanos}"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn enrollment_loop_lands_identity_against_truthful_galahad() {
    let _serial = serial().lock().await;
    let nc = async_nats::connect(NATS_URL).await.expect("nats connect");
    let _fake = spawn_fake_galahad(&nc, None).await;

    let dir = unique_state_dir("happy");
    let holder = start_enrollment_loop_with_cadence(
        nc.clone(),
        test_manifest("test_brick"),
        "test_brick".to_string(),
        FAST,
        dir.clone(),
    );

    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let identity = loop {
        if let Some(id) = holder.current() {
            break id;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "identity never landed in 10s"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    holder.stop();

    let cert = &id_cert(&identity);
    let obj = cert.as_object().expect("cert object");
    assert_eq!(
        obj.get("module_code").and_then(|v| v.as_str()),
        Some("test_brick"),
        "the certificate echoes the module of the request"
    );
    assert!(
        verify_certificate_offline(cert, &kms_public()),
        "the landed certificate verifies offline against the KMS key"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

fn id_cert(identity: &primebrick_sdk::brick_runtime_identity::RuntimeIdentity) -> Value {
    identity.certificate.clone()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn typed_rejection_is_a_verdict_the_loop_never_churns() {
    let _serial = serial().lock().await;
    let nc = async_nats::connect(NATS_URL).await.expect("nats connect");
    let fake = spawn_fake_galahad(&nc, Some("enroll_untrusted_author".to_string())).await;

    let dir = unique_state_dir("verdict");
    let holder = start_enrollment_loop_with_cadence(
        nc.clone(),
        test_manifest("test_brick"),
        "test_brick".to_string(),
        FAST,
        dir.clone(),
    );
    // ten cadences — long enough that a churning loop would re-audit many times.
    tokio::time::sleep(FAST * 10).await;
    holder.stop();

    let count = fake.requests.lock().expect("lock").len();
    assert_eq!(
        count, 1,
        "a typed rejection is a VERDICT — exactly one request, never churn"
    );
    assert!(holder.current().is_none(), "no identity on rejection");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn galahad_unreachable_at_first_attempt_is_not_fatal() {
    let _serial = serial().lock().await;
    let nc = async_nats::connect(NATS_URL).await.expect("nats connect");
    // no responder yet — the first attempts die unanswered.
    let dir = unique_state_dir("retry");
    let holder = start_enrollment_loop_with_cadence(
        nc.clone(),
        test_manifest("test_brick"),
        "test_brick".to_string(),
        FAST,
        dir.clone(),
    );
    tokio::time::sleep(FAST * 3).await;
    assert!(
        holder.current().is_none(),
        "no identity while galahad is down"
    );

    let _fake = spawn_fake_galahad(&nc, None).await;
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        if holder.current().is_some() {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "identity never landed after responder appeared"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    holder.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reenroll_recertifies_the_same_boot_key() {
    let _serial = serial().lock().await;
    let nc = async_nats::connect(NATS_URL).await.expect("nats connect");
    let fake = spawn_fake_galahad(&nc, None).await;

    let dir = unique_state_dir("reenroll");
    let holder = start_enrollment_loop_with_cadence(
        nc.clone(),
        test_manifest("test_brick"),
        "test_brick".to_string(),
        FAST,
        dir.clone(),
    );
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        if holder.current().is_some() {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "first enrollment never landed"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let first_count = fake.requests.lock().expect("lock").len();

    // mesh rotation: re-certify the SAME boot key, never a fresh keypair.
    *fake.generation.lock().expect("gen") = 2;
    holder.reenroll();
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        let reqs = fake.requests.lock().expect("lock").len();
        if reqs > first_count {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "reenrollment never fired"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    holder.stop();

    let reqs = fake.requests.lock().expect("lock");
    let first_key = reqs[0]
        .as_object()
        .and_then(|o| o.get("runtime_public_key"))
        .and_then(|v| v.as_str())
        .expect("first key");
    let last_key = reqs[reqs.len() - 1]
        .as_object()
        .and_then(|o| o.get("runtime_public_key"))
        .and_then(|v| v.as_str())
        .expect("last key");
    assert_eq!(
        first_key, last_key,
        "the SAME boot key re-certifies — rotation never rotates the brick key"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
