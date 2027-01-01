//! brick_runtime_identity — the rust port of the wave-4/6 boot-time
//! credential custody (reference: primebrick-v3-sdk src/brick/
//! runtime-identity.ts). The brick generates its runtime keypair in-process
//! at boot; the identity persists in the brick private volume — the SAME
//! identity across boots, adopted by every replica of the module (§2.7
//! scale-up doctrine: replicas of one module ARE one identity).
//!
//! Custody semantics mirrored byte-for-byte:
//!  - atomic write: unique temp + fsync + hard-link — the link is the
//!    atomic create-or-fail primitive, the first writer wins and concurrent
//!    first-boot replicas adopt the winner's file (the race closes by
//!    construction, never by luck);
//!  - a foreign module identity is never adopted and never overwritten —
//!    the volume is miswired, the evidence survives, ephemeral + loud is
//!    the fail-closed answer;
//!  - a corrupt identity file is regenerated (the previous identity is
//!    lost, loudly);
//!  - any filesystem failure degrades to the ephemeral pre-wave behavior —
//!    enrollment is never a boot gate.

use std::path::{Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use primebrick_core::{Value, ext_json_parse, os_random::random_bytes};

use crate::brick_enrollment::{
    RuntimeKeypair, generate_runtime_keypair, runtime_keypair_from_seed,
};
use crate::logger;

/// State-dir resolution — mirror of the reference: the env wins, the
/// governed default is the brick-state volume mount.
pub fn brick_state_dir() -> PathBuf {
    match std::env::var("PRIMEBRICK_BRICK_STATE_DIR") {
        Ok(v) if !v.is_empty() => PathBuf::from(v),
        _ => PathBuf::from("/var/lib/primebrick/brick-state"),
    }
}

const IDENTITY_FILENAME: &str = "runtime-identity.json";
const MANIFEST_FILENAME: &str = "brick-manifest.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeypairPersistence {
    GeneratedFresh,
    AdoptedExisting,
    EphemeralFallback,
}

pub struct RuntimeKeypairWithPersistence {
    pub keypair: RuntimeKeypair,
    pub persistence: KeypairPersistence,
}

// ─── manifest reading — observe-mode by construction ────────────────────
/// Read the signed brick manifest from the artifact root — the SAME
/// convention as the reference (the artifact root is the service root in
/// every deployment geometry). Returns None when the artifact is unsigned
/// or malformed: an unsigned artifact simply never certifies — observe-mode
/// by construction, never a boot error.
pub fn read_brick_manifest(cwd: &Path) -> Option<Value> {
    let raw = std::fs::read_to_string(cwd.join(MANIFEST_FILENAME)).ok()?;
    let parsed = ext_json_parse(&raw).ok()?;
    let obj = parsed.as_object()?;
    if !matches!(obj.get("brick"), Some(Value::Object(_))) {
        return None;
    }
    Some(parsed)
}

// ─── base64url — the persisted seed encoding (reference: bytesToBase64Url)
fn bytes_to_base64url(bytes: &[u8]) -> String {
    B64.encode(bytes).replace('+', "-").replace('/', "_")
}
fn base64url_to_bytes(s: &str) -> Option<Vec<u8>> {
    B64.decode(s.replace('-', "+").replace('_', "/")).ok()
}

struct ParsedIdentity {
    seed: Vec<u8>,
    module_code: Option<String>,
}

/// Parse the persisted identity file. The version gate compares NUMERICALLY
/// — ext-json revives integers as bigint, never by type identity (mirrors
/// the reference comment verbatim: 1n !== 1 in a strict compare).
fn parse_identity_file(raw: &str) -> Option<ParsedIdentity> {
    let parsed = ext_json_parse(raw).ok()?;
    let obj = parsed.as_object()?;
    let version = obj.get("version")?.as_bigint()?;
    if *version != primebrick_core::BigInt::from(1) {
        return None;
    }
    let seed_b64 = obj.get("seed_base64url")?.as_str()?;
    let seed = base64url_to_bytes(seed_b64)?;
    if seed.len() != 32 {
        return None;
    }
    let module_code = obj
        .get("module_code")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    Some(ParsedIdentity { seed, module_code })
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Write the identity file atomically — unique temp + fsync + hard-link.
/// The link is the atomic create-or-fail primitive: the first writer wins,
/// concurrent first-boot replicas adopt the winner's file. When `overwrite`
/// is set (corrupt recovery) the rename path replaces instead.
fn persist_identity_file(file: &Path, content: &str, overwrite: bool) -> PersistOutcome {
    use std::io::Write;
    let temp = file.with_file_name(format!(
        "{}.tmp.{}",
        IDENTITY_FILENAME,
        hex_encode(&random_bytes(6))
    ));
    let written = (|| -> std::io::Result<()> {
        let mut fd = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)?;
        fd.write_all(content.as_bytes())?;
        fd.sync_all()?;
        Ok(())
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&temp);
        return PersistOutcome::Failed;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&temp, std::fs::Permissions::from_mode(0o600));
    }
    if overwrite {
        return match std::fs::rename(&temp, file) {
            Ok(()) => PersistOutcome::Written,
            Err(_) => {
                let _ = std::fs::remove_file(&temp);
                PersistOutcome::Failed
            }
        };
    }
    match std::fs::hard_link(&temp, file) {
        Ok(()) => {
            let _ = std::fs::remove_file(&temp);
            PersistOutcome::Written
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let _ = std::fs::remove_file(&temp);
            PersistOutcome::LostRace
        }
        Err(_) => {
            let _ = std::fs::remove_file(&temp);
            PersistOutcome::Failed
        }
    }
}

enum PersistOutcome {
    Written,
    LostRace,
    Failed,
}

/// Load the persisted runtime identity from the brick private volume, or
/// generate and persist it on first boot. Never panics: any filesystem
/// failure degrades to the ephemeral pre-wave behavior with a loud log —
/// the brick still certifies, it just forgets who it is at every boot.
pub fn load_or_generate_runtime_keypair(
    state_dir: &Path,
    module_code: Option<&str>,
) -> RuntimeKeypairWithPersistence {
    let file: PathBuf = state_dir.join(IDENTITY_FILENAME);

    let mut overwrite_corrupt = false;
    if file.exists() {
        match std::fs::read_to_string(&file) {
            Ok(raw) => {
                if let Some(parsed) = parse_identity_file(&raw) {
                    if let (Some(mine), Some(theirs)) = (module_code, parsed.module_code.as_deref())
                        && mine != theirs
                    {
                        // a valid identity of a DIFFERENT module: the volume
                        // is miswired — never adopt another module's identity,
                        // never overwrite it (the evidence survives).
                        logger::host_log(
                            "error",
                            &format!(
                                "brick-state volume carries a foreign module identity — miswired volume, running ephemeral (volume has '{theirs}', this brick is '{mine}')"
                            ),
                            None,
                        );
                        return RuntimeKeypairWithPersistence {
                            keypair: generate_runtime_keypair(),
                            persistence: KeypairPersistence::EphemeralFallback,
                        };
                    }
                    // infallible: the file already proved the seed is 32 bytes.
                    if let Ok(keypair) = runtime_keypair_from_seed(&parsed.seed) {
                        return RuntimeKeypairWithPersistence {
                            keypair,
                            persistence: KeypairPersistence::AdoptedExisting,
                        };
                    }
                }
                overwrite_corrupt = true;
                logger::warn(
                    "brick-state identity file corrupt — regenerating (the previous identity is lost)",
                );
            }
            Err(_) => {
                overwrite_corrupt = true;
            }
        }
    }

    let fresh = generate_runtime_keypair();
    let content = format!(
        "{{\n  \"version\": 1,\n  \"module_code\": {},\n  \"seed_base64url\": \"{}\",\n  \"public_key_spki_base64\": \"{}\",\n  \"key_fingerprint\": \"{}\",\n  \"created_at\": \"{}\"\n}}",
        match module_code {
            Some(code) => format!("\"{code}\""),
            None => "null".to_string(),
        },
        bytes_to_base64url(&fresh.seed),
        fresh.public_key_spki_base64,
        fresh.fingerprint,
        primebrick_core::instant_iso_millis(&primebrick_core::OffsetDateTime::now_utc()),
    );
    if std::fs::create_dir_all(state_dir).is_ok() {
        match persist_identity_file(&file, &content, overwrite_corrupt) {
            PersistOutcome::Written => {
                return RuntimeKeypairWithPersistence {
                    keypair: fresh,
                    persistence: KeypairPersistence::GeneratedFresh,
                };
            }
            PersistOutcome::LostRace => {
                // a concurrent first-boot replica won — adopt the winner's
                // identity: replicas of one module ARE one identity.
                if let Ok(raw) = std::fs::read_to_string(&file)
                    && let Some(winner) = parse_identity_file(&raw)
                    && let Ok(keypair) = runtime_keypair_from_seed(&winner.seed)
                {
                    return RuntimeKeypairWithPersistence {
                        keypair,
                        persistence: KeypairPersistence::AdoptedExisting,
                    };
                }
            }
            PersistOutcome::Failed => {}
        }
    }
    logger::warn(
        "brick-state volume unavailable or unwritable — runtime identity is EPHEMERAL this boot",
    );
    RuntimeKeypairWithPersistence {
        keypair: fresh,
        persistence: KeypairPersistence::EphemeralFallback,
    }
}

// ─── the self-healing enrollment loop ────────────────────────────────────
// (reference: startEnrollmentLoop runtime-identity.ts:235-320). Never blocks
// boot, never throws: the first attempt fires in the background and the
// holder stays empty until the certificate lands. Re-enrollment is triggered
// explicitly (mesh rotation) by calling `reenroll`.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};

use crate::brick_enrollment::{build_enrollment_request, enrollment_request};

const ENROLL_RETRY: std::time::Duration = std::time::Duration::from_millis(15000);

#[derive(Clone)]
pub struct RuntimeIdentity {
    /// The ed25519 seed — sign-only, never serialized, never leaves the process.
    pub seed: Vec<u8>,
    pub certificate: Value,
}

pub struct EnrollmentLoopHolder {
    identity: StdMutex<Option<RuntimeIdentity>>,
    stopped: AtomicBool,
    wake: tokio::sync::Notify,
    task: StdMutex<Option<tokio::task::JoinHandle<()>>>,
}

impl EnrollmentLoopHolder {
    /// Current identity — None until the first successful enrollment.
    pub fn current(&self) -> Option<RuntimeIdentity> {
        self.identity.lock().expect("identity lock").clone()
    }

    /// Stop the retry loop (shutdown hygiene).
    pub fn stop(&self) {
        self.stopped.store(true, Ordering::SeqCst);
        self.wake.notify_one();
        if let Some(task) = self.task.lock().expect("task lock").take() {
            task.abort();
        }
    }

    /// Mesh rotation: the certificate pins the generation at issuance —
    /// re-certify the same boot key against the new generation. notify_one
    /// stores a permit when nobody is waiting — a reenroll landing mid-attempt
    /// is never lost.
    pub fn reenroll(&self) {
        *self.identity.lock().expect("identity lock") = None;
        self.wake.notify_one();
    }
}

/// Start the self-healing enrollment loop with the governed 15s cadence —
/// the production shape, exactly the reference ENROLL_RETRY_MS.
pub fn start_enrollment_loop(
    nc: async_nats::Client,
    manifest: Value,
    module_tag: String,
    state_dir: PathBuf,
) -> Arc<EnrollmentLoopHolder> {
    start_enrollment_loop_with_cadence(nc, manifest, module_tag, ENROLL_RETRY, state_dir)
}

/// The cadence-parameterized construction — the 15s cadence is operational,
/// never a security invariant; the governed caller uses the constant, the
/// behavioral spec measures the loop semantics in milliseconds.
pub fn start_enrollment_loop_with_cadence(
    nc: async_nats::Client,
    manifest: Value,
    module_tag: String,
    cadence: std::time::Duration,
    state_dir: PathBuf,
) -> Arc<EnrollmentLoopHolder> {
    let holder = Arc::new(EnrollmentLoopHolder {
        identity: StdMutex::new(None),
        stopped: AtomicBool::new(false),
        wake: tokio::sync::Notify::new(),
        task: StdMutex::new(None),
    });

    let module_code: Option<String> = manifest
        .as_object()
        .and_then(|o| o.get("brick"))
        .and_then(|b| b.as_object())
        .and_then(|b| b.get("code"))
        .and_then(|c| c.as_str())
        .map(str::to_string);

    let worker = Arc::clone(&holder);
    let task = tokio::spawn(async move {
        // the keypair is born ONCE per boot — re-enrollment after rotation
        // certifies the SAME key again, never a fresh one.
        let mut keypair: Option<crate::brick_enrollment::RuntimeKeypair> = None;
        'cycle: loop {
            if worker.stopped.load(Ordering::SeqCst) {
                return;
            }
            if keypair.is_none() {
                keypair = Some(
                    load_or_generate_runtime_keypair(&state_dir, module_code.as_deref()).keypair,
                );
            }
            let kp = keypair.as_ref().expect("just loaded");
            let attempt = async {
                let request = build_enrollment_request(&manifest, kp)
                    .map_err(|e| format!("request construction: {e}"))?;
                Ok::<Value, String>(
                    enrollment_request(&nc, &request, std::time::Duration::from_secs(10))
                        .await
                        .unwrap_or(Value::Null),
                )
            };
            match attempt.await {
                Err(e) => {
                    logger::warn(&format!(
                        "enrollment attempt failed — retrying in background ({e})"
                    ));
                }
                Ok(response) => {
                    if matches!(response, Value::Null) {
                        logger::warn(
                            "enrollment unanswered — galahad unreachable, retrying in background",
                        );
                    } else {
                        let obj = response.as_object();
                        let ok = obj
                            .and_then(|o| o.get("ok"))
                            .and_then(|v| {
                                if let Value::Bool(b) = v {
                                    Some(*b)
                                } else {
                                    None
                                }
                            })
                            .unwrap_or(false);
                        if ok {
                            if let Some(cert) = obj.and_then(|o| o.get("certificate")).cloned() {
                                *worker.identity.lock().expect("identity lock") =
                                    Some(RuntimeIdentity {
                                        seed: kp.seed.clone(),
                                        certificate: cert,
                                    });
                                logger::done(
                                    "brick runtime certificate enrolled — registration proof active",
                                );
                                // certified — the loop idles until an explicit
                                // reenroll (mesh rotation) or stop; the task
                                // NEVER dies here or reenroll could never fire.
                                worker.wake.notified().await;
                                if worker.stopped.load(Ordering::SeqCst) {
                                    return;
                                }
                                // a reenroll wake means: re-attempt NOW —
                                // the reference fires the cycle immediately,
                                // never after another cadence of latency.
                                continue 'cycle;
                            }
                        } else {
                            // a typed rejection is a VERDICT, not a transient
                            // failure: retrying the identical request would
                            // re-audit the same rejection forever. The loop
                            // stops — the service runs uncertified and the
                            // audit row in galahad already says exactly why.
                            let code = obj
                                .and_then(|o| o.get("error_code"))
                                .and_then(|v| v.as_str())
                                .unwrap_or("unknown")
                                .to_string();
                            let tag = module_tag.clone();
                            logger::host_log(
                                "error",
                                &format!(
                                    "enrollment rejected — the service runs uncertified ({code}) [{tag}]"
                                ),
                                None,
                            );
                            return;
                        }
                    }
                }
            }
            // wait for the cadence OR an explicit wake (reenroll/stop) —
            // whichever first.
            tokio::select! {
                _ = tokio::time::sleep(cadence) => {}
                _ = worker.wake.notified() => {}
            }
        }
    });
    *holder.task.lock().expect("task lock") = Some(task);
    holder
}
