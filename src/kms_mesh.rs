//! Mesh root custody — manual mirror-port of the TS KMS consumer chain
//! (feature-field-security-fle pieces 1/10/11) through the verified python
//! mirror `kms_mesh.py` (RS-W53 L2). The fleet mesh root lives in RAM
//! copies + the Redis rendezvous, never at-rest with the data; wrapping is
//! LOCAL with the mesh-resident root — KMS-service-down never stops custody
//! ops.
//!
//! Mirror inventory (doc receipts in the lane ledger, W-FLE.2):
//! - redis-mesh-root-store.ts → MeshRootStore (RAM window view)
//! - mesh-payload.ts → encode/decode_mesh_window (ext-json canonical + legacy)
//! - mesh-blob-format.ts → the frozen wrapped:v1 grammar
//! - internal-kms-provider.ts → InternalKmsProvider (wrap/unwrap gates)
//! - dek-custody.ts → MeshDekCustody (per-record DEK get-or-create)
//! - mesh-client-sync.ts → sync_mesh_from_infra (boot/hint pull)
//!
//! Crypto anatomy inherited: AES-256-GCM, 12B random iv, 16B tag,
//! ciphertext‖tag contiguous — byte-exact the node-era assembly.
//! wrap/unwrap carry NO AAD (the reference binds nothing here — the key
//! separation IS the binding).
//!
//! Deferred frontier (ledgered): the self-heal watchdog of the python port
//! rides asyncio task scheduling — no golden oracle exercises it, and its
//! rust placement (tokio task per store) is a design decision of the boot
//! integration wave, not of the crypto contract. sync_mesh_from_infra
//! carries the self-heal logic; the periodic driver is the frontier.

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::aes::cipher::consts::U12;
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE, URL_SAFE_NO_PAD};
use regex::Regex;

use primebrick_core::field_crypto::{IV_BYTES, TAG_BYTES};
use primebrick_core::os_random::random_bytes;
use primebrick_core::{Value, ext_json_parse, ext_json_stringify};
use primebrick_dal_pg::executor::DalError;
use primebrick_dal_pg::field_write_path::{FieldKeyCustody, fle_key_destroyed_error};

pub const ROOT_BYTES: usize = 32;
pub const DEK_BYTES: usize = 32;

/// The rendezvous key — fleet-wide constant, pinned by the reference M2
/// live spec (`kms:mesh:*` survival scan). Consumers never hardcode their
/// own.
pub const KMS_MESH_RENDEZVOUS_KEY: &str = "kms:mesh:root";

pub const WRAPPED_BLOB_VERSION: &str = "v1";

/// The closed error vocabulary — python exception classes mirrored as a
/// typed enum; the class names are the byte contract of the golden neg
/// vectors.
#[derive(Debug)]
pub enum KmsMeshError {
    /// Input claims the `wrapped:` shape but violates the format grammar.
    WrappedBlobFormatError(String),
    /// A custody operation failed — generation absent from the window,
    /// integrity violation, or an operation the internal KMS never exposes.
    KmsOperationError(String),
    /// Custody fail-closed violation — the durability chain is incomplete
    /// (no root in mesh, or anchor not yet sealed). Mirrors the reference
    /// codified FLE_CUSTODY_UNSEALED.
    FleCustodyUnsealedError(String),
}

impl KmsMeshError {
    pub fn class_name(&self) -> &'static str {
        match self {
            KmsMeshError::WrappedBlobFormatError(_) => "WrappedBlobFormatError",
            KmsMeshError::KmsOperationError(_) => "KmsOperationError",
            KmsMeshError::FleCustodyUnsealedError(_) => "FleCustodyUnsealedError",
        }
    }
}

impl std::fmt::Display for KmsMeshError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KmsMeshError::WrappedBlobFormatError(m)
            | KmsMeshError::KmsOperationError(m)
            | KmsMeshError::FleCustodyUnsealedError(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for KmsMeshError {}

fn blob_format_error(message: &str) -> KmsMeshError {
    KmsMeshError::WrappedBlobFormatError(message.to_string())
}

fn kms_operation_error(message: String) -> KmsMeshError {
    KmsMeshError::KmsOperationError(message)
}

// ── wrapped blob grammar (pure data — the frozen shape) ────────────────────

fn blob_re() -> &'static Regex {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^wrapped:v1:(\d+):([A-Za-z0-9_-]+=*)$").expect("static regex"))
}

/// Parse a wrapped blob into (generation, payload).
pub fn parse_wrapped_blob(value: &str) -> Result<(i64, String), KmsMeshError> {
    let caps = blob_re()
        .captures(value)
        .ok_or_else(|| blob_format_error("not a v1 wrapped blob"))?;
    let generation: i64 = caps[1]
        .parse()
        .map_err(|_| blob_format_error("generation unreadable"))?;
    if generation < 1 {
        return Err(blob_format_error("generation must be a positive integer"));
    }
    Ok((generation, caps[2].to_string()))
}

pub fn build_wrapped_blob(generation: i64, payload: &str) -> Result<String, KmsMeshError> {
    if generation < 1 {
        return Err(blob_format_error("generation must be a positive integer"));
    }
    Ok(format!(
        "wrapped:{WRAPPED_BLOB_VERSION}:{generation}:{payload}"
    ))
}

fn b64url_encode(raw: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(raw)
}

fn b64url_decode(text: &str) -> Result<Vec<u8>, KmsMeshError> {
    let padded = format!("{}{}", text, "=".repeat((4 - text.len() % 4) % 4));
    URL_SAFE
        .decode(padded)
        .map_err(|_| blob_format_error("payload is not valid base64url"))
}

// ── mesh rendezvous payload codec (ext-json canonical + legacy tolerance) ──

/// Encode the authoritative window — writer side (KMS). Every generation
/// in-window travels; root material is base64-STANDARD (never base64url —
/// the two alphabets live in the same payload family and drift is corrupt).
pub fn encode_mesh_window(entries: &[(i64, Vec<u8>)]) -> Result<String, KmsMeshError> {
    if entries.is_empty() {
        return Err(kms_operation_error(
            "mesh window encode refused: an empty window is never a valid rendezvous".to_string(),
        ));
    }
    let mut roots: Vec<(String, Value)> = Vec::new();
    let mut current: i64 = 0;
    for (generation, material) in entries {
        if material.len() != ROOT_BYTES {
            return Err(kms_operation_error(format!(
                "mesh window encode refused: generation {generation} material is not 32 bytes"
            )));
        }
        roots.push((
            generation.to_string(),
            Value::string(B64_STD.encode(material)),
        ));
        if *generation > current {
            current = *generation;
        }
    }
    Ok(ext_json_stringify(
        &Value::object(vec![
            ("current_generation".to_string(), Value::bigint(current)),
            ("roots".to_string(), Value::object(roots)),
        ]),
        None,
    ))
}

fn normalize_generation(value: i64) -> Result<i64, KmsMeshError> {
    if value < 1 {
        return Err(kms_operation_error(
            "mesh rendezvous corrupt: generation is not a positive integer".to_string(),
        ));
    }
    Ok(value)
}

fn decode_root(b64: Option<&str>) -> Result<Vec<u8>, KmsMeshError> {
    let root = B64_STD.decode(b64.unwrap_or("")).unwrap_or_default();
    if root.len() != ROOT_BYTES {
        return Err(kms_operation_error(
            "mesh rendezvous corrupt: root material is not 32 bytes".to_string(),
        ));
    }
    Ok(root)
}

/// Decode the rendezvous into the window map — reader side. Tolerant of the
/// legacy single-generation shape; strict on corruption (a corrupt
/// rendezvous is a fail-closed boot, never a guess).
pub fn decode_mesh_window(raw: &str) -> Result<Vec<(i64, Vec<u8>)>, KmsMeshError> {
    let parsed = ext_json_parse(raw).map_err(|e| {
        kms_operation_error(format!(
            "mesh rendezvous corrupt: unparseable ext-json — {e}"
        ))
    })?;
    let obj = parsed.as_object();
    if let Some(tree) = obj {
        if let Some(Value::Object(roots)) = tree.get("roots") {
            let mut window: Vec<(i64, Vec<u8>)> = Vec::new();
            for (generation_key, b64) in roots.iter() {
                let generation = normalize_generation(generation_key.parse::<i64>().unwrap_or(0))?;
                window.push((generation, decode_root(b64.as_str())?));
            }
            if window.is_empty() {
                return Err(kms_operation_error(
                    "mesh rendezvous corrupt: canonical shape carries an empty window".to_string(),
                ));
            }
            return Ok(window);
        }
        // legacy single-generation shape — decodes as a one-entry window.
        let legacy_root = tree.get("root_material_b64").and_then(|v| v.as_str());
        let legacy_gen = tree.get("generation");
        if let (Some(root_b64), Some(gen_value)) = (legacy_root, legacy_gen) {
            let gen_num = match gen_value {
                Value::Number(n) => *n as i64,
                Value::BigInt(b) => b.to_string().parse::<i64>().unwrap_or(0),
                _ => 0,
            };
            return Ok(vec![(
                normalize_generation(gen_num)?,
                decode_root(Some(root_b64))?,
            )]);
        }
    }
    Err(kms_operation_error(
        "mesh rendezvous corrupt: neither canonical nor legacy shape recognized".to_string(),
    ))
}

// ── the RAM-resident fleet mesh view ────────────────────────────────────────

/// Pure state holder — the truthful local view of the fleet mesh. Sync
/// accessors by design: steady-state wrap/unwrap is a local memory
/// operation, never a network round-trip.
#[derive(Debug, Default)]
pub struct MeshRootStore {
    roots: std::collections::BTreeMap<i64, Vec<u8>>,
    sealed: bool,
}

impl MeshRootStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn current_generation(&self) -> Option<i64> {
        self.roots.keys().next_back().copied()
    }

    pub fn root_for(&self, generation: i64) -> Option<&[u8]> {
        self.roots.get(&generation).map(|v| v.as_slice())
    }

    pub fn anchor_sealed(&self) -> bool {
        self.sealed
    }

    /// Adopt root material — monotonic-additive; older generations stay
    /// in-window for unwraps of historical ciphertext.
    pub fn adopt_root(&mut self, generation: i64, root_material: &[u8]) {
        self.roots.insert(generation, root_material.to_vec());
    }

    /// Flips exactly once per generation lifecycle — never back: unsealing
    /// would mean the durability chain broke, a platform-fatal operator
    /// procedure, not a runtime state.
    pub fn mark_anchor_sealed(&mut self) {
        self.sealed = true;
    }

    pub fn window_generations(&self) -> Vec<i64> {
        self.roots.keys().copied().collect()
    }

    /// Authoritative window replacement (D9.13): the rendezvous payload IS
    /// the truth — generations absent from it are retired and die from RAM.
    /// Safe because retirement only happens when zero stale-generation live
    /// rows exist fleet-wide.
    pub fn replace_window(&mut self, entries: &[(i64, Vec<u8>)]) {
        self.roots = entries.iter().map(|(g, m)| (*g, m.clone())).collect();
    }
}

// ── the custody provider ────────────────────────────────────────────────────

/// The Primebrick internal KMS custody provider — rust mirror. Never knows
/// HOW the mesh store is backed — Redis/RAM mesh in production, in-memory
/// doubles in tests. It only knows the contract.
pub struct InternalKmsProvider<'a> {
    mesh: &'a MeshRootStore,
}

impl<'a> InternalKmsProvider<'a> {
    pub fn new(mesh: &'a MeshRootStore) -> Self {
        Self { mesh }
    }

    /// The fail-closed WRITE gate — ciphertext birth requires the complete
    /// durability chain (root in mesh AND anchor sealed).
    fn require_sealed_root(&self) -> Result<(i64, &[u8]), KmsMeshError> {
        let (generation, root) = self.require_root()?;
        if !self.mesh.anchor_sealed() {
            return Err(KmsMeshError::FleCustodyUnsealedError(
                "FLE custody unsealed: the anchor ceremony has not committed — writing ciphertext now would violate the key-durability law (keys die exactly when data dies)".to_string(),
            ));
        }
        Ok((generation, root))
    }

    /// Root presence only — the physical precondition of ANY custody op.
    fn require_root(&self) -> Result<(i64, &[u8]), KmsMeshError> {
        let generation = self.mesh.current_generation();
        let root = generation.and_then(|g| self.mesh.root_for(g));
        match (generation, root) {
            (Some(g), Some(r)) => Ok((g, r)),
            _ => Err(KmsMeshError::FleCustodyUnsealedError(
                "FLE custody unavailable: no root key present in the memory-mesh — the platform is pre-genesis or the mesh lost coherence".to_string(),
            )),
        }
    }

    /// Wrap key material under the CURRENT generation root — fail-closed on
    /// the anchor seal (writes only, ratified asymmetry).
    pub fn wrap(&self, plaintext_key: &[u8]) -> Result<String, KmsMeshError> {
        let (generation, root) = self.require_sealed_root()?;
        let iv = random_bytes(IV_BYTES);
        let cipher = Aes256Gcm::new_from_slice(root).expect("root is 32 bytes by mesh contract");
        let iv12: [u8; IV_BYTES] = iv.try_into().expect("iv is 12 bytes by construction");
        let nonce = Nonce::<U12>::from(iv12);
        // NO AAD — the reference binds nothing here (key separation IS the binding).
        let ct_tag = cipher
            .encrypt(&nonce, plaintext_key)
            .expect("AES-GCM encryption of in-memory plaintext is infallible");
        let mut assembled = iv12.to_vec();
        assembled.extend_from_slice(&ct_tag);
        build_wrapped_blob(generation, &b64url_encode(&assembled))
    }

    /// Open a wrapped blob — gated on ROOT PRESENCE ONLY, never on the
    /// anchor seal (ratified F11.3 asymmetry: the fail-closed block is the
    /// write path; reading existing ciphertext with live keys violates no
    /// durability law). Any in-window generation opens.
    pub fn unwrap(&self, wrapped_key: &str) -> Result<Vec<u8>, KmsMeshError> {
        self.require_root()?;
        let (generation, payload) = parse_wrapped_blob(wrapped_key)?;
        let root = self.mesh.root_for(generation).ok_or_else(|| {
            kms_operation_error(format!(
                "root generation {generation} is not in the mesh window — retired or never existed; the blob is unopenable by design"
            ))
        })?;
        let raw = b64url_decode(&payload)?;
        if raw.len() < IV_BYTES + TAG_BYTES {
            return Err(blob_format_error("payload too short to be authentic"));
        }
        let iv: [u8; IV_BYTES] = raw[..IV_BYTES].try_into().expect("slice length checked");
        let ct_tag = &raw[IV_BYTES..];
        let cipher = Aes256Gcm::new_from_slice(root).expect("root is 32 bytes by mesh contract");
        let nonce = Nonce::<U12>::from(iv);
        cipher.decrypt(&nonce, ct_tag).map_err(|_| {
            kms_operation_error(
                "wrapped blob integrity violation — tampered or foreign".to_string(),
            )
        })
    }

    /// Rotation is NEVER a direct call — it is a human ceremony by ratified
    /// arithmetic (the anchor rewrap requires the passphrase, which the
    /// system never knows).
    pub fn rotate_key(&self) -> Result<(), KmsMeshError> {
        Err(kms_operation_error(
            "rotateKey is not a direct operation of the internal KMS — root rotation is a human ceremony (piece 10 ratified): use the ceremony surface".to_string(),
        ))
    }
}

// ── the per-record DEK custody port ───────────────────────────────────────────

fn identifier_re() -> &'static Regex {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-z_][a-z0-9_]*$").expect("static regex"))
}

/// Consumer-side implementation of the dal FieldKeyCustody port — rust
/// mirror of dek-custody.ts. The per-record DEK is born lazy at the first
/// secured write: 32 bytes of entropy, wrapped with the mesh-resident root,
/// stored in `<schema>.crypto_keys` — the plaintext DEK never persists
/// anywhere. Resolution is get-or-create within the caller's transaction;
/// concurrent first-writes race on the PRIMARY KEY: the loser re-reads the
/// winner's wrapped DEK — one key per subject, always.
///
/// Rust-placement note (RS-W53 ledger): the reference channel is a
/// driver-native closure because one custody implementation must ride
/// multiple driver contexts; rust carries one driver and tokio-postgres
/// `GenericClient` already abstracts connection contexts natively (Client
/// AND Transaction) — the seam purpose is preserved by the language, the
/// closure indirection is not re-materialized.
pub struct MeshDekCustody<'a> {
    provider: InternalKmsProvider<'a>,
}

impl<'a> MeshDekCustody<'a> {
    pub fn new(mesh: &'a MeshRootStore) -> Self {
        Self {
            provider: InternalKmsProvider::new(mesh),
        }
    }
}

impl FieldKeyCustody for MeshDekCustody<'_> {
    /// Get-or-create the subject's DEK through the caller's connection —
    /// the same client the in-flight write uses, so key row + base row +
    /// ext row commit atomically.
    fn resolve_dek<'c>(
        &'c self,
        conn: &'c tokio_postgres::Client,
        schema: &'c str,
        subject: &'c str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<u8>, DalError>> + Send + 'c>>
    {
        Box::pin(async move {
            if !identifier_re().is_match(schema) {
                return Err(DalError {
                    detail: None,
                    js_name: None,
                    code: None,
                    message: format!("invalid schema identifier: {schema}"),
                });
            }
            let table = format!("\"{schema}\".crypto_keys");
            let found = conn
            .query(
                &format!("SELECT subject_id, wrapped_dek, destroyed_at FROM {table} WHERE subject_id = $1"),
                &[&subject],
            )
            .await
            .map_err(|e| DalError {
                detail: None,
                js_name: None,
                code: None,
                message: format!("crypto key read for subject {subject} failed: {e}"),
            })?;
            if let Some(existing) = found.first() {
                let destroyed_at: Option<primebrick_core::OffsetDateTime> = existing.get(2);
                let wrapped: Option<String> = existing.get(1);
                if destroyed_at.is_some() {
                    return Err(fle_key_destroyed_error(format!(
                        "crypto key for subject {subject} was destroyed — the data is erased by construction and custody never resurrects it"
                    )));
                }
                if let Some(wrapped_text) = wrapped {
                    return self.provider.unwrap(&wrapped_text).map_err(|e| DalError {
                        detail: None,
                        js_name: Some(e.class_name()),
                        code: None,
                        message: e.to_string(),
                    });
                }
            }

            // Absent (or null-wrapped legacy row): mint fresh custody — 32B
            // entropy, mesh-root wrapped, inserted race-safe. The loser's
            // re-read observes the winner's row: exactly one DEK per subject,
            // fleet-wide.
            let dek = random_bytes(DEK_BYTES);
            let wrapped = self.provider.wrap(&dek).map_err(|e| DalError {
                detail: None,
                js_name: Some(e.class_name()),
                code: None,
                message: e.to_string(),
            })?;
            conn.execute(
            &format!(
                "INSERT INTO {table} (subject_id, wrapped_dek) VALUES ($1, $2) ON CONFLICT (subject_id) DO NOTHING"
            ),
            &[&subject, &wrapped],
        )
        .await
        .map_err(|e| DalError {
            detail: None,
            js_name: None,
            code: None,
            message: format!("crypto key insert for subject {subject} failed: {e}"),
        })?;
            let winner = conn
            .query(
                &format!("SELECT subject_id, wrapped_dek, destroyed_at FROM {table} WHERE subject_id = $1"),
                &[&subject],
            )
            .await
            .map_err(|e| DalError {
                detail: None,
                js_name: None,
                code: None,
                message: format!("crypto key re-read for subject {subject} failed: {e}"),
            })?;
            if let Some(winner_row) = winner.first() {
                let winner_wrapped: Option<String> = winner_row.get(1);
                if let Some(winner_text) = winner_wrapped {
                    return self.provider.unwrap(&winner_text).map_err(|e| DalError {
                        detail: None,
                        js_name: Some(e.class_name()),
                        code: None,
                        message: e.to_string(),
                    });
                }
            }
            Err(DalError {
                detail: None,
                js_name: None,
                code: None,
                message: format!(
                    "crypto key resolution for subject {subject} failed after insert — inconsistent custody state"
                ),
            })
        })
    }
}
