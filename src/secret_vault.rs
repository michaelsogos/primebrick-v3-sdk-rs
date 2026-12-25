//! SecretVaultReader — rust port of the read-only vault access
//! (`primebrick-v3-sdk/src/secrets/secret-vault.ts`, reader half).
//!
//! Direct-DAL read-only access for services. The output shape matches
//! MessageKeyMaterial, so feeding the MessageKeyProvider is a one-liner.
//! Key material NEVER transits on NATS. The writer engine (rotation with
//! advisory lock) is a separate surface — the conformance contract of this
//! wave exercises the reader only, and the boundary is honest: no writer
//! machinery is ported ahead of its measurement.

/// Schema names cannot be query parameters in SQL — they are interpolated,
/// so the identifier is validated by construction at component setup.
/// Byte-exact error of the reference.
pub fn assert_valid_schema(schema: &str) -> Result<(), String> {
    let valid = {
        let mut chars = schema.chars();
        match chars.next() {
            Some(c) if c.is_ascii_lowercase() || c == '_' => {
                chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
            }
            _ => false,
        }
    };
    if !valid {
        return Err(format!(
            "SECRET_VAULT_SCHEMA_INVALID: \"{schema}\" is not a safe SQL identifier"
        ));
    }
    Ok(())
}

/// A vault ref — "global" for fleet-wide secrets, or a service/module scope.
pub struct VaultSecretRef {
    pub scope: String,
    pub name: String,
}

/// The fabric message-key material — rotating parte_B of the split key.
pub fn message_key_material_ref() -> VaultSecretRef {
    VaultSecretRef {
        scope: "global".to_string(),
        name: "service_message_key_material".to_string(),
    }
}

/// Reader output — shaped exactly like MessageKeyMaterial so the boot wiring
/// is `MessageKeyProvider::new(reader closure)` with zero adaptation.
pub struct VaultGenerations {
    pub generation: i64,
    /// generation number rendered as string → material. Insertion follows
    /// row order (DESC) — consumers never depend on iteration order, and the
    /// wire normalization of integer-like keys is the harness's business.
    pub generations: Vec<(String, String)>,
}

/// One row of a generational query — the structural row shape the reader
/// consumes. The port mirrors the reference's structural SqlPoolPort:
/// satisfied by any queryable pool without a hard driver dependency.
pub struct VaultGenerationRow {
    pub generation: i64,
    pub material: String,
}

/// Structural SQL port — static dispatch, same shape as the reference
/// contract (precedent: ConfigRepositoryPort in config_loader.rs). The
/// implementation is supplied by the owning DAL wiring or the test adapter;
/// sdk-rs never depends on a concrete driver.
pub trait SqlVaultPoolPort {
    /// Run the generations read for `(scope, name)` against the vault table
    /// in `schema` — rows ordered by generation DESC. The query text is
    /// fixed by the reader; the port owns the parameter binding.
    fn query_generations(
        &self,
        qualified_table: &str,
        scope: &str,
        name: &str,
    ) -> impl std::future::Future<Output = Result<Vec<VaultGenerationRow>, String>> + Send;
}

/// Read-only access to the vault generations of a ref. No policy knowledge
/// required: rows older than the retention window no longer exist, so
/// everything present belongs to the live key window.
pub struct SecretVaultReader<P: SqlVaultPoolPort> {
    pool: P,
    qualified_table: String,
}

impl<P: SqlVaultPoolPort> SecretVaultReader<P> {
    pub fn new(pool: P, schema: &str) -> Result<Self, String> {
        assert_valid_schema(schema)?;
        Ok(Self {
            pool,
            qualified_table: format!("{schema}.secret_vault_generations"),
        })
    }

    /// null (None) when the ref has no material yet — pre-boot or after a
    /// wipe; the owning writer self-heals it, consumers stay unavailable
    /// and retry.
    pub async fn read_generations(
        &self,
        reference: &VaultSecretRef,
    ) -> Result<Option<VaultGenerations>, String> {
        let rows = self
            .pool
            .query_generations(&self.qualified_table, &reference.scope, &reference.name)
            .await?;
        if rows.is_empty() {
            return Ok(None);
        }
        let generation = rows[0].generation;
        let generations = rows
            .iter()
            .map(|r| (r.generation.to_string(), r.material.clone()))
            .collect();
        Ok(Some(VaultGenerations {
            generation,
            generations,
        }))
    }
}
