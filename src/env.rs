//! Closed-set DB env contract + service env validation — byte-port of
//! `primebrick-v3-sdk/src/env/db-env.ts` and `env-validator.ts` (RS-W30).
//!
//! The contract (hard crash at boot on any violation):
//! - the service `.env` file may contain ONLY `DATABASE_URL` — extra keys
//!   are a boot error;
//! - `DATABASE_URL` — required, non-empty, a `postgres://`/`postgresql://`
//!   URL with a non-empty host or a PG keyword connection string
//!   (`host=… dbname=…`);
//! - the `DATABASE_*`/`DB_*` process-env prefix family is reserved: anything
//!   there that isn't `DATABASE_URL` is a boot violation (`DATABASE_SCHEMA`
//!   is deliberately NOT an env var — the owned schema list is service
//!   identity declared as a code constant and cannot be mutated from
//!   outside the artifact).
//!
//! Error strings are wire-contract byte-exact with the reference — the
//! conformance golden pins them including the U+2014 em-dash and the
//! U+2026 ellipsis.

use std::path::Path;

/// Validated DB env resolution — `{ url }` in the reference.
pub struct DbEnv {
    pub url: String,
}

const SCHEMA_REGEX_SOURCE: &str = "/^[a-z][a-z0-9_]*$/";

fn valid_schema_name(s: &str) -> bool {
    // ^[a-z][a-z0-9_]*$ — hand-rolled: trivially exact, zero regex overhead.
    let mut chars = s.chars();
    match chars.next() {
        Some(c) if c.is_ascii_lowercase() => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// Validate a code-declared owned-schema list (the `schemas` option on
/// createMicroservice). Each entry must be a valid PG identifier; the list
/// must be non-empty and is returned deduped preserving first-occurrence
/// order ([0] = primary/owned schema) — the `[...new Set(list)]` semantics.
pub fn assert_valid_schema_list(list: &[String]) -> Result<Vec<String>, String> {
    if list.is_empty() {
        return Err(
            "schemas must be a non-empty list (first = the service's primary/owned schema)"
                .to_string(),
        );
    }
    let bad: Vec<&String> = list.iter().filter(|s| !valid_schema_name(s)).collect();
    if !bad.is_empty() {
        let joined = bad
            .iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        return Err(format!(
            "schemas invalid name(s) [{joined}] — must match {SCHEMA_REGEX_SOURCE}"
        ));
    }
    let mut out: Vec<String> = Vec::new();
    for s in list {
        if !out.contains(s) {
            out.push(s.clone());
        }
    }
    Ok(out)
}

fn assert_valid_conn_string(url: &str) -> Result<(), String> {
    if regex::Regex::new(r"^postgres(ql)?://")
        .expect("scheme re")
        .is_match(url)
    {
        // JS `new URL(url)` + hostname non-empty — the golden exercises only
        // the happy path and the regex gate; the reference's runtime-specific
        // parse-error strings are not contract. The faithful portable core:
        // authority ends at the first of / ? # — userinfo (up to the last @)
        // is stripped — the host is what remains before the port separator
        // (or inside brackets for v6) and must be non-empty.
        let after_scheme = url.split_once("://").map(|(_, rest)| rest).unwrap_or("");
        let authority_end = after_scheme
            .find(|c| ['/', '?', '#'].contains(&c))
            .unwrap_or(after_scheme.len());
        let authority = &after_scheme[..authority_end];
        let hostport = authority
            .rsplit_once('@')
            .map(|(_, hp)| hp)
            .unwrap_or(authority);
        let host = if hostport.starts_with('[') {
            hostport.split_once(']').map(|(h, _)| &h[1..]).unwrap_or("")
        } else {
            hostport.split(':').next().unwrap_or("")
        };
        if host.is_empty() {
            return Err("DATABASE_URL is not a valid postgres URL: no host".to_string());
        }
        return Ok(());
    }
    // PG keyword connection string: `\bhost\s*=` AND `\bdbname\s*=`.
    let host_re = regex::Regex::new(r"\bhost\s*=").expect("host re");
    let dbname_re = regex::Regex::new(r"\bdbname\s*=").expect("dbname re");
    if host_re.is_match(url) && dbname_re.is_match(url) {
        return Ok(());
    }
    Err("DATABASE_URL is neither a postgres:// URL nor a PG keyword conn string (needs host=… dbname=…)".to_string())
}

fn assert_env_file_closed_set(cwd: &Path, errors: &mut Vec<String>) {
    let env_file = cwd.join(".env");
    let Ok(content) = std::fs::read_to_string(&env_file) else {
        return; // absent or unreadable — the reference treats absent as pass
    };
    let key_re =
        regex::Regex::new(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=").expect("env line re");
    for line in content.split('\n') {
        if let Some(m) = key_re.captures(line) {
            let key = &m[1];
            if key != "DATABASE_URL" {
                errors.push(format!(
                    ".env contains '{key}' — only DATABASE_URL is allowed"
                ));
            }
        }
    }
}

/// Validate the DB env contract against the process environment and the
/// `.env` file under `cwd`, returning the resolved `{ url }` — or the full
/// aggregated violation list. Services MUST crash on Err: the boot env is
/// closed-set by doctrine, never defaulted.
pub fn assert_db_env(cwd: &Path) -> Result<DbEnv, String> {
    let mut errors: Vec<String> = Vec::new();

    assert_env_file_closed_set(cwd, &mut errors);

    let raw_url = std::env::var("DATABASE_URL").ok();
    let trimmed = raw_url.as_deref().map(str::trim).unwrap_or("");
    if trimmed.is_empty() {
        errors.push("DATABASE_URL is required and must be non-empty".to_string());
    } else if let Err(e) = assert_valid_conn_string(trimmed) {
        errors.push(e);
    }

    // Reserved-namespace scan. The reference iterates process.env insertion
    // order; the golden never carries two reserved violations in one case, so
    // the sorted order here is the deterministic shape of the same contract.
    let mut reserved: Vec<String> = std::env::vars()
        .map(|(k, _)| k)
        .filter(|k| (k.starts_with("DATABASE_") || k.starts_with("DB_")) && k != "DATABASE_URL")
        .collect();
    reserved.sort();
    for key in reserved {
        errors.push(format!(
            "env '{key}' is in the reserved DATABASE_*/DB_* namespace but is not an allowed key"
        ));
    }

    if !errors.is_empty() {
        return Err(format!(
            "DB env contract violated — fix and restart:\n  - {}",
            errors.join("\n  - ")
        ));
    }
    Ok(DbEnv {
        url: trimmed.to_string(),
    })
}

/// One entry of the service env schema — ordered declaration, mirroring the
/// reference's object-entry insertion order.
pub struct EnvSpec {
    pub key: &'static str,
    pub required: bool,
    pub default: Option<&'static str>,
    pub description: Option<&'static str>,
}

/// The non-throwing validation shape of the reference `validateEnv`.
pub struct EnvValidation {
    pub valid: bool,
    pub errors: Vec<String>,
    pub env: Vec<(String, Option<String>)>,
}

/// Validate env vars against the schema, collecting every violation —
/// the resolved values are in schema order; `None` values are the
/// reference's `undefined` — the JSON wire shape drops them exactly like
/// JSON.stringify does.
pub fn validate_env(schema: &[EnvSpec]) -> EnvValidation {
    let mut errors: Vec<String> = Vec::new();
    let mut env: Vec<(String, Option<String>)> = Vec::new();
    for spec in schema {
        let value = std::env::var(spec.key)
            .ok()
            .or(spec.default.map(str::to_string));
        if spec.required && (value.is_none() || value.as_deref() == Some("")) {
            let suffix = spec
                .description
                .map(|d| format!(" ({d})"))
                .unwrap_or_default();
            errors.push(format!("{} is required{suffix}", spec.key));
        }
        env.push((spec.key.to_string(), value));
    }
    EnvValidation {
        valid: errors.is_empty(),
        errors,
        env,
    }
}

/// Validate env vars and throw if any required ones are missing — the
/// reference `requireEnv`: boot code calls this, never validate_env, so a
/// missing variable can never be half-consumed.
pub fn require_env(schema: &[EnvSpec]) -> Result<Vec<(String, Option<String>)>, String> {
    let result = validate_env(schema);
    if !result.valid {
        return Err(format!(
            "Environment validation failed:\n  - {}",
            result.errors.join("\n  - ")
        ));
    }
    Ok(result.env)
}
