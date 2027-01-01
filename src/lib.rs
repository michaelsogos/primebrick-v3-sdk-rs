//! microservice shell of the Primebrick fabric — boot, HTTP, NATS, config, lifecycle
//!
//! Baseline scaffold RS-W00 — domain lands surface-per-surface against the
//! conformance harness, never before its spec exists.

pub mod api_key;
pub mod auth_gateway;
pub mod avalon_file_client;
pub mod brick_enrollment;
pub mod brick_runtime_identity;
pub mod cache;
pub mod config_loader;
pub mod config_plane;
pub mod create_microservice;
pub mod dal_error_mapper;
pub mod entity_export;
pub mod entity_field_validator;
pub mod entity_router;
pub mod env;
pub mod export;
pub mod graceful_shutdown;
pub mod http_server;
pub mod http_signing;
pub mod inspect_format;
pub mod instance_identity;
pub mod internal_client;
pub mod kms_mesh;
pub mod logger;
pub mod message_key_provider;
pub mod mfa_step_up;
pub mod nats_events;
pub mod nav_derivation;
pub mod nonce_cache;
pub mod openapi;
pub mod rbac;
pub mod rpc_router;
pub mod secret_vault;
pub mod service_registrar;
pub mod service_routes;
pub mod session_context;
pub mod shared_config;
pub mod sse_writer;
pub mod telemetry;
pub mod traffic;

#[cfg(test)]
mod tests {
    #[test]
    fn baseline_scaffold_compiles() {
        // non-vacuous baseline: the crate exists, compiles and links a test binary.
        assert!(!env!("CARGO_PKG_NAME").is_empty());
    }
}
