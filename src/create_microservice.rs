//! create_microservice — rust port of the boot orchestrator
//! (`primebrick-v3-sdk/src/microservice/create-microservice.ts`),
//! measured-contract scope of the boot-orchestration golden surface:
//! the causal boot ordering, config/auth/vault/NATS wiring, migration
//! degraded gate with heartbeat-driven auto-remediation, deferred memoized
//! on_ready, factory-brand route enforcement, registration and graceful
//! shutdown. Docs-pack emission, telemetry pipelines, redis cache and mesh
//! wiring are TS build-time/deployment concerns outside the measured surface
//! — same scope boundary as the python port precedent.

use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use primebrick_core::{OrderedObject, Value};

use crate::config_loader::{ConfigLoader, ConfigRepositoryPort};
use crate::graceful_shutdown::GracefulShutdown;
use crate::http_server::{HealthCheck, RouteHandler, ServerConfig, create_http_server};
use crate::message_key_provider::{MessageKeyMaterial, MessageKeyProvider};
use crate::nats_events::MESSAGE_KEY_PART_A;
use crate::secret_vault::{SecretVaultReader, SqlVaultPoolPort, message_key_material_ref};
use crate::service_registrar::ServiceRegistrar;

type BoxedUnitFn =
    Arc<dyn Fn() -> Pin<Box<dyn std::future::Future<Output = ()> + Send>> + Send + Sync>;

/// Result-carrying unit future — the auth-load / migration port shape.
type BoxedResultUnitFn = Arc<
    dyn Fn() -> Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send>> + Send + Sync,
>;
/// Bool-yielding future — the health ping port shape.
type BoxedBoolFn =
    Arc<dyn Fn() -> Pin<Box<dyn std::future::Future<Output = bool> + Send>> + Send + Sync>;

/// Migration engine port — the measured surface of the reference engine:
/// run + retry-failed. The scripted fixture implements it with mutable
/// scenario state; the real engine arrives with its own wave.
pub trait MigrationEnginePort: Send + Sync {
    fn run_migrations(
        &self,
    ) -> impl std::future::Future<Output = Result<MigrationRunOutcome, String>> + Send;
    fn retry_failed_patches(
        &self,
        schema: &str,
        actor: &str,
    ) -> impl std::future::Future<Output = Result<i64, String>> + Send;
}

/// The migration run outcome projected to the measured contract: degraded
/// flag plus the first failure's error text (carried on the heartbeat
/// health channel).
pub struct MigrationRunOutcome {
    pub degraded: bool,
    pub first_error: Option<String>,
}

/// Shared migration state — read live by the degraded gate per request and
/// by the heartbeat health composition; written by the boot step and by
/// every recovery attempt.
pub struct MigrationState {
    pub degraded: AtomicBool,
    pub last_error: Mutex<Option<String>>,
}

impl MigrationState {
    fn new() -> Self {
        Self {
            degraded: AtomicBool::new(false),
            last_error: Mutex::new(None),
        }
    }
}

/// The route surface the service declares — in rust the factory brand is a
/// construction flag (honest mirror of the TS duck-typed marker property):
/// factory-produced routers carry `true` by construction; the conformance
/// fixture sets `false` deliberately to measure the rejection.
pub struct BootRouteSurface {
    pub handler: RouteHandler,
    /// entity names riding the factory brand (the reference reads
    /// entityDecls off the handler object) — feed entity/event auto-declare.
    pub entity_names: Vec<String>,
    pub factory_branded: bool,
    /// wire-shaped entity decl projections for nav derivation — pure data
    /// (entity_name, service.table_name, meta.navigation) projected from the
    /// SAME declarations that serve the routes; never a second inventory.
    pub nav_decls: Vec<Value>,
}

/// Byte-exact construction rejection of the reference composeRouteHandlers.
pub const UNBRANDED_ROUTE_ERROR: &str = "composeRouteHandlers: every handler must be produced by an approved factory (makeRpcRouter / makeOpenApiHandler / composeRouteHandlers). Arbitrary route functions are rejected — migrate the route to an RpcRoute declaration.";

/// The degraded 503 problem+json — byte-exact reference body.
fn degraded_problem(service_name: &str) -> String {
    let body = OrderedObject::from_iter([
        (
            "type".to_string(),
            Value::string("https://primebrick.io/errors/db_migration_failed"),
        ),
        ("title".to_string(), Value::string("Service Unavailable")),
        ("status".to_string(), Value::bigint(503)),
        (
            "detail".to_string(),
            Value::string(format!(
                "service '{service_name}' is degraded — a database migration failed; an admin can remediate via /api/v1/system/db-migration"
            )),
        ),
        (
            "internal_code".to_string(),
            Value::string("DB_MIGRATION_FAILED"),
        ),
    ]);
    primebrick_core::ext_json_stringify(&Value::Object(body), None)
}

pub struct MicroserviceOptions<P, E, C>
where
    P: SqlVaultPoolPort,
    E: MigrationEnginePort,
    C: ConfigRepositoryPort,
{
    pub service_name: String,
    pub service_display_name: String,
    pub service_description: String,
    pub icon: String,
    pub icon_type: String,
    pub schemas: Vec<String>,
    pub part_of: String,
    /// Deployment truth — passed explicitly. The reference resolves it by
    /// walking package.json (a TS-artifact shape); the contract measures
    /// the value, not the walk.
    pub service_version: String,
    pub init_dal: Box<dyn Fn() + Send + Sync>,
    pub dal_close: BoxedUnitFn,
    pub vault_pool: P,
    pub config_repo: C,
    /// The auth config load invocation — the orchestrator owns the ordering,
    /// the port owns the machinery (the fixture marks `auth:load` inside).
    pub auth_load: BoxedResultUnitFn,
    pub health_ping: BoxedBoolFn,
    pub route_surface: BootRouteSurface,
    pub endpoints: Vec<(String, String)>,
    /// the authored module nav declaration (route_prefixes/access/cosmetic
    /// leaves) — Null when the module exposes no launcher surface. Entity
    /// leaves are DERIVED onto it at registration, never hand-written.
    pub nav: Value,
    pub internal_provenance: String,
    pub migration_engine: Option<E>,
    pub on_ready: Option<BoxedUnitFn>,
}

/// The boot context — mirrors the reference return shape in measured scope:
/// shutdown is the surface the graceful-shutdown case drives.
pub struct MicroserviceContext {
    pub shutdown: Arc<GracefulShutdown>,
    /// the boot key provider — exposed so the owning service publishes
    /// through the SAME window the hint subscription refreshes (reference:
    /// the process-global setMessageKeyProvider singleton).
    pub key_provider: Arc<MessageKeyProvider>,
}

pub async fn create_microservice<P, E, C>(
    options: MicroserviceOptions<P, E, C>,
) -> Result<MicroserviceContext, String>
where
    P: SqlVaultPoolPort + Send + Sync + 'static,
    E: MigrationEnginePort + 'static,
    C: ConfigRepositoryPort + Send + Sync + 'static,
{
    let service_name = options.service_name.clone();
    let schema0 = options
        .schemas
        .first()
        .cloned()
        .unwrap_or_else(|| service_name.clone());

    // 2. DAL init — first boot side effect (env preflight ran in the caller
    //    scope for this port: the fixture scripts env before spawning).
    (options.init_dal)();

    // 2.5 migration step — BEFORE any table read, exactly like the reference.
    let migration_state = Arc::new(MigrationState::new());
    let engine = options.migration_engine.map(Arc::new);
    if let Some(engine) = &engine {
        let outcome = engine.run_migrations().await?;
        migration_state
            .degraded
            .store(outcome.degraded, Ordering::SeqCst);
        if let Ok(mut guard) = migration_state.last_error.lock() {
            *guard = outcome.first_error.clone();
        }
    }

    // 2.6 vault reader + message-key provider — tolerant boot refresh, the
    //     reactive debounced self-heal closes gaps on first traffic.
    let vault_reader = Arc::new(SecretVaultReader::new(options.vault_pool, "system")?);
    let reader_for_closure = Arc::clone(&vault_reader);
    let key_reader = Box::new(
        move || -> Pin<Box<dyn std::future::Future<Output = Option<MessageKeyMaterial>> + Send>> {
            let reader = Arc::clone(&reader_for_closure);
            Box::pin(async move {
                let reference = message_key_material_ref();
                match reader.read_generations(&reference).await {
                    Ok(Some(gens)) => Some(MessageKeyMaterial {
                        generation: gens.generation,
                        generations: gens.generations,
                    }),
                    _ => None,
                }
            })
        },
    );
    let provider = MessageKeyProvider::new(
        key_reader,
        MESSAGE_KEY_PART_A,
        std::time::Duration::from_millis(500),
    );
    provider.refresh().await;
    // HTTP-signing key source (RS-W44): the reference wires the same vault
    // window into the wire-signing plane at boot — inbound verification and
    // outbound signing both draw from it. Measured missing before this wave.
    crate::http_signing::set_message_key_source(provider.clone());

    // Internal HTTP client identity (RS-H6 item 6 — the reference wires
    // configureInternalClient at boot exactly here): the User-Agent stamp is
    // observability identity, never consulted for trust — trust is the HMAC
    // proof-of-possession the signing chain applies per call. From this
    // point, internal_fetch and the avalon file client are live for the
    // brick author.
    {
        let ua_service = service_name.clone();
        let ua_version = options.service_version.clone();
        crate::internal_client::configure_internal_client(
            &service_name,
            std::sync::Arc::new(move || {
                vec![(
                    "user-agent".to_string(),
                    format!("primebrick-{ua_service}/{ua_version} ({ua_service}) Rust"),
                )]
            }),
        );
    }

    // 3. module configuration — the config table read rides the scripted port.
    let mut loader = ConfigLoader::new(options.config_repo);
    loader
        .load()
        .await
        .map_err(|e| format!("config load: {e}"))?;
    let nats_url = loader.require("nats_url")?;
    // Advertise truth composition (arch-dynamic-port-fabric — byte-exact port
    // of the reference create-microservice.ts): the registered base_url is
    // DEPLOYMENT truth, not service truth — two instances of the same service
    // share the config row yet MUST advertise distinct reachable addresses.
    //   (1) PRIMEBRICK_ADVERTISE_URL — orchestrator-injected deployment truth.
    //       Boot-construction env, same sanctioned class as DATABASE_URL: the
    //       container cannot learn its fabric-reachable name from inside, so
    //       whoever created the container declares it.
    //   (2) the shared config row `service_base_url` (legacy static shape —
    //       being migrated away per the dynamic-port doctrine).
    let base_url = match std::env::var("PRIMEBRICK_ADVERTISE_URL") {
        Ok(v) => v,
        Err(_) => loader.require("service_base_url")?,
    };
    let be_base_url = loader.require("be_base_url")?;
    let http_port: u16 = loader
        .require("http_port")?
        .parse()
        .map_err(|_| "http_port not a number".to_string())?;

    // 4. auth settings — ordering owned here, machinery in the port.
    (options.auth_load)().await?;

    // 6. NATS connect.
    let nc = async_nats::connect(&nats_url)
        .await
        .map_err(|e| format!("nats connect {nats_url}: {e}"))?;

    // 6a-bis. Brick certification (wave-4/RS-W77): if the artifact carries a
    //         signed brick-manifest.json, start the self-healing enrollment
    //         loop — the keypair is born in-process, enrollment runs in
    //         background and NEVER blocks boot; registration/heartbeat proofs
    //         appear at the tick after the certificate lands. Unsigned
    //         artifacts simply never certify — observe-mode by construction,
    //         never an error.
    let brick_manifest = crate::brick_runtime_identity::read_brick_manifest(
        &std::env::current_dir().unwrap_or_default(),
    );
    let enrollment_loop = brick_manifest.as_ref().map(|manifest| {
        crate::brick_runtime_identity::start_enrollment_loop(
            nc.clone(),
            manifest.clone(),
            service_name.clone(),
            crate::brick_runtime_identity::brick_state_dir(),
        )
    });
    if brick_manifest.is_none() {
        crate::logger::host_log(
            "info",
            "no brick-manifest.json in the artifact — the service runs uncertified (observe-mode)",
            None,
        );
    }

    // 6b. vault rotation hints — metadata-only broadcast on the dedicated
    //     subject; the correct consumer reaction is a direct-DAL re-read.
    {
        crate::service_registrar::wire_vault_rotation_hints(
            &nc,
            Arc::clone(&provider),
            enrollment_loop.clone(),
        )
        .await?;
        nc.flush().await.map_err(|e| format!("flush: {e}"))?;
    }

    // 7d. entity-events emission wiring — mirror of the reference boot step
    //     (create-microservice.py:201-212): stream ensure + emission port over
    //     the SAME boot key provider + the process-global singleton every
    //     service composition reads. Tolerant exactly like the reference: a
    //     wiring failure never fails the boot — writes stay eventless, loud in
    //     the log at first traffic.
    crate::nats_events::wire_entity_events(&nc, provider.clone(), &service_name).await;

    // 7e. shared config plane — the reference boot step (create-microservice.ts
    //     lines 801-870): boot fetch with race retry, live telemetry
    //     application, config.changed convergence subscription, adaptive
    //     reconcile. Tolerant by construction — never a boot failure.
    crate::config_plane::wire_config_plane(
        &nc,
        provider.clone(),
        &service_name,
        &options.service_version,
    )
    .await;

    // 10. route composition — the factory-brand invariant is enforced at
    //     construction for every boot, exactly like the reference
    //     composeRouteHandlers throw inside the docs-pack composition.
    if !options.route_surface.factory_branded {
        return Err(UNBRANDED_ROUTE_ERROR.to_string());
    }
    let inner_handler = options.route_surface.handler.clone();

    // 11. degraded gate — domain traffic walled to 503 problem+json while the
    //     migration state is degraded; the remediation surface prefix exempt.
    let gated_handler: RouteHandler = {
        let migration_state = Arc::clone(&migration_state);
        let service_name = service_name.clone();
        Arc::new(move |req, res| {
            let inner = inner_handler.clone();
            let migration_state = Arc::clone(&migration_state);
            let service_name = service_name.clone();
            Box::pin(async move {
                let degraded = migration_state.degraded.load(Ordering::SeqCst);
                let is_remediation = req.path.starts_with("/api/v1/system/db-migration");
                if degraded && !is_remediation {
                    let mut res = res;
                    res.write_head(503, &[("content-type", "application/problem+json")]);
                    res.end(degraded_problem(&service_name).as_bytes());
                    return Ok((res, true));
                }
                inner(req, res).await
            })
        })
    };

    // 12. HTTP listen — before registration, exactly like the reference.
    let ping_for_health = Arc::clone(&options.health_ping);
    let nc_for_health = nc.clone();
    let health = HealthCheck {
        db_ping: std::sync::Arc::new(move || {
            let ping = Arc::clone(&ping_for_health);
            Box::pin(async move { (ping)().await })
        }),
        custom_checks: vec![(
            "nats".to_string(),
            std::sync::Arc::new({
                let nc = nc_for_health.clone();
                move || {
                    let nc = nc.clone();
                    Box::pin(async move {
                        Ok(Value::object([(
                            "ok".to_string(),
                            Value::Bool(matches!(
                                nc.connection_state(),
                                async_nats::connection::State::Connected
                            )),
                        )]))
                    })
                        as futures_util::future::BoxFuture<'static, Result<Value, String>>
                }
            }),
        )],
    };
    let server = create_http_server(
        http_port,
        ServerConfig {
            service_name: service_name.clone(),
            service_version: options.service_version.clone(),
            service_url: Some(base_url.clone()),
            health_check: Some(health),
            route_handler: Some(gated_handler),
            identity_exempt_paths: vec![],
            internal_provenance: options.internal_provenance.clone(),
        },
    )
    .await?;
    let server = Arc::new(server);

    // 13/14. registrar — heartbeat health carries the live migration state
    //        and drives the auto-remediation attempt first, exactly like the
    //        reference registrarHealthCheckFn.
    let onready_done = Arc::new(AtomicBool::new(false));
    let onready_in_flight = Arc::new(AtomicBool::new(false));
    let on_ready = options.on_ready.map(Arc::new);

    let complete_on_ready: Arc<
        dyn Fn() -> Pin<Box<dyn std::future::Future<Output = ()> + Send>> + Send + Sync,
    > = {
        let onready_done = Arc::clone(&onready_done);
        let onready_in_flight = Arc::clone(&onready_in_flight);
        Arc::new(move || {
            let on_ready = on_ready.clone();
            let onready_done = Arc::clone(&onready_done);
            let onready_in_flight = Arc::clone(&onready_in_flight);
            Box::pin(async move {
                let Some(on_ready) = on_ready else { return };
                if onready_done.load(Ordering::SeqCst)
                    || onready_in_flight.swap(true, Ordering::SeqCst)
                {
                    return;
                }
                (on_ready)().await;
                onready_done.store(true, Ordering::SeqCst);
                onready_in_flight.store(false, Ordering::SeqCst);
            })
        })
    };

    let recovery_in_flight = Arc::new(AtomicBool::new(false));
    // arming gate — exact mirror of the reference deferredOnReady assignment:
    // the recovery skips every health evaluation until the boot init
    // machinery exists (register-time evaluation included — measured:
    // the degraded trace carries exactly ONE retry+rerun cycle).
    let recovery_armed = Arc::new(AtomicBool::new(false));
    let health_check_fn: crate::service_registrar::HealthCheckFn = {
        let migration_state = Arc::clone(&migration_state);
        let engine = engine.clone();
        let schema0 = schema0.clone();
        let service_name = service_name.clone();
        let ping = Arc::clone(&options.health_ping);
        let nc = nc.clone();
        let complete_on_ready = Arc::clone(&complete_on_ready);
        let recovery_in_flight = Arc::clone(&recovery_in_flight);
        let recovery_armed = Arc::clone(&recovery_armed);
        Box::new(move || {
            let migration_state = Arc::clone(&migration_state);
            let engine = engine.clone();
            let schema0 = schema0.clone();
            let service_name = service_name.clone();
            let ping = Arc::clone(&ping);
            let nc = nc.clone();
            let complete_on_ready = Arc::clone(&complete_on_ready);
            let recovery_in_flight = Arc::clone(&recovery_in_flight);
            let recovery_armed = Arc::clone(&recovery_armed);
            Box::pin(async move {
                let db_ok = (ping)().await;
                // auto-remediation — serialized ticks, retry + rerun, then the
                // deferred init completes on the clean state.
                if db_ok
                    && recovery_armed.load(Ordering::SeqCst)
                    && migration_state.degraded.load(Ordering::SeqCst)
                    && !recovery_in_flight.swap(true, Ordering::SeqCst)
                {
                    if let Some(engine) = &engine {
                        let actor = format!("auto-remediation:{service_name}");
                        let _ = engine.retry_failed_patches(&schema0, &actor).await;
                        if let Ok(outcome) = engine.run_migrations().await {
                            migration_state
                                .degraded
                                .store(outcome.degraded, Ordering::SeqCst);
                            if let Ok(mut guard) = migration_state.last_error.lock() {
                                *guard = outcome.first_error.clone();
                            }
                            if !outcome.degraded {
                                (complete_on_ready)().await;
                            }
                        }
                    }
                    recovery_in_flight.store(false, Ordering::SeqCst);
                }
                let degraded = migration_state.degraded.load(Ordering::SeqCst);
                let nats_ok = matches!(
                    nc.connection_state(),
                    async_nats::connection::State::Connected
                );
                let mut migration_check = OrderedObject::new();
                migration_check.insert("ok", Value::Bool(!degraded));
                if degraded {
                    let error = migration_state
                        .last_error
                        .lock()
                        .ok()
                        .and_then(|g| g.clone());
                    if let Some(error) = error {
                        migration_check.insert("error", Value::string(error));
                    }
                }
                let mut checks = OrderedObject::new();
                checks.insert(
                    "db",
                    Value::object([("ok".to_string(), Value::Bool(db_ok))]),
                );
                checks.insert(
                    "nats",
                    Value::object([("ok".to_string(), Value::Bool(nats_ok))]),
                );
                checks.insert("db_migration", Value::Object(migration_check));
                Value::object([
                    ("http_healthy".to_string(), Value::Bool(db_ok && !degraded)),
                    ("checks".to_string(), Value::Object(checks)),
                ])
            })
        })
    };

    // endpoints composition — health absolute first, then service endpoints
    // base-url-prefixed, then the auto-declared entities/events channels.
    let mut endpoints = OrderedObject::new();
    endpoints.insert("health", Value::string(format!("{base_url}/health")));
    for (key, path) in &options.endpoints {
        endpoints.insert(key, Value::string(format!("{base_url}{path}")));
    }
    if !options.route_surface.entity_names.is_empty() {
        endpoints.insert(
            "entities",
            Value::Array(
                options
                    .route_surface
                    .entity_names
                    .iter()
                    .map(Value::string)
                    .collect(),
            ),
        );
    }
    let emits: Vec<Value> = options
        .route_surface
        .entity_names
        .iter()
        .map(|e| {
            Value::object([(
                "subject".to_string(),
                Value::string(format!("events.{service_name}.{e}.>")),
            )])
        })
        .collect();
    endpoints.insert(
        "events",
        Value::object([("emits".to_string(), Value::Array(emits))]),
    );

    // nav derivation (mirror of create-microservice.ts: deriveEntityNav onto
    // the authored declaration, persisted verbatim in endpoints.nav). The
    // module-code algebra is a byte port of effectiveModuleCode
    // (nav-declaration.ts:185-188): the module code IS the service code —
    // the `<partOf>_` prefix-collapse applies only outside system, and the
    // system-module grammar is the bare code by contract. Measured port bug
    // 2026-12-28: the invented `<part_of>/<service>` shape produced label
    // keys `system/boilerplate.*` that the enrollment validator rejects as
    // outside the module namespace `boilerplate.*`.
    if !options.nav.is_null() {
        let module_code = if options.part_of != "system"
            && options.part_of != service_name
            && !options.part_of.is_empty()
            && service_name.starts_with(&format!("{}_", options.part_of))
        {
            options.part_of.clone()
        } else {
            service_name.clone()
        };
        let opts = Value::object([("module_code".to_string(), Value::string(module_code))]);
        match crate::nav_derivation::derive_entity_nav(
            &options.route_surface.nav_decls,
            &options.nav,
            &opts,
        ) {
            Ok(derived) => {
                endpoints.insert("nav", derived);
            }
            Err(e) => {
                return Err(format!("nav derivation failed: {e}"));
            }
        }
    }

    let mut registrar_config = OrderedObject::new();
    registrar_config.insert("service_code", Value::string(service_name.clone()));
    registrar_config.insert("base_url", Value::string(base_url.clone()));
    registrar_config.insert("part_of", Value::string(options.part_of.clone()));
    registrar_config.insert(
        "service_version",
        Value::string(options.service_version.clone()),
    );
    registrar_config.insert("name", Value::string(options.service_display_name.clone()));
    registrar_config.insert(
        "description",
        Value::string(options.service_description.clone()),
    );
    registrar_config.insert("icon", Value::string(options.icon.clone()));
    registrar_config.insert("icon_type", Value::string(options.icon_type.clone()));
    registrar_config.insert("gateway_url", Value::string(be_base_url));
    registrar_config.insert("endpoints", Value::Object(endpoints));
    registrar_config.insert(
        "schemas",
        Value::Array(options.schemas.iter().map(Value::string).collect()),
    );

    let registrar = Arc::new(ServiceRegistrar::new(
        nc.clone(),
        Arc::clone(&provider),
        registrar_config,
        Some(health_check_fn),
        &format!("primebrick-{service_name}"),
        None,
    ));
    if let Some(holder) = &enrollment_loop {
        registrar.set_identity_holder(Arc::clone(holder));
    }
    registrar.register().await;
    registrar.clone().start_heartbeat().await;

    // 9/15. graceful shutdown — cleanup chain in the reference order.
    let shutdown = Arc::new(GracefulShutdown::new(&service_name));
    {
        let registrar = Arc::clone(&registrar);
        shutdown.add_cleanup(Box::new(move || {
            Box::pin(async move {
                registrar.stop_heartbeat().await;
            })
        }));
    }
    {
        let registrar = Arc::clone(&registrar);
        shutdown.add_cleanup(Box::new(move || {
            Box::pin(async move {
                let _ = registrar.unregister().await;
            })
        }));
    }
    if let Some(holder) = enrollment_loop.clone() {
        shutdown.add_cleanup(Box::new(move || {
            Box::pin(async move {
                holder.stop();
            })
        }));
    }
    {
        let nc = nc.clone();
        shutdown.add_cleanup(Box::new(move || {
            Box::pin(async move {
                let _ = nc.flush().await;
            })
        }));
    }
    let dal_close = options.dal_close;
    shutdown.add_cleanup(Box::new(move || {
        Box::pin(async move {
            (dal_close)().await;
        })
    }));
    // the telemetry drain — the reference position in the cleanup chain
    // (create-microservice.ts:1328): AFTER heartbeat/unregister/nats/dal so
    // the spans and log records those operations produce are still recorded,
    // BEFORE the process lets go. Provider shutdown flushes the batch
    // queues — a brick's final lines reach the collector.
    shutdown.add_cleanup(Box::new(move || {
        Box::pin(async move {
            crate::telemetry::shutdown_telemetry().await;
        })
    }));
    {
        let server = Arc::clone(&server);
        shutdown.add_cleanup(Box::new(move || {
            Box::pin(async move {
                // the axum serve task ends with process exit — the close
                // handle exists for graceful in-process shutdown paths.
                let _ = &*server;
            })
        }));
    }

    // 10/16. deferred memoized on_ready — runs now when clean, unlatches on
    //        remediation through the heartbeat recovery above.
    recovery_armed.store(true, Ordering::SeqCst);
    if !migration_state.degraded.load(Ordering::SeqCst) {
        (complete_on_ready)().await;
    }

    // signal wiring — the reference factory invokes install() itself
    // (sdk-py create_microservice.py:407): the brick never wires signals.
    shutdown.install();

    Ok(MicroserviceContext {
        shutdown,
        key_provider: provider,
    })
}
