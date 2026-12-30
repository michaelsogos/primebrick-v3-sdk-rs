//! GracefulShutdown — rust port of the shutdown orchestration
//! (`primebrick-v3-sdk/src/lifecycle/graceful-shutdown.ts`), measured-contract
//! scope of the boot-orchestration surface: the registered cleanup chain runs
//! in registration order, then the process exits with the signal's exit code.
//! Signal wiring itself is thin OS glue — the fixture drives `shutdown()`
//! directly exactly like the reference measurement.

use std::pin::Pin;
use std::sync::{Arc, Mutex};

pub type CleanupFn =
    Box<dyn FnOnce() -> Pin<Box<dyn std::future::Future<Output = ()> + Send>> + Send>;

pub struct GracefulShutdown {
    service_name: String,
    cleanups: Mutex<Vec<CleanupFn>>,
}

impl GracefulShutdown {
    pub fn new(service_name: &str) -> Self {
        Self {
            service_name: service_name.to_string(),
            cleanups: Mutex::new(Vec::new()),
        }
    }

    pub fn add_cleanup(&self, cleanup: CleanupFn) {
        if let Ok(mut guard) = self.cleanups.lock() {
            guard.push(cleanup);
        }
    }

    /// Wire the OS signals — the reference `install()` verbatim in shape
    /// (SIGTERM→143, SIGINT→130; thin OS glue, the contract lives in
    /// shutdown() itself). RS-W43 pilot catch: the python/TS factories invoke
    /// install() inside create_microservice; the rust port carried the unit
    /// but not the wiring, so a container SIGTERM fell through to SIGKILL
    /// (docker stop exit 137) — exactly the gap class the real-stack pilot
    /// exists to surface.
    pub fn install(self: &Arc<Self>) {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            if let Ok(mut term) = signal(SignalKind::terminate()) {
                let me = Arc::clone(self);
                tokio::spawn(async move {
                    term.recv().await;
                    me.shutdown(143).await;
                });
            }
            if let Ok(mut int) = signal(SignalKind::interrupt()) {
                let me = Arc::clone(self);
                tokio::spawn(async move {
                    int.recv().await;
                    me.shutdown(130).await;
                });
            }
        }
        #[cfg(not(unix))]
        {
            let me = Arc::clone(self);
            tokio::spawn(async move {
                let _ = tokio::signal::ctrl_c().await;
                me.shutdown(130).await;
            });
        }
    }

    /// Run the cleanup chain in registration order, then exit the process
    /// with the given code — the reference's exit-code propagation verbatim
    /// (SIGTERM-driven shutdown exits 143 in the measured contract).
    pub async fn shutdown(&self, exit_code: i32) -> ! {
        // reference mirror (graceful-shutdown.ts:75): the chain is operator-visible
        // evidence — "shutting down" is the log line the end-user measurement
        // reads; a silent chain is indistinguishable from a missing one.
        println!(
            "[{}] shutting down — cleanup chain starting",
            self.service_name
        );
        let cleanups: Vec<CleanupFn> = {
            match self.cleanups.lock() {
                Ok(mut guard) => guard.drain(..).collect(),
                Err(_) => Vec::new(),
            }
        };
        let total = cleanups.len();
        for (idx, cleanup) in cleanups.into_iter().enumerate() {
            cleanup().await;
            println!(
                "[{}] shutdown cleanup {}/{} done",
                self.service_name,
                idx + 1,
                total
            );
        }
        println!(
            "[{}] shutdown complete — exiting {exit_code}",
            self.service_name
        );
        std::process::exit(exit_code)
    }
}
