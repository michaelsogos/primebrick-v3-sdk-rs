//! GracefulShutdown — rust port of the shutdown orchestration
//! (`primebrick-v3-sdk/src/lifecycle/graceful-shutdown.ts`), measured-contract
//! scope of the boot-orchestration surface: the registered cleanup chain runs
//! in registration order, then the process exits with the signal's exit code.
//! Signal wiring itself is thin OS glue — the fixture drives `shutdown()`
//! directly exactly like the reference measurement.

use std::pin::Pin;
use std::sync::Mutex;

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

    /// Run the cleanup chain in registration order, then exit the process
    /// with the given code — the reference's exit-code propagation verbatim
    /// (SIGTERM-driven shutdown exits 143 in the measured contract).
    pub async fn shutdown(&self, exit_code: i32) -> ! {
        let _ = &self.service_name;
        let cleanups: Vec<CleanupFn> = {
            match self.cleanups.lock() {
                Ok(mut guard) => guard.drain(..).collect(),
                Err(_) => Vec::new(),
            }
        };
        for cleanup in cleanups {
            cleanup().await;
        }
        std::process::exit(exit_code)
    }
}
