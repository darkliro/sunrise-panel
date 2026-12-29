//! Bounded blocking-work offload for network, disk and native picker I/O.

use std::sync::OnceLock;
use std::time::Duration;

use tokio::sync::Semaphore;

pub const MAX_BLOCKING_JOBS: usize = 8;
pub const CATALOG_BLOCKING_TIMEOUT: Duration = Duration::from_secs(30);
pub const MUTATION_BLOCKING_TIMEOUT: Duration = Duration::from_secs(300);
pub const PROVISION_BLOCKING_TIMEOUT: Duration = Duration::from_secs(900);
pub const PICKER_TIMEOUT: Duration = Duration::from_secs(60);

fn semaphore() -> &'static Semaphore {
    static SEM: OnceLock<Semaphore> = OnceLock::new();
    SEM.get_or_init(|| Semaphore::new(MAX_BLOCKING_JOBS))
}

/// Run a blocking closure on Tokio's blocking pool, gated by a global bounded
/// semaphore and an explicit overall timeout.
pub async fn run_blocking<F, T>(timeout: Duration, f: F) -> Result<T, String>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    let permit = tokio::time::timeout(timeout, semaphore().acquire())
        .await
        .map_err(|_| "blocking worker queue timed out".to_string())?
        .map_err(|_| "blocking worker pool closed".to_string())?;
    let handle = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        f()
    });
    tokio::time::timeout(timeout, handle)
        .await
        .map_err(|_| "blocking operation timed out".to_string())?
        .map_err(|e| format!("blocking operation failed: {e}"))
}
