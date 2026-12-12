//! Server logging: every diagnostic goes to `stderr`.

use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt;

/// Installs a `tracing` subscriber that writes to `stderr`.
///
/// `stdout` carries the JSON-RPC stream, so nothing may log there. The filter
/// comes from `RUST_LOG` and defaults to `info`. Does nothing if a global
/// subscriber is already installed.
pub fn init_stderr_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let subscriber = fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .with_target(false);
    let _ = subscriber.try_init();
}
