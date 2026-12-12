//! `iac-hardening` MCP server binary.

use iac_hardening::tools::build_registry;
use mcp_core::{ServerInfo, init_stderr_tracing, run_stdio};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    init_stderr_tracing();
    let info = ServerInfo::new("iac-hardening", env!("CARGO_PKG_VERSION"));
    let registry = build_registry();
    run_stdio(info, registry).await?;
    Ok(())
}
