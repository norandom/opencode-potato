//! `potato-iac-hardening` MCP server binary.

use mcp_core::{ServerInfo, init_stderr_tracing, run_stdio};
use potato_iac_hardening::tools::build_registry;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    init_stderr_tracing();
    let info = ServerInfo::new("potato-iac-hardening", env!("CARGO_PKG_VERSION"));
    let registry = build_registry();
    run_stdio(info, registry).await?;
    Ok(())
}
