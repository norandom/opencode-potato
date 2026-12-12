//! `potato-review` MCP server library.
//!
//! Composes 5 modular [`mcp_core::Workflow`] registrations (32 tools total):
//! - [`repo::RepoWorkflow`] (4 tools)
//! - [`review::ReviewWorkflow`] (8 tools)
//! - [`records::RecordsWorkflow`] (11 tools)
//! - [`surface_map::SurfaceMapWorkflow`] (7 tools)
//! - [`report::ReportWorkflow`] (2 tools)

pub mod git;
pub mod http_server;
pub mod records;
pub mod repo;
pub mod report;
pub mod review;
pub mod schemas;
pub mod state;
pub mod surface_map;

use std::future::Future;
use std::pin::Pin;

use mcp_core::{McpError, ToolOutput, ToolRegistry};
use serde_json::Value;

/// Offloads a blocking tool handler onto Tokio's blocking thread pool so
/// subprocess (`git`, `rg`) and filesystem work cannot stall the loopback HTTP server.
pub(crate) fn spawn_blocking_tool<F>(
    args: Value,
    handler: F,
) -> Pin<Box<dyn Future<Output = Result<ToolOutput, McpError>> + Send>>
where
    F: FnOnce(&Value) -> Result<ToolOutput, McpError> + Send + 'static,
{
    Box::pin(async move {
        tokio::task::spawn_blocking(move || handler(&args))
            .await
            .map_err(|err| McpError::execution(format!("tool worker panicked: {err}")))?
    })
}

/// Builds the full `potato-review` [`ToolRegistry`] with all 32 tools registered.
#[must_use]
pub fn build_registry() -> ToolRegistry {
    ToolRegistry::new()
        .with_workflow(repo::RepoWorkflow)
        .with_workflow(review::ReviewWorkflow)
        .with_workflow(records::RecordsWorkflow)
        .with_workflow(surface_map::SurfaceMapWorkflow)
        .with_workflow(report::ReportWorkflow)
}
