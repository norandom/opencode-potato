//! Shared MCP stdio transport and composable tool registry.
//!
//! Implements JSON-RPC 2.0 framing over `stdin`/`stdout` with the MCP
//! lifecycle (`initialize`, `tools/list`, `tools/call`), and a
//! workflow-oriented [`ToolRegistry`] that servers extend without touching
//! transport code.

mod error;
mod issues;
mod logging;
mod message;
mod registry;
mod transport;

pub use error::McpError;
pub use logging::init_stderr_tracing;
pub use message::{
    LATEST_PROTOCOL_VERSION, SUPPORTED_PROTOCOL_VERSIONS, ServerInfo, Tool,
    negotiate_protocol_version,
};
pub use registry::{BoxFuture, ToolOutput, ToolRegistry, Workflow};
pub use transport::{run_stdio, serve};
