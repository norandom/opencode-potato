//! Error types for the MCP transport and tool handlers.

use thiserror::Error;

/// Errors returned by the MCP transport or by tool handlers.
#[derive(Debug, Error)]
pub enum McpError {
    /// Underlying I/O failure on the stdio transport.
    #[error("transport I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// A JSON-RPC payload could not be serialized or deserialized.
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    /// A tool's arguments failed validation.
    #[error("invalid arguments for tool {tool}: {message}")]
    InvalidArguments {
        /// Name of the tool whose arguments were rejected.
        tool: String,
        /// Every violation, in the reference servers' wording.
        message: String,
    },

    /// A tool could not complete; reported to the model as a tool error.
    #[error("{0}")]
    Execution(String),
}

impl McpError {
    /// Creates [`McpError::Execution`] from anything displayable.
    #[must_use]
    pub fn execution(message: impl std::fmt::Display) -> Self {
        Self::Execution(message.to_string())
    }

    /// Creates [`McpError::InvalidArguments`] for the named tool.
    #[must_use]
    pub fn invalid_arguments(tool: impl Into<String>, message: impl std::fmt::Display) -> Self {
        Self::InvalidArguments {
            tool: tool.into(),
            message: message.to_string(),
        }
    }
}
