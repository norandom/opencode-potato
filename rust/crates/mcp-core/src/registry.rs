//! Composable registry of MCP tools.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use serde_json::Value;
use tracing::debug;

use crate::error::McpError;
use crate::message::{CallToolResult, Tool};

/// The `Send` future returned by an async tool handler.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

type Handler = Arc<dyn Fn(Value) -> BoxFuture<'static, Result<ToolOutput, McpError>> + Send + Sync>;

/// What a tool handler produces: text for the model and optional structured data.
#[derive(Debug, Clone)]
pub struct ToolOutput {
    text: String,
    structured: Option<Value>,
}

impl ToolOutput {
    /// Produces plain text with no structured content.
    #[must_use]
    pub fn text(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            structured: None,
        }
    }

    /// Produces `structured` both as pretty-printed text and as structured content.
    #[must_use]
    pub fn structured(structured: Value) -> Self {
        Self {
            text: pretty(&structured),
            structured: Some(structured),
        }
    }

    /// Produces `text` for the model alongside `structured` for the client.
    #[must_use]
    pub fn new(text: impl Into<String>, structured: Value) -> Self {
        Self {
            text: text.into(),
            structured: Some(structured),
        }
    }

    pub(crate) fn into_result(self) -> CallToolResult {
        CallToolResult::success(self.text, self.structured)
    }
}

fn pretty(value: &Value) -> String {
    // Serializing a `Value` cannot fail, so the fallback only guards against
    // a future change of the text representation.
    serde_json::to_string_pretty(value).unwrap_or_else(|error| error.to_string())
}

/// A group of related tools that registers itself into a [`ToolRegistry`].
///
/// Implement this for each workflow (review, scan, surface map, ...) so a
/// server grows by adding workflows rather than by editing transport code.
pub trait Workflow {
    /// Registers this workflow's tools into `registry`.
    fn register(self, registry: &mut ToolRegistry);
}

struct RegisteredTool {
    tool: Tool,
    handler: Handler,
}

/// Deterministic registry of the tools an MCP server exposes.
///
/// Tools are kept ordered by name, so `tools/list` output never depends on
/// registration order.
#[derive(Default)]
pub struct ToolRegistry {
    tools: BTreeMap<String, RegisteredTool>,
}

const _: () = {
    const fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<ToolRegistry>();
    assert_send_sync::<ToolOutput>();
    assert_send_sync::<McpError>();
};

impl std::fmt::Debug for ToolRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let names: Vec<&str> = self.tools.keys().map(String::as_str).collect();
        f.debug_struct("ToolRegistry")
            .field("tools", &names)
            .finish()
    }
}

impl ToolRegistry {
    /// Creates an empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds `workflow`'s tools to the registry.
    #[must_use]
    pub fn with_workflow(mut self, workflow: impl Workflow) -> Self {
        workflow.register(&mut self);
        self
    }

    /// Registers `tool` with its async `handler`.
    ///
    /// # Panics
    /// Panics if a tool with the same name is already registered.
    pub fn register<F, Fut>(&mut self, tool: Tool, handler: F) -> &mut Self
    where
        F: Fn(Value) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<ToolOutput, McpError>> + Send + 'static,
    {
        let name = tool.name.clone();
        assert!(
            !self.tools.contains_key(&name),
            "tool `{name}` is already registered"
        );
        let handler: Handler = Arc::new(move |args| Box::pin(handler(args)));
        self.tools.insert(name, RegisteredTool { tool, handler });
        self
    }

    /// Lists the registered tools in name order.
    pub fn list(&self) -> impl Iterator<Item = &Tool> {
        self.tools.values().map(|registered| &registered.tool)
    }

    /// Calls the tool named `tool_name` with `args`.
    ///
    /// Every failure becomes a tool result with `isError: true`, worded as
    /// the reference servers word it; protocol errors are reserved for
    /// malformed requests.
    pub(crate) async fn call(&self, tool_name: &str, args: Value) -> CallToolResult {
        let Some(registered) = self.tools.get(tool_name) else {
            return CallToolResult::failure(format!(
                "MCP error -32602: Tool {tool_name} not found"
            ));
        };
        match (registered.handler)(args).await {
            Ok(output) => output.into_result(),
            Err(error) => {
                debug!(tool = tool_name, error = %error, "tool call failed");
                CallToolResult::failure(failure_text(error))
            }
        }
    }
}

/// Words a failed tool call the way the reference servers do.
fn failure_text(error: McpError) -> String {
    match error {
        McpError::InvalidArguments { tool, message } => format!(
            "MCP error -32602: Input validation error: Invalid arguments for tool {tool}: {message}"
        ),
        McpError::Execution(message) => message,
        error => error.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn echo_tool() -> Tool {
        Tool::new("echo", "Echoes its arguments", json!({ "type": "object" }))
    }

    fn echo(args: Value) -> ToolOutput {
        ToolOutput::structured(args)
    }

    #[test]
    fn lists_tools_in_name_order_regardless_of_registration_order() {
        let mut registry = ToolRegistry::new();
        registry.register(echo_tool(), |args| async move { Ok(echo(args)) });
        registry.register(
            Tool::new("abc", "First alphabetically", json!({ "type": "object" })),
            |args| async move { Ok(echo(args)) },
        );
        let names: Vec<&str> = registry.list().map(|tool| tool.name.as_str()).collect();
        assert_eq!(names, ["abc", "echo"]);
    }

    #[test]
    #[should_panic(expected = "tool `echo` is already registered")]
    fn rejects_duplicate_tool_names() {
        let mut registry = ToolRegistry::new();
        registry.register(echo_tool(), |args| async move { Ok(echo(args)) });
        registry.register(echo_tool(), |args| async move { Ok(echo(args)) });
    }

    #[tokio::test]
    async fn calls_the_matching_handler_with_its_arguments() {
        let mut registry = ToolRegistry::new();
        registry.register(echo_tool(), |args| async move { Ok(echo(args)) });
        let result = registry.call("echo", json!({ "a": 1 })).await;
        let result = serde_json::to_value(result).unwrap();
        assert_eq!(result["structuredContent"], json!({ "a": 1 }));
        assert_eq!(result["content"][0]["text"], "{\n  \"a\": 1\n}");
        assert!(result.get("isError").is_none());
    }

    #[tokio::test]
    async fn failures_are_reported_in_the_reference_wording() {
        let mut registry = ToolRegistry::new();
        registry.register(
            Tool::new("execution", "fails mid-flight", json!({ "type": "object" })),
            |_| async move { Err(McpError::execution("cannot run")) },
        );
        registry.register(
            Tool::new(
                "validation",
                "rejects its arguments",
                json!({ "type": "object" }),
            ),
            |_| async move {
                Err(McpError::invalid_arguments(
                    "validation",
                    "Invalid input: expected string, received undefined at path",
                ))
            },
        );

        let cases = [
            (
                "missing",
                json!({
                    "content": [{ "type": "text", "text": "MCP error -32602: Tool missing not found" }],
                    "isError": true,
                }),
            ),
            (
                "execution",
                json!({ "content": [{ "type": "text", "text": "cannot run" }], "isError": true }),
            ),
            (
                "validation",
                json!({
                    "content": [{
                        "type": "text",
                        "text": "MCP error -32602: Input validation error: Invalid arguments for tool validation: Invalid input: expected string, received undefined at path",
                    }],
                    "isError": true,
                }),
            ),
        ];
        for (tool, expected) in cases {
            let result = serde_json::to_value(registry.call(tool, json!({})).await).unwrap();
            assert_eq!(result, expected, "tool {tool}");
        }
    }

    struct EchoWorkflow;

    impl Workflow for EchoWorkflow {
        fn register(self, registry: &mut ToolRegistry) {
            registry.register(echo_tool(), |args| async move { Ok(echo(args)) });
        }
    }

    #[test]
    fn workflows_add_tools_compositionally() {
        let registry = ToolRegistry::new().with_workflow(EchoWorkflow);
        let names: Vec<&str> = registry.list().map(|tool| tool.name.as_str()).collect();
        assert_eq!(names, ["echo"]);
    }
}
