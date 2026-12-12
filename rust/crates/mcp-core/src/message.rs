//! JSON-RPC 2.0 and MCP protocol message types.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::issues::Fields;

/// Latest MCP protocol revision this server understands.
pub const LATEST_PROTOCOL_VERSION: &str = "2025-11-25";

/// MCP protocol revisions this server can speak, newest first.
///
/// Mirrors the revisions negotiated by the reference servers.
pub const SUPPORTED_PROTOCOL_VERSIONS: [&str; 5] = [
    "2025-11-25",
    "2025-06-18",
    "2025-03-26",
    "2024-11-05",
    "2024-10-07",
];

const JSONRPC_VERSION: &str = "2.0";

/// Largest magnitude a request id may have, as in JavaScript.
const MAX_SAFE_INTEGER: f64 = 9_007_199_254_740_991.0;

/// Standard JSON-RPC 2.0 error codes.
pub(crate) mod error_code {
    /// The method does not exist or is not available.
    pub(crate) const METHOD_NOT_FOUND: i64 = -32601;
    /// Internal JSON-RPC error.
    pub(crate) const INTERNAL_ERROR: i64 = -32603;
}

/// Selects the protocol revision to answer with during `initialize`.
///
/// A client's requested revision is honoured when supported; otherwise the
/// latest supported revision is used, as the MCP specification requires.
#[must_use]
pub fn negotiate_protocol_version(requested: Option<&str>) -> &'static str {
    requested
        .and_then(|wanted| {
            SUPPORTED_PROTOCOL_VERSIONS
                .iter()
                .copied()
                .find(|known| *known == wanted)
        })
        .unwrap_or(LATEST_PROTOCOL_VERSION)
}

/// Identity advertised by a server during `initialize`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerInfo {
    /// Server name, such as `potato-review`.
    pub name: String,
    /// Semantic version of the server.
    pub version: String,
}

impl ServerInfo {
    /// Creates a server identity.
    #[must_use]
    pub fn new(name: impl Into<String>, version: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            version: version.into(),
        }
    }
}

/// A tool definition advertised through `tools/list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Tool {
    /// Unique tool name.
    pub name: String,
    /// Human-readable display name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// What the tool does, for the model.
    pub description: String,
    /// JSON Schema describing the tool's arguments object.
    pub input_schema: Value,
    /// Optional MCP tool annotations (`readOnlyHint`, `openWorldHint`, etc.).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub annotations: Option<Value>,
    /// Optional execution metadata (for example `taskSupport`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution: Option<Value>,
    /// Optional JSON Schema describing the tool's structured output.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_schema: Option<Value>,
}

impl Tool {
    /// Creates a tool definition without a title.
    #[must_use]
    pub fn new(
        name: impl Into<String>,
        description: impl Into<String>,
        input_schema: Value,
    ) -> Self {
        Self {
            name: name.into(),
            title: None,
            description: description.into(),
            input_schema,
            annotations: None,
            execution: None,
            output_schema: None,
        }
    }

    /// Sets the human-readable title shown by clients.
    #[must_use]
    pub fn with_title(mut self, title: impl Into<String>) -> Self {
        self.title = Some(title.into());
        self
    }

    /// Sets optional MCP tool annotations (`readOnlyHint`, `idempotentHint`, etc.).
    #[must_use]
    pub fn with_annotations(mut self, annotations: Value) -> Self {
        self.annotations = Some(annotations);
        self
    }

    /// Sets optional MCP execution metadata.
    #[must_use]
    pub fn with_execution(mut self, execution: Value) -> Self {
        self.execution = Some(execution);
        self
    }

    /// Sets optional JSON Schema describing structured tool output.
    #[must_use]
    pub fn with_output_schema(mut self, output_schema: Value) -> Self {
        self.output_schema = Some(output_schema);
        self
    }
}

/// The id of a request, echoed in its response in the same form.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub(crate) enum Id {
    Number(i64),
    Text(String),
}

impl Id {
    /// Accepts a string or a safe integral number, as the reference servers do.
    fn parse(value: &Value) -> Option<Self> {
        match value {
            Value::String(text) => Some(Self::Text(text.clone())),
            Value::Number(number) => Some(Self::Number(safe_integer(number.as_f64()?)?)),
            _ => None,
        }
    }
}

/// Converts a number already known to be integral and at most 2^53 - 1.
#[expect(
    clippy::cast_possible_truncation,
    reason = "the caller checks the value is integral and within 2^53 - 1"
)]
fn to_i64(value: f64) -> i64 {
    value as i64
}

fn safe_integer(value: f64) -> Option<i64> {
    (value.fract() == 0.0 && value.abs() <= MAX_SAFE_INTEGER).then(|| to_i64(value))
}

/// A JSON-RPC message that passed admission.
#[derive(Debug)]
pub(crate) enum Incoming {
    /// A message carrying an id, which must be answered.
    Request {
        id: Id,
        method: String,
        params: Option<Value>,
    },
    /// A message without an id. The reference servers have no handler for
    /// any notification, so it is neither run nor answered.
    Notification,
}

/// Admits `payload` as a JSON-RPC 2.0 message.
///
/// Returns `None` for everything the reference servers ignore silently:
/// non-objects, a foreign `jsonrpc` version, a non-string `method`, an `id`
/// that is neither a string nor a safe integer, and `params` that are not an
/// object.
pub(crate) fn admit(payload: Value) -> Option<Incoming> {
    let Value::Object(fields) = payload else {
        return None;
    };
    if fields.get("jsonrpc") != Some(&Value::String(JSONRPC_VERSION.into())) {
        return None;
    }
    let Value::String(method) = fields.get("method")? else {
        return None;
    };
    let params = fields.get("params");
    if params.is_some_and(|params| !params.is_object()) {
        return None;
    }
    let Some(id) = fields.get("id") else {
        return Some(Incoming::Notification);
    };
    Some(Incoming::Request {
        id: Id::parse(id)?,
        method: method.clone(),
        params: params.cloned(),
    })
}

/// A JSON-RPC 2.0 response envelope.
///
/// Each variant's fields are in the order the reference servers emit them.
#[derive(Debug, Serialize)]
#[serde(untagged)]
pub(crate) enum JsonRpcResponse {
    Success {
        result: Value,
        jsonrpc: &'static str,
        id: Id,
    },
    Failure {
        jsonrpc: &'static str,
        id: Id,
        error: JsonRpcError,
    },
}

impl JsonRpcResponse {
    pub(crate) fn success(id: Id, result: Value) -> Self {
        Self::Success {
            result,
            jsonrpc: JSONRPC_VERSION,
            id,
        }
    }

    pub(crate) fn failure(id: Id, error: JsonRpcError) -> Self {
        Self::Failure {
            jsonrpc: JSONRPC_VERSION,
            id,
            error,
        }
    }
}

/// A JSON-RPC 2.0 error object.
#[derive(Debug, Serialize)]
pub(crate) struct JsonRpcError {
    code: i64,
    message: String,
}

impl JsonRpcError {
    pub(crate) fn new(code: i64, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for JsonRpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} (code {})", self.message, self.code)
    }
}

impl From<serde_json::Error> for JsonRpcError {
    fn from(error: serde_json::Error) -> Self {
        Self::new(error_code::INTERNAL_ERROR, error.to_string())
    }
}

/// Result of the `initialize` request.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct InitializeResult {
    protocol_version: &'static str,
    capabilities: Value,
    server_info: ServerInfo,
}

impl InitializeResult {
    /// Validates `params` and negotiates the protocol revision.
    pub(crate) fn new(server: &ServerInfo, params: Option<&Value>) -> Result<Self, JsonRpcError> {
        let mut fields = Fields::new(params);
        let protocol_version = fields.string("protocolVersion");
        let capabilities = fields.object("capabilities");
        let client_info = fields.object("clientInfo");
        let issues = fields.into_issues();
        match (protocol_version, capabilities, client_info) {
            (Ok(version), Ok(_), Ok(_)) if issues.is_empty() => Ok(Self {
                protocol_version: negotiate_protocol_version(Some(version)),
                capabilities: json!({ "tools": { "listChanged": true } }),
                server_info: server.clone(),
            }),
            _ => Err(issues.into_error()),
        }
    }
}

/// Parameters of the `tools/call` request.
#[derive(Debug)]
pub(crate) struct CallToolRequestParam {
    pub(crate) name: String,
    pub(crate) arguments: Option<Value>,
}

impl CallToolRequestParam {
    /// Validates the `tools/call` parameters.
    pub(crate) fn parse(params: Option<&Value>) -> Result<Self, JsonRpcError> {
        let mut fields = Fields::new(params);
        let name = fields.string("name");
        let arguments = fields.record("arguments");
        let issues = fields.into_issues();
        match (name, arguments) {
            (Ok(name), Ok(arguments)) if issues.is_empty() => Ok(Self {
                name: name.to_owned(),
                arguments: arguments.cloned(),
            }),
            _ => Err(issues.into_error()),
        }
    }
}

/// One piece of a tool result, shown to the model as text.
#[derive(Debug, Serialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub(crate) enum Content {
    Text { text: String },
}

/// The outcome of a `tools/call` request.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CallToolResult {
    content: Vec<Content>,
    #[serde(skip_serializing_if = "Option::is_none")]
    structured_content: Option<Value>,
    #[serde(skip_serializing_if = "is_false")]
    is_error: bool,
}

#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde hands `skip_serializing_if` a reference to the field"
)]
fn is_false(value: &bool) -> bool {
    !*value
}

impl CallToolResult {
    pub(crate) fn success(text: String, structured_content: Option<Value>) -> Self {
        Self {
            content: vec![Content::Text { text }],
            structured_content,
            is_error: false,
        }
    }

    /// Reports a tool failure to the model without failing the protocol.
    pub(crate) fn failure(text: String) -> Self {
        Self {
            content: vec![Content::Text { text }],
            structured_content: None,
            is_error: true,
        }
    }
}

/// Result of a `tools/list` request.
#[derive(Debug, Serialize)]
pub(crate) struct ListToolsResult {
    tools: Vec<Tool>,
}

impl ListToolsResult {
    pub(crate) fn new(tools: Vec<Tool>) -> Self {
        Self { tools }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text_id(value: &str) -> Option<Value> {
        serde_json::from_str(value).ok()
    }

    #[test]
    fn honours_a_supported_protocol_version() {
        assert_eq!(negotiate_protocol_version(Some("2024-11-05")), "2024-11-05");
        assert_eq!(
            negotiate_protocol_version(Some(LATEST_PROTOCOL_VERSION)),
            LATEST_PROTOCOL_VERSION
        );
    }

    #[test]
    fn falls_back_to_latest_for_unknown_or_missing_version() {
        assert_eq!(negotiate_protocol_version(None), LATEST_PROTOCOL_VERSION);
        assert_eq!(
            negotiate_protocol_version(Some("2999-01-01")),
            LATEST_PROTOCOL_VERSION
        );
    }

    #[test]
    fn tool_serializes_title_only_when_set() {
        let schema = json!({ "type": "object" });
        let plain = serde_json::to_value(Tool::new("a", "does a", schema.clone())).unwrap();
        assert_eq!(plain["inputSchema"], schema);
        assert!(plain.get("title").is_none());

        let titled =
            serde_json::to_value(Tool::new("a", "does a", schema).with_title("A")).unwrap();
        assert_eq!(titled["title"], "A");
    }

    #[test]
    fn id_accepts_strings_and_safe_integers_only() {
        let cases = [
            (r#""abc""#, Some(r#""abc""#)),
            ("-3", Some("-3")),
            ("2.0", Some("2")),
            ("1e3", Some("1000")),
            ("1.5", None),
            ("9223372036854775807", None),
            ("null", None),
            ("true", None),
            ("[1]", None),
        ];
        for (input, expected) in cases {
            let id = text_id(input).unwrap();
            let serialized = Id::parse(&id).map(|id| serde_json::to_string(&id).unwrap());
            assert_eq!(serialized.as_deref(), expected, "input {input}");
        }
    }

    #[test]
    fn admitted_messages_keep_their_fields() {
        let payload = json!({
            "id": 7,
            "jsonrpc": "2.0",
            "method": "tools/list",
            "params": { "cursor": "x" },
        });
        let admitted = admit(payload).unwrap();
        let Incoming::Request { id, method, params } = admitted else {
            panic!("a message with an id is a request");
        };
        assert_eq!(id, Id::Number(7));
        assert_eq!(method, "tools/list");
        assert_eq!(params, Some(json!({ "cursor": "x" })));
    }

    #[test]
    fn messages_without_an_id_are_notifications() {
        let payload = json!({ "jsonrpc": "2.0", "method": "notifications/initialized" });
        assert!(matches!(admit(payload), Some(Incoming::Notification)));
    }

    #[test]
    fn malformed_messages_are_rejected() {
        let cases = [
            "[]",
            r#"{"id":1,"method":"ping"}"#,
            r#"{"jsonrpc":2.0,"id":1,"method":"ping"}"#,
            r#"{"jsonrpc":"2.0","id":1}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":5}"#,
            r#"{"jsonrpc":"2.0","id":1.5,"method":"ping"}"#,
            r#"{"jsonrpc":"2.0","id":null,"method":"ping"}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"ping","params":null}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"ping","params":"x"}"#,
        ];
        for case in cases {
            let payload = text_id(case).unwrap();
            assert!(admit(payload).is_none(), "should be dropped: {case}");
        }
    }

    #[test]
    fn call_parameters_require_a_name_and_an_optional_record() {
        let parsed = CallToolRequestParam::parse(Some(&json!({ "name": "echo" }))).unwrap();
        assert_eq!(parsed.name, "echo");
        assert!(parsed.arguments.is_none());

        let parsed =
            CallToolRequestParam::parse(Some(&json!({ "name": "echo", "arguments": {} }))).unwrap();
        assert_eq!(parsed.arguments, Some(json!({})));

        assert!(CallToolRequestParam::parse(Some(&json!({ "name": 5 }))).is_err());
        assert!(CallToolRequestParam::parse(Some(&json!({ "arguments": {} }))).is_err());
        assert!(
            CallToolRequestParam::parse(Some(&json!({ "name": "e", "arguments": [] }))).is_err()
        );
        assert!(CallToolRequestParam::parse(None).is_err());
    }

    #[test]
    fn error_result_is_flagged_and_omits_structured_content() {
        let result = serde_json::to_value(CallToolResult::failure("boom".into())).unwrap();
        assert_eq!(result["isError"], true);
        assert_eq!(result["content"][0]["text"], "boom");
        assert!(result.get("structuredContent").is_none());
    }

    #[test]
    fn success_result_omits_error_flag() {
        let result = serde_json::to_value(CallToolResult::success("ok".into(), None)).unwrap();
        assert!(result.get("isError").is_none());
        assert_eq!(result["content"][0]["type"], "text");
    }
}
