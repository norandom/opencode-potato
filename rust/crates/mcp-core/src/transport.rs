//! Stdio transport: newline-delimited JSON-RPC 2.0 over `stdin`/`stdout`.

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tracing::debug;

use crate::message::{
    CallToolRequestParam, Incoming, InitializeResult, JsonRpcError, JsonRpcResponse,
    ListToolsResult, ServerInfo, admit, error_code,
};
use crate::registry::ToolRegistry;

/// Serves MCP over newline-delimited JSON-RPC until `input` reaches EOF.
///
/// Requests are handled one at a time, in arrival order, so tools that mutate
/// on-disk state never interleave and responses always come back in the
/// order requests were sent.
///
/// # Errors
/// Returns an error when reading `input` or writing `output` fails, or when the
/// input is not valid UTF-8.
pub async fn serve<R, W>(
    server: &ServerInfo,
    registry: &ToolRegistry,
    input: R,
    output: W,
) -> Result<(), crate::error::McpError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut reader = BufReader::new(input);
    let mut writer = output;
    let mut line = String::new();
    loop {
        line.clear();
        if reader.read_line(&mut line).await? == 0 {
            return Ok(());
        }
        let Some(response) = respond(server, registry, &line).await else {
            continue;
        };
        let mut frame = serde_json::to_vec(&response)?;
        frame.push(b'\n');
        writer.write_all(&frame).await?;
        writer.flush().await?;
    }
}

/// Serves MCP over the process's `stdin` and `stdout`.
///
/// # Errors
/// Returns an error when a standard stream fails; see [`serve`].
pub async fn run_stdio(
    server: ServerInfo,
    registry: ToolRegistry,
) -> Result<(), crate::error::McpError> {
    serve(&server, &registry, tokio::io::stdin(), tokio::io::stdout()).await
}

/// Handles one incoming line, returning the response when one is due.
///
/// Anything the reference servers ignore gets no response: unparseable or
/// inadmissible messages, and notifications.
async fn respond(
    server: &ServerInfo,
    registry: &ToolRegistry,
    line: &str,
) -> Option<JsonRpcResponse> {
    let payload: Value = serde_json::from_str(line.trim()).ok()?;
    let Incoming::Request { id, method, params } = admit(payload)? else {
        debug!("ignoring a notification");
        return None;
    };
    debug!(method = %method, "handling request");
    let outcome = dispatch(server, registry, &method, params).await;
    Some(match outcome {
        Ok(result) => JsonRpcResponse::success(id, result),
        Err(error) => {
            debug!(error = %error, "request failed");
            JsonRpcResponse::failure(id, error)
        }
    })
}

/// Runs `method` and serializes its result.
async fn dispatch(
    server: &ServerInfo,
    registry: &ToolRegistry,
    method: &str,
    params: Option<Value>,
) -> Result<Value, JsonRpcError> {
    match method {
        "initialize" => {
            let result = InitializeResult::new(server, params.as_ref())?;
            Ok(serde_json::to_value(result)?)
        }
        "ping" => Ok(json!({})),
        "tools/list" => {
            let result = ListToolsResult::new(registry.list().cloned().collect());
            Ok(serde_json::to_value(result)?)
        }
        "tools/call" => {
            let params = CallToolRequestParam::parse(params.as_ref())?;
            let arguments = params.arguments.unwrap_or_else(|| json!({}));
            let result = registry.call(&params.name, arguments).await;
            Ok(serde_json::to_value(result)?)
        }
        _ => Err(JsonRpcError::new(
            error_code::METHOD_NOT_FOUND,
            "Method not found",
        )),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use serde_json::{Value, json};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    use super::*;
    use crate::error::McpError;
    use crate::message::Tool;
    use crate::registry::ToolOutput;

    /// Enough room for every response of a test exchange, so `serve` never
    /// blocks on a client that only reads after EOF.
    const BUFFER: usize = 256 * 1024;

    /// Counters shared with the `count` tool, which proves whether a message ran.
    type Counters = Arc<AtomicUsize>;

    fn registry(counters: &Counters) -> ToolRegistry {
        let schema = json!({ "type": "object" });
        let mut registry = ToolRegistry::new();
        registry.register(
            Tool::new("echo", "Echoes its arguments", schema.clone()).with_title("Echo"),
            |args| async move { Ok(ToolOutput::new("echo", args)) },
        );
        registry.register(
            Tool::new("fail", "Always fails", schema.clone()),
            |_| async move { Err(McpError::execution("cannot run")) },
        );
        registry.register(
            Tool::new("strict", "Requires `path`", schema),
            |args| async move {
                if args.get("path").is_none() {
                    return Err(McpError::invalid_arguments(
                        "strict",
                        "Invalid input: expected string, received undefined at path",
                    ));
                }
                Ok(ToolOutput::text("fine"))
            },
        );
        let counters = Arc::clone(counters);
        registry.register(
            Tool::new("count", "Counts its calls", json!({ "type": "object" })),
            move |_| {
                let counters = Arc::clone(&counters);
                async move {
                    counters.fetch_add(1, Ordering::SeqCst);
                    Ok(ToolOutput::text("counted"))
                }
            },
        );
        registry
    }

    /// Feeds `input` to a fresh server and returns the raw frames it writes.
    async fn exchange(input: &str) -> Vec<String> {
        exchange_counting(input).await.0
    }

    /// Like [`exchange`], also returning the counters the test tools share.
    async fn exchange_counting(input: &str) -> (Vec<String>, Counters) {
        let (mut request_writer, request_reader) = duplex(BUFFER);
        let (response_writer, mut response_reader) = duplex(BUFFER);
        request_writer.write_all(input.as_bytes()).await.unwrap();
        drop(request_writer);

        let counters = Counters::default();
        let server = ServerInfo::new("test-server", "1.2.3");
        serve(
            &server,
            &registry(&counters),
            request_reader,
            response_writer,
        )
        .await
        .unwrap();

        let mut bytes = Vec::new();
        response_reader.read_to_end(&mut bytes).await.unwrap();
        let text = String::from_utf8(bytes).unwrap();
        let frames = text.lines().map(str::to_owned).collect();
        (frames, counters)
    }

    fn line(value: &Value) -> String {
        format!("{value}\n")
    }

    fn request(id: u64, method: &str, params: &Value) -> String {
        line(&json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }))
    }

    fn initialize(version: &str) -> String {
        request(
            1,
            "initialize",
            &json!({
                "protocolVersion": version,
                "capabilities": {},
                "clientInfo": { "name": "client", "version": "0.0.0" },
            }),
        )
    }

    fn initialize_result(version: &str) -> String {
        json!({
            "result": {
                "protocolVersion": version,
                "capabilities": { "tools": { "listChanged": true } },
                "serverInfo": { "name": "test-server", "version": "1.2.3" },
            },
            "jsonrpc": "2.0",
            "id": 1,
        })
        .to_string()
    }

    fn issue(path: &[&str], expected: &str, received: &str) -> Value {
        json!({
            "expected": expected,
            "code": "invalid_type",
            "path": path,
            "message": format!("Invalid input: expected {expected}, received {received}"),
        })
    }

    /// A `-32603` frame whose message lists `issues`, as for malformed params.
    fn malformed(id: u64, issues: &[Value]) -> String {
        let message = serde_json::to_string_pretty(issues).unwrap();
        json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32603, "message": message } })
            .to_string()
    }

    #[tokio::test]
    async fn initialize_negotiates_the_requested_protocol_and_reports_identity() {
        let responses = exchange(&initialize("2025-06-18")).await;
        assert_eq!(responses, [initialize_result("2025-06-18")]);
    }

    #[tokio::test]
    async fn initialize_falls_back_to_the_latest_protocol_version() {
        let responses = exchange(&initialize("2999-01-01")).await;
        assert_eq!(
            responses,
            [initialize_result(crate::LATEST_PROTOCOL_VERSION)]
        );
    }

    /// Verbatim frame from the reference `iac-hardening` server.
    const REFERENCE_PARTIAL_INITIALIZE: &str = r#"{"jsonrpc":"2.0","id":8,"error":{"code":-32603,"message":"[\n  {\n    \"expected\": \"object\",\n    \"code\": \"invalid_type\",\n    \"path\": [\n      \"params\",\n      \"capabilities\"\n    ],\n    \"message\": \"Invalid input: expected object, received undefined\"\n  },\n  {\n    \"expected\": \"object\",\n    \"code\": \"invalid_type\",\n    \"path\": [\n      \"params\",\n      \"clientInfo\"\n    ],\n    \"message\": \"Invalid input: expected object, received undefined\"\n  }\n]"}}"#;

    /// Verbatim frame from the reference `iac-hardening` server.
    const REFERENCE_CALL_WITHOUT_NAME: &str = r#"{"jsonrpc":"2.0","id":10,"error":{"code":-32603,"message":"[\n  {\n    \"expected\": \"string\",\n    \"code\": \"invalid_type\",\n    \"path\": [\n      \"params\",\n      \"name\"\n    ],\n    \"message\": \"Invalid input: expected string, received number\"\n  }\n]"}}"#;

    #[tokio::test]
    async fn malformed_protocol_parameters_match_the_reference_frames() {
        let partial = request(8, "initialize", &json!({ "protocolVersion": "2025-06-18" }));
        let responses = exchange(&partial).await;
        assert_eq!(responses, [REFERENCE_PARTIAL_INITIALIZE]);

        let name_is_number = request(10, "tools/call", &json!({ "name": 5 }));
        let responses = exchange(&name_is_number).await;
        assert_eq!(responses, [REFERENCE_CALL_WITHOUT_NAME]);
    }

    #[tokio::test]
    async fn missing_parameters_are_reported_as_one_issue() {
        let input = line(&json!({ "jsonrpc": "2.0", "id": 18, "method": "initialize" }));
        let responses = exchange(&input).await;
        let expected = malformed(18, &[issue(&["params"], "object", "undefined")]);
        assert_eq!(responses, [expected]);
    }

    #[tokio::test]
    async fn ping_is_answered_with_an_empty_object() {
        let responses = exchange(&request(3, "ping", &json!({}))).await;
        assert_eq!(responses, [r#"{"result":{},"jsonrpc":"2.0","id":3}"#]);
    }

    #[tokio::test]
    async fn unknown_method_is_method_not_found() {
        let responses = exchange(&request(2, "nope", &json!({}))).await;
        assert_eq!(
            responses,
            [r#"{"jsonrpc":"2.0","id":2,"error":{"code":-32601,"message":"Method not found"}}"#]
        );
    }

    #[tokio::test]
    async fn tools_list_keeps_name_title_description_schema_order() {
        let responses = exchange(&request(1, "tools/list", &json!({}))).await;
        let listed = serde_json::from_str::<Value>(&responses[0]).unwrap();
        let names: Vec<&str> = listed["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|tool| tool["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["count", "echo", "fail", "strict"]);
        assert!(responses[0].starts_with(
            r#"{"result":{"tools":[{"name":"count","description":"Counts its calls","inputSchema":{"type":"object"}},"#,
        ));
        assert!(responses[0].contains(
            r#"{"name":"echo","title":"Echo","description":"Echoes its arguments","inputSchema":{"type":"object"}}"#,
        ));
    }

    #[tokio::test]
    async fn tools_call_returns_text_and_structured_content() {
        let input = request(
            9,
            "tools/call",
            &json!({ "name": "echo", "arguments": { "a": 1 } }),
        );
        let responses = exchange(&input).await;
        assert_eq!(
            responses,
            [
                r#"{"result":{"content":[{"type":"text","text":"echo"}],"structuredContent":{"a":1}},"jsonrpc":"2.0","id":9}"#
            ]
        );
    }

    #[tokio::test]
    async fn tool_failures_are_error_results_in_the_reference_wording() {
        let input = format!(
            "{}{}{}",
            request(4, "tools/call", &json!({ "name": "missing" })),
            request(9, "tools/call", &json!({ "name": "fail" })),
            request(
                5,
                "tools/call",
                &json!({ "name": "strict", "arguments": {} })
            ),
        );
        let responses = exchange(&input).await;
        let expected = [
            r#"{"result":{"content":[{"type":"text","text":"MCP error -32602: Tool missing not found"}],"isError":true},"jsonrpc":"2.0","id":4}"#,
            r#"{"result":{"content":[{"type":"text","text":"cannot run"}],"isError":true},"jsonrpc":"2.0","id":9}"#,
            r#"{"result":{"content":[{"type":"text","text":"MCP error -32602: Input validation error: Invalid arguments for tool strict: Invalid input: expected string, received undefined at path"}],"isError":true},"jsonrpc":"2.0","id":5}"#,
        ];
        assert_eq!(responses, expected);
    }

    #[tokio::test]
    async fn malformed_call_parameters_list_every_issue() {
        let input = format!(
            "{}{}{}",
            line(&json!({ "jsonrpc": "2.0", "id": 12, "method": "tools/call" })),
            request(
                20,
                "tools/call",
                &json!({ "name": "echo", "arguments": [] })
            ),
            request(21, "tools/call", &json!({ "name": true, "arguments": "x" })),
        );
        let responses = exchange(&input).await;
        let expected = [
            malformed(12, &[issue(&["params"], "object", "undefined")]),
            malformed(20, &[issue(&["params", "arguments"], "record", "array")]),
            malformed(
                21,
                &[
                    issue(&["params", "name"], "string", "boolean"),
                    issue(&["params", "arguments"], "record", "string"),
                ],
            ),
        ];
        assert_eq!(responses, expected);
    }

    #[tokio::test]
    async fn inadmissible_input_is_ignored() {
        let dropped = [
            "{not json",
            "[]",
            r#"{"id":1,"method":"ping"}"#,
            r#"{"jsonrpc":2.0,"id":1,"method":"ping"}"#,
            r#"{"jsonrpc":"2.0","id":1}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":5}"#,
            r#"{"jsonrpc":"2.0","id":1.5,"method":"ping"}"#,
            r#"{"jsonrpc":"2.0","id":9223372036854775807,"method":"ping"}"#,
            r#"{"jsonrpc":"2.0","id":null,"method":"ping"}"#,
            r#"{"jsonrpc":"2.0","id":true,"method":"ping"}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"ping","params":null}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"ping","params":[1]}"#,
            "   ",
            "",
        ];
        let mut input = String::new();
        for case in dropped {
            input.push_str(case);
            input.push('\n');
        }
        let responses = exchange(&input).await;
        assert!(
            responses.is_empty(),
            "nothing may be answered: {responses:?}"
        );
    }

    #[tokio::test]
    async fn notifications_are_neither_answered_nor_run() {
        let input = format!(
            "{}{}{}",
            line(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" })),
            line(
                &json!({ "jsonrpc": "2.0", "method": "tools/call", "params": { "name": "count" } })
            ),
            line(&json!({ "jsonrpc": "2.0", "method": "nope" })),
        );
        let (responses, counters) = exchange_counting(&input).await;
        assert!(
            responses.is_empty(),
            "nothing may be answered: {responses:?}"
        );
        assert_eq!(counters.load(Ordering::SeqCst), 0, "the call must not run");
    }

    #[tokio::test]
    async fn ids_are_echoed_in_their_original_form() {
        let input = concat!(
            r#"{"jsonrpc":"2.0","id":"abc","method":"ping"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":-3,"method":"ping"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":2.0,"method":"ping"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":1e3,"method":"ping"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","method":"ping","id":7}"#,
            "\n",
        );
        let responses = exchange(input).await;
        let expected = [
            r#"{"result":{},"jsonrpc":"2.0","id":"abc"}"#,
            r#"{"result":{},"jsonrpc":"2.0","id":-3}"#,
            r#"{"result":{},"jsonrpc":"2.0","id":2}"#,
            r#"{"result":{},"jsonrpc":"2.0","id":1000}"#,
            r#"{"result":{},"jsonrpc":"2.0","id":7}"#,
        ];
        assert_eq!(responses, expected);
    }

    #[tokio::test]
    async fn answers_requests_in_arrival_order_on_single_lines() {
        let input = format!(
            "{}{}{}",
            request(1, "tools/list", &json!({})),
            request(2, "tools/list", &json!({})),
            request(1, "ping", &json!({})),
        );
        let responses = exchange(&input).await;
        let ids: Vec<u64> = responses
            .iter()
            .map(|frame| {
                serde_json::from_str::<Value>(frame).unwrap()["id"]
                    .as_u64()
                    .unwrap()
            })
            .collect();
        assert_eq!(ids, [1, 2, 1], "in arrival order, ids echoed verbatim");
    }
}
