//! Embedded canonical MCP tool schemas for all 32 `potato-review` tools.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use mcp_core::Tool;
use serde_json::Value;

const TOOLS_LIST_JSON: &str = include_str!("../../../parity/review/golden/tools_list.json");

static TOOL_MAP: OnceLock<BTreeMap<String, Tool>> = OnceLock::new();

fn load_tools() -> BTreeMap<String, Tool> {
    let root: Value =
        serde_json::from_str(TOOLS_LIST_JSON).expect("embedded tools_list.json is valid JSON");
    let tools_arr = root
        .get("result")
        .and_then(|r| r.get("tools"))
        .and_then(Value::as_array)
        .expect("embedded tools_list.json has result.tools array");

    let mut map = BTreeMap::new();
    for item in tools_arr {
        let name = item
            .get("name")
            .and_then(Value::as_str)
            .expect("tool has name")
            .to_owned();
        let description = item
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let input_schema = item
            .get("inputSchema")
            .cloned()
            .unwrap_or_else(|| serde_json::json!({"type": "object"}));

        let mut tool = Tool::new(name.clone(), description, input_schema);
        if let Some(title) = item.get("title").and_then(Value::as_str) {
            tool = tool.with_title(title);
        }
        if let Some(ann) = item.get("annotations").cloned() {
            tool = tool.with_annotations(ann);
        }
        if let Some(exec) = item.get("execution").cloned() {
            tool = tool.with_execution(exec);
        }
        if let Some(out_schema) = item.get("outputSchema").cloned() {
            tool = tool.with_output_schema(out_schema);
        }
        map.insert(name, tool);
    }
    map
}

/// Returns the canonical [`Tool`] definition for `name`.
///
/// # Panics
///
/// Panics if `name` is not one of the 32 tools in `tools_list.json`.
#[must_use]
pub fn tool_def(name: &str) -> Tool {
    let map = TOOL_MAP.get_or_init(load_tools);
    map.get(name)
        .cloned()
        .unwrap_or_else(|| panic!("unknown potato-review tool schema: {name}"))
}
