//! Differential parity tests comparing live `node server/iac/index.mjs` against
//! the compiled `potato-iac-hardening` Rust binary over stdio, plus standalone
//! zero-dependency execution verification.

use std::collections::BTreeSet;
use std::path::Path;
use std::process::{Command, Stdio};

use parity::{
    Implementation, McpClient, ServerKind, find_rust_binary, iac_fixtures_path_string,
    index_tools_list, skip_node_differential,
};
use serde_json::{Value, json};

fn is_yaml_path(file: &str) -> bool {
    Path::new(file)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("yaml") || ext.eq_ignore_ascii_case("yml"))
}

/// Normalizes only the documented YAML parser error message wording difference
/// between `saphyr` and JS `yaml`, while keeping file paths and 1-based line
/// numbers exact.
fn normalize_yaml_error_messages(val: &Value) -> Value {
    let mut cloned = val.clone();
    if let Some(sc) = cloned.get_mut("structuredContent") {
        normalize_parse_errors_in_obj(sc);
        if let Some(errs) = sc.get("parse_errors").and_then(Value::as_array)
            && errs.iter().any(|e| {
                e.get("file")
                    .and_then(Value::as_str)
                    .is_some_and(is_yaml_path)
            })
        {
            if let Some(obj) = cloned.as_object_mut() {
                obj.remove("content");
            }
            if let Some(sc_obj) = cloned
                .get_mut("structuredContent")
                .and_then(Value::as_object_mut)
            {
                sc_obj.remove("text");
            }
        }
    }
    cloned
}

fn normalize_parse_errors_in_obj(obj: &mut Value) {
    if let Some(errs) = obj.get_mut("parse_errors").and_then(Value::as_array_mut) {
        for err in errs {
            let is_yaml = err
                .get("file")
                .and_then(Value::as_str)
                .is_some_and(is_yaml_path);
            if is_yaml
                && let Some(map) = err.as_object_mut()
                && map.contains_key("message")
            {
                map.insert(
                    "message".to_owned(),
                    Value::String("<yaml-error>".to_owned()),
                );
            }
        }
    }
}

fn assert_iac_error_parity(node: &mut McpClient, rust: &mut McpClient, ws_str: &str) {
    let error_cases = [
        (
            "iac_check",
            json!({ "path": "../outside", "workspace": ws_str }),
        ),
        (
            "iac_inventory",
            json!({ "path": ".", "workspace": "relative/path" }),
        ),
        (
            "iac_check",
            json!({ "path": ".", "workspace": ws_str, "severity_min": "bogus" }),
        ),
        (
            "iac_check",
            json!({ "path": ".", "workspace": ws_str, "checks": "not-an-array" }),
        ),
    ];
    for (tool, args) in error_cases {
        let node_err = node.call_tool(tool, &args);
        let rust_err = rust.call_tool(tool, &args);
        assert_eq!(
            rust_err["result"]["isError"],
            json!(true),
            "{tool} error must set isError: true"
        );
        assert_eq!(
            rust_err["result"], node_err["result"],
            "{tool} error response must match reference"
        );
    }
}

fn assert_server_contract(node: &mut McpClient, rust: &mut McpClient) {
    // 1. Handshake parity
    let mut node_init = node.initialize();
    assert_eq!(node_init["result"]["serverInfo"]["name"], "iac-hardening");
    node_init["result"]["serverInfo"]["name"] = json!("potato-iac-hardening");
    let rust_init = rust.initialize();
    assert_eq!(
        rust_init["result"], node_init["result"],
        "initialize result parity"
    );
    assert_eq!(
        rust_init["result"]["serverInfo"]["name"],
        "potato-iac-hardening"
    );
    assert_eq!(rust_init["result"]["serverInfo"]["version"], "0.2.0");

    // 2. tools/list exact schema parity (order-independent)
    let mut node_tools = index_tools_list(&node.tools_list());
    let description = &mut node_tools.get_mut("iac_check").expect("reference check")["description"];
    *description = json!(
        description
            .as_str()
            .expect("reference check description")
            .replace("iac-hardening", "potato-iac-hardening")
    );
    let rust_tools = index_tools_list(&rust.tools_list());
    assert_eq!(
        rust_tools.keys().collect::<Vec<_>>(),
        node_tools.keys().collect::<Vec<_>>(),
        "iac tool names must match reference"
    );
    for (name, node_def) in &node_tools {
        assert_eq!(
            &rust_tools[name], node_def,
            "tool schema mismatch for {name}"
        );
    }
}

#[test]
fn potato_iac_hardening_differential_parity_against_node_reference() {
    if skip_node_differential() {
        return;
    }

    let ws_str = iac_fixtures_path_string();
    let ws_str = ws_str.as_str();
    let tmp = tempfile::tempdir().expect("temp cwd");

    let mut node = McpClient::spawn(
        ServerKind::IacHardening,
        Implementation::NodeReference,
        tmp.path(),
    );
    let mut rust = McpClient::spawn(
        ServerKind::IacHardening,
        Implementation::RustBinary,
        tmp.path(),
    );

    assert_server_contract(&mut node, &mut rust);

    // 3. iac_inventory on aws/ subfolder (byte-identical)
    let inv_aws_args = json!({ "path": "aws", "workspace": ws_str });
    let node_inv_aws = node.call_tool("iac_inventory", &inv_aws_args);
    let rust_inv_aws = rust.call_tool("iac_inventory", &inv_aws_args);
    assert_eq!(
        rust_inv_aws["result"], node_inv_aws["result"],
        "iac_inventory aws/ must match reference byte-for-byte"
    );

    // 4. iac_inventory on full corpus (normalizing only saphyr vs JS yaml error wording)
    let inv_all_args = json!({ "path": ".", "workspace": ws_str });
    let node_inv_all = node.call_tool("iac_inventory", &inv_all_args);
    let rust_inv_all = rust.call_tool("iac_inventory", &inv_all_args);
    assert_eq!(
        normalize_yaml_error_messages(&rust_inv_all["result"]),
        normalize_yaml_error_messages(&node_inv_all["result"]),
        "iac_inventory full corpus must match reference"
    );

    // 5. iac_check on full corpus — all 74 rules, identical findings, counts, coverage, side tables
    let chk_all_args = json!({ "path": ".", "workspace": ws_str });
    let node_chk_all = node.call_tool("iac_check", &chk_all_args);
    let rust_chk_all = rust.call_tool("iac_check", &chk_all_args);
    assert_eq!(
        rust_chk_all["result"], node_chk_all["result"],
        "iac_check full corpus must match reference byte-for-byte"
    );

    let fired_rules: BTreeSet<&str> = rust_chk_all["result"]["structuredContent"]["findings"]
        .as_array()
        .expect("findings array")
        .iter()
        .filter_map(|f| f.get("check").and_then(Value::as_str))
        .collect();
    assert_eq!(
        fired_rules.len(),
        74,
        "corpus must exercise all 74 IaC rules (got {})",
        fired_rules.len()
    );

    // 6. iac_check filtered by checks subset and severity_min
    let chk_iam_args = json!({
        "path": ".",
        "workspace": ws_str,
        "checks": ["AWS-IAM-01", "AWS-IAM-02", "AWS-IAM-03"]
    });
    assert_eq!(
        rust.call_tool("iac_check", &chk_iam_args)["result"],
        node.call_tool("iac_check", &chk_iam_args)["result"],
        "iac_check filtered by checks must match reference"
    );

    let chk_high_args = json!({
        "path": ".",
        "workspace": ws_str,
        "severity_min": "high"
    });
    assert_eq!(
        rust.call_tool("iac_check", &chk_high_args)["result"],
        node.call_tool("iac_check", &chk_high_args)["result"],
        "iac_check filtered by severity_min must match reference"
    );

    // 7. Error handling parity
    assert_iac_error_parity(&mut node, &mut rust, ws_str);

    let _ = node.close();
    let _ = rust.close();
}

#[test]
fn potato_iac_hardening_runs_standalone_without_node_or_wasm() {
    let ws_str = iac_fixtures_path_string();
    let isolated_dir = tempfile::tempdir().expect("isolated temp cwd");
    let bin = find_rust_binary(ServerKind::IacHardening);

    let mut cmd = Command::new(&bin);
    cmd.current_dir(isolated_dir.path())
        .env("PATH", "")
        .env_remove("VIBE_WORKSPACE")
        .env_remove("PLUGIN_ROOT")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    cmd.env_clear();

    let mut client = McpClient::spawn_command(&mut cmd);
    let init = client.initialize();
    assert_eq!(init["result"]["serverInfo"]["name"], "potato-iac-hardening");

    let chk = client.call_tool("iac_check", &json!({ "path": ".", "workspace": ws_str }));
    assert!(chk["result"]["isError"].is_null());
    let findings = chk["result"]["structuredContent"]["findings"]
        .as_array()
        .expect("findings array");
    assert!(
        findings.len() >= 74,
        "standalone potato-iac-hardening must detect findings without node or wasm"
    );
    let _ = client.close();
}
