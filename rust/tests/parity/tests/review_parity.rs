//! Differential parity tests comparing live `node server/generated/index.mjs`
//! against the compiled `potato-review` Rust binary over stdio, plus standalone
//! zero-dependency and loopback HTTP server verification.

use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::{Command, Stdio};

use parity::{
    Implementation, McpClient, ServerKind, create_fixture_git_repo, find_rust_binary,
    index_tools_list, skip_node_differential,
};
use serde_json::{Value, json};

#[test]
fn potato_review_initialize_and_all_32_tool_schemas_match_reference() {
    if skip_node_differential() {
        return;
    }
    let tmp = tempfile::tempdir().expect("temp cwd");
    let mut node = McpClient::spawn(
        ServerKind::PotatoReview,
        Implementation::NodeReference,
        tmp.path(),
    );
    let mut rust = McpClient::spawn(
        ServerKind::PotatoReview,
        Implementation::RustBinary,
        tmp.path(),
    );

    // 1. Handshake parity (accounting for intentional sunfire-review -> potato-review rename)
    let node_init = node.initialize();
    let rust_init = rust.initialize();
    assert_eq!(
        rust_init["result"]["protocolVersion"],
        node_init["result"]["protocolVersion"]
    );
    assert_eq!(
        rust_init["result"]["capabilities"],
        node_init["result"]["capabilities"]
    );
    assert_eq!(node_init["result"]["serverInfo"]["name"], "sunfire-review");
    assert_eq!(rust_init["result"]["serverInfo"]["name"], "potato-review");
    assert_eq!(
        rust_init["result"]["serverInfo"]["version"],
        node_init["result"]["serverInfo"]["version"]
    );

    // 2. All 32 tool schemas must match reference
    let node_tools = index_tools_list(&node.tools_list());
    let rust_tools = index_tools_list(&rust.tools_list());
    assert_eq!(node_tools.len(), 32, "reference must expose 32 tools");
    assert_eq!(rust_tools.len(), 32, "potato-review must expose 32 tools");
    assert_eq!(
        rust_tools.keys().collect::<Vec<_>>(),
        node_tools.keys().collect::<Vec<_>>(),
        "tool name set must match reference"
    );
    for (name, node_def) in &node_tools {
        assert_eq!(
            &rust_tools[name], node_def,
            "tools/list schema mismatch for {name}"
        );
    }

    let _ = node.close();
    let _ = rust.close();
}

fn assert_review_start_and_status(
    node: &mut McpClient,
    rust: &mut McpClient,
    node_repo: &str,
    rust_repo: &str,
) -> (String, String) {
    let n_start = node.call_tool(
        "start_review",
        &json!({ "repo": node_repo, "base": "HEAD~1" }),
    );
    let r_start = rust.call_tool(
        "start_review",
        &json!({ "repo": rust_repo, "base": "HEAD~1" }),
    );
    assert!(n_start["result"]["isError"].is_null());
    assert!(r_start["result"]["isError"].is_null());
    let n_run = n_start["result"]["structuredContent"]["run"]
        .as_str()
        .expect("node run")
        .to_owned();
    let r_run = r_start["result"]["structuredContent"]["run"]
        .as_str()
        .expect("rust run")
        .to_owned();
    assert!(
        r_run.contains(".potato-review"),
        "rust run path should use .potato-review: {r_run}"
    );
    assert_eq!(
        r_start["result"]["structuredContent"]["mode"],
        n_start["result"]["structuredContent"]["mode"]
    );
    assert_eq!(
        r_start["result"]["structuredContent"]["files"]
            .as_array()
            .map(Vec::len),
        n_start["result"]["structuredContent"]["files"]
            .as_array()
            .map(Vec::len),
        "start_review changed file count parity"
    );

    let n_status = node.call_tool("review_status", &json!({ "run": n_run }));
    let r_status = rust.call_tool("review_status", &json!({ "run": r_run }));
    for field in ["files", "done", "complete", "pending", "failed"] {
        assert_eq!(
            r_status["result"]["structuredContent"][field],
            n_status["result"]["structuredContent"][field],
            "review_status.{field} parity"
        );
    }

    (n_run, r_run)
}

fn assert_repo_inspection_parity(
    node: &mut McpClient,
    rust: &mut McpClient,
    n_run: &str,
    r_run: &str,
) {
    let n_list = node.call_tool("repo_list", &json!({ "run": n_run }));
    let r_list = rust.call_tool("repo_list", &json!({ "run": r_run }));
    assert_eq!(
        r_list["result"]["structuredContent"]["count"],
        n_list["result"]["structuredContent"]["count"],
        "repo_list count parity"
    );

    let n_read = node.call_tool(
        "repo_read",
        &json!({ "run": n_run, "path": "src/app.js", "start": 1, "end": 5 }),
    );
    let r_read = rust.call_tool(
        "repo_read",
        &json!({ "run": r_run, "path": "src/app.js", "start": 1, "end": 5 }),
    );
    assert_eq!(
        r_read["result"]["structuredContent"]["path"],
        n_read["result"]["structuredContent"]["path"]
    );
    assert_eq!(
        r_read["result"]["structuredContent"]["total_lines"],
        n_read["result"]["structuredContent"]["total_lines"]
    );
    assert!(
        r_read["result"]["structuredContent"]["text"]
            .as_str()
            .is_some_and(|s| s.contains("db.query"))
    );

    let n_trav = node.call_tool(
        "repo_read",
        &json!({ "run": n_run, "path": "../etc/passwd" }),
    );
    let r_trav = rust.call_tool(
        "repo_read",
        &json!({ "run": r_run, "path": "../etc/passwd" }),
    );
    assert_eq!(n_trav["result"]["isError"], json!(true));
    assert_eq!(r_trav["result"]["isError"], json!(true));

    let n_search = node.call_tool(
        "repo_search",
        &json!({ "run": n_run, "pattern": "db\\.query" }),
    );
    let r_search = rust.call_tool(
        "repo_search",
        &json!({ "run": r_run, "pattern": "db\\.query" }),
    );
    assert_eq!(
        r_search["result"]["structuredContent"]["matches"],
        n_search["result"]["structuredContent"]["matches"],
        "repo_search matches count parity"
    );

    let n_diff = node.call_tool("file_diff", &json!({ "run": n_run, "path": "src/app.js" }));
    let r_diff = rust.call_tool("file_diff", &json!({ "run": r_run, "path": "src/app.js" }));
    assert!(n_diff["result"]["isError"].is_null());
    assert!(
        r_diff["result"]["isError"].is_null(),
        "rust file_diff failed: {r_diff}"
    );
    assert!(
        r_diff["result"]["content"][0]["text"]
            .as_str()
            .is_some_and(|s| s.contains("console.log"))
    );

    // Optional parameters: repo_list(glob), repo_read(compact), repo_search(leading-dash fixed,
    // ignore_case + glob, output=files, output=count, files subset + max_results)
    let n_glob_list = node.call_tool("repo_list", &json!({ "run": n_run, "glob": "*auth.js" }));
    let r_glob_list = rust.call_tool("repo_list", &json!({ "run": r_run, "glob": "*auth.js" }));
    assert_eq!(
        r_glob_list["result"]["structuredContent"]["count"],
        n_glob_list["result"]["structuredContent"]["count"],
        "repo_list(glob) count parity"
    );

    let n_compact = node.call_tool(
        "repo_read",
        &json!({ "run": n_run, "path": "src/app.js", "compact": true }),
    );
    let r_compact = rust.call_tool(
        "repo_read",
        &json!({ "run": r_run, "path": "src/app.js", "compact": true }),
    );
    assert!(n_compact["result"]["isError"].is_null());
    assert!(r_compact["result"]["isError"].is_null());

    // Pattern starting with `-` must not be interpreted as an rg flag
    let n_dash = node.call_tool(
        "repo_search",
        &json!({ "run": n_run, "pattern": "-secret", "fixed": true }),
    );
    let r_dash = rust.call_tool(
        "repo_search",
        &json!({ "run": r_run, "pattern": "-secret", "fixed": true }),
    );
    assert_eq!(
        r_dash["result"]["structuredContent"]["matches"],
        n_dash["result"]["structuredContent"]["matches"],
        "repo_search(-secret fixed) matches parity"
    );

    let n_icase = node.call_tool(
        "repo_search",
        &json!({ "run": n_run, "pattern": "VERIFYTOKEN", "ignore_case": true, "glob": "src/*auth.js" }),
    );
    let r_icase = rust.call_tool(
        "repo_search",
        &json!({ "run": r_run, "pattern": "VERIFYTOKEN", "ignore_case": true, "glob": "src/*auth.js" }),
    );
    assert_eq!(
        r_icase["result"]["structuredContent"]["matches"],
        n_icase["result"]["structuredContent"]["matches"],
        "repo_search(ignore_case + glob) parity"
    );

    let n_files_out = node.call_tool(
        "repo_search",
        &json!({ "run": n_run, "pattern": "export", "output": "files" }),
    );
    let r_files_out = rust.call_tool(
        "repo_search",
        &json!({ "run": r_run, "pattern": "export", "output": "files" }),
    );
    assert_eq!(
        r_files_out["result"]["structuredContent"]["files"],
        n_files_out["result"]["structuredContent"]["files"],
        "repo_search(output=files) parity"
    );

    let n_count_out = node.call_tool(
        "repo_search",
        &json!({ "run": n_run, "pattern": "export", "output": "count" }),
    );
    let r_count_out = rust.call_tool(
        "repo_search",
        &json!({ "run": r_run, "pattern": "export", "output": "count" }),
    );
    assert_eq!(
        r_count_out["result"]["structuredContent"]["counts"],
        n_count_out["result"]["structuredContent"]["counts"],
        "repo_search(output=count) parity"
    );
}

fn assert_findings_add_and_list_parity(
    node: &mut McpClient,
    rust: &mut McpClient,
    n_run: &str,
    r_run: &str,
    finding: &Value,
) {
    let n_add = node.call_tool(
        "findings_add",
        &json!({ "run": n_run, "file": "src/app.js", "findings": [finding] }),
    );
    let r_add = rust.call_tool(
        "findings_add",
        &json!({ "run": r_run, "file": "src/app.js", "findings": [finding] }),
    );
    assert!(
        n_add["result"]["isError"].is_null(),
        "node findings_add: {n_add}"
    );
    assert!(
        r_add["result"]["isError"].is_null(),
        "rust findings_add: {r_add}"
    );

    let n_flist = node.call_tool(
        "findings_list",
        &json!({ "run": n_run, "file": "src/app.js" }),
    );
    let r_flist = rust.call_tool(
        "findings_list",
        &json!({ "run": r_run, "file": "src/app.js" }),
    );
    assert_eq!(
        r_flist["result"]["structuredContent"]["findings"]
            .as_array()
            .map(Vec::len),
        n_flist["result"]["structuredContent"]["findings"]
            .as_array()
            .map(Vec::len),
        "findings_list count parity"
    );
    assert_eq!(
        r_flist["result"]["structuredContent"]["findings"][0]["id"],
        n_flist["result"]["structuredContent"]["findings"][0]["id"],
        "finding id must be positive integer 1 matching reference"
    );
}

fn assert_findings_replace_and_delete_parity(
    node: &mut McpClient,
    rust: &mut McpClient,
    n_run: &str,
    r_run: &str,
) {
    let updated_finding = json!({
        "source": "req.body.user",
        "sink": "db.query(\"SELECT * FROM users WHERE name = \" + user)",
        "line": 4,
        "cwe_id": 89,
        "cwe": "SQL Injection",
        "vulnerability": "SQL injection (verified)",
        "severity": "critical",
        "reasoning": "Direct string concatenation reaches db.query",
        "impact": "Full database compromise"
    });
    let node_replace = node.call_tool(
        "findings_replace",
        &json!({ "run": n_run, "file": "src/app.js", "id": 1, "finding": updated_finding }),
    );
    let rust_replace = rust.call_tool(
        "findings_replace",
        &json!({ "run": r_run, "file": "src/app.js", "id": 1, "finding": updated_finding }),
    );
    assert!(
        node_replace["result"]["isError"].is_null(),
        "node findings_replace: {node_replace}"
    );
    assert!(
        rust_replace["result"]["isError"].is_null(),
        "rust findings_replace: {rust_replace}"
    );
    assert_eq!(
        rust_replace["result"]["structuredContent"]["finding"]["id"],
        node_replace["result"]["structuredContent"]["finding"]["id"]
    );
    assert_eq!(
        rust_replace["result"]["structuredContent"]["finding"]["severity"],
        node_replace["result"]["structuredContent"]["finding"]["severity"]
    );

    let bad_replace = rust.call_tool(
        "findings_replace",
        &json!({ "run": r_run, "file": "src/app.js", "id": "not-an-int", "finding": updated_finding }),
    );
    assert_eq!(bad_replace["result"]["isError"], json!(true));
    assert!(
        bad_replace["result"]["content"][0]["text"]
            .as_str()
            .is_some_and(|s| s.contains("Invalid arguments for tool findings_replace:")),
        "expected exact tool name in error: {bad_replace}"
    );

    let node_del = node.call_tool(
        "findings_delete",
        &json!({ "run": n_run, "file": "src/app.js", "id": 1, "reason": "re-recording below" }),
    );
    let rust_del = rust.call_tool(
        "findings_delete",
        &json!({ "run": r_run, "file": "src/app.js", "id": 1, "reason": "re-recording below" }),
    );
    assert!(
        node_del["result"]["isError"].is_null(),
        "node findings_delete: {node_del}"
    );
    assert!(
        rust_del["result"]["isError"].is_null(),
        "rust findings_delete: {rust_del}"
    );
    assert_eq!(
        rust_del["result"]["structuredContent"]["remaining"],
        node_del["result"]["structuredContent"]["remaining"],
        "findings_delete remaining parity"
    );
}

fn assert_file_fail_and_reset_unfinished_parity(
    node: &mut McpClient,
    rust: &mut McpClient,
    n_run: &str,
    r_run: &str,
) {
    let n_fail = node.call_tool(
        "file_fail",
        &json!({ "run": n_run, "file": "src/app.js", "reason": "transient failure" }),
    );
    let r_fail = rust.call_tool(
        "file_fail",
        &json!({ "run": r_run, "file": "src/app.js", "reason": "transient failure" }),
    );
    assert!(n_fail["result"]["isError"].is_null());
    assert!(r_fail["result"]["isError"].is_null());

    let n_reset = node.call_tool("reset_file", &json!({ "run": n_run, "unfinished": true }));
    let r_reset = rust.call_tool("reset_file", &json!({ "run": r_run, "unfinished": true }));
    assert!(
        n_reset["result"]["isError"].is_null(),
        "node reset_file(unfinished): {n_reset}"
    );
    assert!(
        r_reset["result"]["isError"].is_null(),
        "rust reset_file(unfinished): {r_reset}"
    );
    assert_eq!(
        r_reset["result"]["structuredContent"]["batches"]
            .as_array()
            .map(Vec::len),
        n_reset["result"]["structuredContent"]["batches"]
            .as_array()
            .map(Vec::len),
        "reset_file(unfinished) retry batch count parity"
    );
}

fn assert_findings_and_report_parity(
    node: &mut McpClient,
    rust: &mut McpClient,
    n_run: &str,
    r_run: &str,
) {
    let finding = json!({
        "source": "req.body.user",
        "sink": "db.query(\"SELECT * FROM users WHERE name = \" + user)",
        "line": 4,
        "cwe_id": 89,
        "cwe": "Improper Neutralization of Special Elements used in an SQL Command",
        "vulnerability": "SQL injection",
        "severity": "high",
        "reasoning": "User input flows directly into db.query without parameterization",
        "impact": "An attacker can execute arbitrary SQL against the users table"
    });
    assert_findings_add_and_list_parity(node, rust, n_run, r_run, &finding);
    assert_findings_replace_and_delete_parity(node, rust, n_run, r_run);
    assert_file_fail_and_reset_unfinished_parity(node, rust, n_run, r_run);

    // Re-add finding after reset_file cleared findings
    let _ = node.call_tool(
        "findings_add",
        &json!({ "run": n_run, "file": "src/app.js", "findings": [finding] }),
    );
    let _ = rust.call_tool(
        "findings_add",
        &json!({ "run": r_run, "file": "src/app.js", "findings": [finding] }),
    );

    let n_sub = node.call_tool(
        "file_submit",
        &json!({ "run": n_run, "file": "src/app.js", "summary": "Checked login SQLi" }),
    );
    let r_sub = rust.call_tool(
        "file_submit",
        &json!({ "run": r_run, "file": "src/app.js", "summary": "Checked login SQLi" }),
    );
    assert_eq!(
        r_sub["result"]["structuredContent"]["findings"],
        n_sub["result"]["structuredContent"]["findings"]
    );

    let node_report = node.call_tool("review_report", &json!({ "run": n_run }));
    let rust_report = rust.call_tool("review_report", &json!({ "run": r_run }));
    assert_eq!(
        rust_report["result"]["structuredContent"]["counts"],
        node_report["result"]["structuredContent"]["counts"],
        "review_report severity counts parity"
    );
    assert_eq!(
        rust_report["result"]["structuredContent"]["coverage"]["done"],
        node_report["result"]["structuredContent"]["coverage"]["done"],
        "review_report coverage.done parity"
    );

    // open_report is intentionally rejected when VIBE_SURFACE=work
    let n_open = node.call_tool("open_report", &json!({ "run": n_run }));
    let r_open = rust.call_tool("open_report", &json!({ "run": r_run }));
    assert_eq!(n_open["result"]["isError"], json!(true));
    assert_eq!(r_open["result"]["isError"], json!(true));

    let md_path = rust_report["result"]["structuredContent"]["files"]["markdown"]
        .as_str()
        .expect("markdown report path");
    let sarif_path = rust_report["result"]["structuredContent"]["files"]["sarif"]
        .as_str()
        .expect("sarif report path");
    let html_path = rust_report["result"]["structuredContent"]["files"]["html"]
        .as_str()
        .expect("html report path");

    let md = fs::read_to_string(md_path).expect("read markdown report");
    assert!(md.contains("Potato Security Review Report"));
    assert!(md.contains("SQL injection"));

    let sarif: Value = serde_json::from_str(&fs::read_to_string(sarif_path).expect("read sarif"))
        .expect("valid SARIF JSON");
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(sarif["runs"][0]["tool"]["driver"]["name"], "potato-review");
    assert_eq!(
        sarif["runs"][0]["results"].as_array().map(Vec::len),
        Some(1)
    );

    let html = fs::read_to_string(html_path).expect("read html report");
    assert!(html.contains("<title>Potato Security Review Report</title>"));
}

fn assert_entrypoints_replace_delete_submit(
    node: &mut McpClient,
    rust: &mut McpClient,
    n_ep_run: &str,
    r_ep_run: &str,
) {
    let ep_item_1_updated = json!({
        "type": "http_route",
        "method": "POST",
        "route": "/v2/login",
        "file": "src/app.js",
        "handler": "login",
        "inputs": [{ "source": "json", "name": "user" }],
        "description": "Updated login endpoint"
    });
    let n_ep_rep = node.call_tool(
        "entrypoints_replace",
        &json!({ "run": n_ep_run, "id": 1, "item": ep_item_1_updated }),
    );
    let r_ep_rep = rust.call_tool(
        "entrypoints_replace",
        &json!({ "run": r_ep_run, "id": 1, "item": ep_item_1_updated }),
    );
    assert!(
        n_ep_rep["result"]["isError"].is_null(),
        "node entrypoints_replace: {n_ep_rep}"
    );
    assert!(
        r_ep_rep["result"]["isError"].is_null(),
        "rust entrypoints_replace: {r_ep_rep}"
    );
    assert_eq!(
        r_ep_rep["result"]["structuredContent"]["item"]["id"],
        n_ep_rep["result"]["structuredContent"]["item"]["id"]
    );

    let n_ep_del = node.call_tool("entrypoints_delete", &json!({ "run": n_ep_run, "id": 2 }));
    let r_ep_del = rust.call_tool("entrypoints_delete", &json!({ "run": r_ep_run, "id": 2 }));
    assert!(
        n_ep_del["result"]["isError"].is_null(),
        "node entrypoints_delete: {n_ep_del}"
    );
    assert!(
        r_ep_del["result"]["isError"].is_null(),
        "rust entrypoints_delete: {r_ep_del}"
    );
    assert_eq!(
        r_ep_del["result"]["structuredContent"]["remaining"],
        n_ep_del["result"]["structuredContent"]["remaining"],
        "entrypoints_delete remaining parity"
    );

    let n_ep_sub = node.call_tool(
        "entrypoints_submit",
        &json!({ "run": n_ep_run, "summary": "Discovered login route" }),
    );
    let r_ep_sub = rust.call_tool(
        "entrypoints_submit",
        &json!({ "run": r_ep_run, "summary": "Discovered login route" }),
    );
    assert!(
        n_ep_sub["result"]["isError"].is_null(),
        "node entrypoints_submit: {n_ep_sub}"
    );
    assert!(
        r_ep_sub["result"]["isError"].is_null(),
        "rust entrypoints_submit: {r_ep_sub}"
    );
}

fn assert_entrypoints_scan_parity(
    node: &mut McpClient,
    rust: &mut McpClient,
    node_repo: &str,
    rust_repo: &str,
) {
    let n_ep_scan = node.call_tool(
        "start_scan",
        &json!({ "repo": node_repo, "strategy": "entry-points" }),
    );
    let r_ep_scan = rust.call_tool(
        "start_scan",
        &json!({ "repo": rust_repo, "strategy": "entry-points" }),
    );
    assert!(n_ep_scan["result"]["isError"].is_null());
    assert!(r_ep_scan["result"]["isError"].is_null());
    let n_ep_run = n_ep_scan["result"]["structuredContent"]["run"]
        .as_str()
        .expect("node ep scan run");
    let r_ep_run = r_ep_scan["result"]["structuredContent"]["run"]
        .as_str()
        .expect("rust ep scan run");

    let ep_item_1 = json!({
        "type": "http_route",
        "method": "POST",
        "route": "/login",
        "file": "src/app.js",
        "handler": "login",
        "inputs": [{ "source": "json", "name": "user" }],
        "description": "Authenticates a user from req.body.user"
    });
    let ep_item_2 = json!({
        "type": "other",
        "method": "ANY",
        "route": "verifyToken",
        "file": "src/auth.js",
        "handler": "verifyToken",
        "inputs": [],
        "description": "Verifies bearer token"
    });
    let n_ep_add = node.call_tool(
        "entrypoints_add",
        &json!({ "run": n_ep_run, "items": [ep_item_1, ep_item_2] }),
    );
    let r_ep_add = rust.call_tool(
        "entrypoints_add",
        &json!({ "run": r_ep_run, "items": [ep_item_1, ep_item_2] }),
    );
    assert!(
        n_ep_add["result"]["isError"].is_null(),
        "node entrypoints_add: {n_ep_add}"
    );
    assert!(
        r_ep_add["result"]["isError"].is_null(),
        "rust entrypoints_add: {r_ep_add}"
    );

    let n_ep_list = node.call_tool(
        "entrypoints_list",
        &json!({ "run": n_ep_run, "file": "src/app.js" }),
    );
    let r_ep_list = rust.call_tool(
        "entrypoints_list",
        &json!({ "run": r_ep_run, "file": "src/app.js" }),
    );
    assert_eq!(
        r_ep_list["result"]["structuredContent"]["count"],
        n_ep_list["result"]["structuredContent"]["count"],
        "entrypoints_list(file) count parity"
    );
    assert_eq!(
        r_ep_list["result"]["structuredContent"]["items"][0]["id"],
        n_ep_list["result"]["structuredContent"]["items"][0]["id"],
        "entrypoint id must be positive integer 1 matching reference"
    );

    assert_entrypoints_replace_delete_submit(node, rust, n_ep_run, r_ep_run);
}

fn assert_scan_dispatch_parity(
    node: &mut McpClient,
    rust: &mut McpClient,
    n_scan_run: &str,
    r_scan_run: &str,
) {
    let n_disp = node.call_tool("dispatch", &json!({ "run": n_scan_run, "agents": [] }));
    let r_disp = rust.call_tool("dispatch", &json!({ "run": r_scan_run, "agents": [] }));
    assert!(
        n_disp["result"]["isError"].is_null(),
        "node dispatch: {n_disp}"
    );
    assert!(
        r_disp["result"]["isError"].is_null(),
        "rust dispatch: {r_disp}"
    );
    let r_spawn = r_disp["result"]["structuredContent"]["spawn"]
        .as_array()
        .expect("spawn array");
    assert_ne!(r_spawn.len(), 0, "dispatch must spawn at least one batch");
    let first_batch = r_spawn[0]["name"].as_str().expect("batch name");
    let r_bi = rust.call_tool(
        "batch_instructions",
        &json!({ "run": r_scan_run, "batch": first_batch }),
    );
    assert!(
        r_bi["result"]["isError"].is_null(),
        "rust batch_instructions: {r_bi}"
    );
}

fn assert_depth_scan_parity(
    node: &mut McpClient,
    rust: &mut McpClient,
    node_repo: &str,
    rust_repo: &str,
) {
    let n_scan = node.call_tool(
        "start_scan",
        &json!({ "repo": node_repo, "strategy": "depth", "max_files": 1, "parallel": 2 }),
    );
    let r_scan = rust.call_tool(
        "start_scan",
        &json!({ "repo": rust_repo, "strategy": "depth", "max_files": 1, "parallel": 2 }),
    );
    assert!(n_scan["result"]["isError"].is_null());
    assert!(r_scan["result"]["isError"].is_null());
    let n_scan_run = n_scan["result"]["structuredContent"]["run"]
        .as_str()
        .expect("node scan run");
    let r_scan_run = r_scan["result"]["structuredContent"]["run"]
        .as_str()
        .expect("rust scan run");
    assert_eq!(
        r_scan["result"]["structuredContent"]["files"],
        n_scan["result"]["structuredContent"]["files"],
        "start_scan file count parity"
    );
    assert_eq!(
        r_scan["result"]["structuredContent"]["strategy"],
        n_scan["result"]["structuredContent"]["strategy"],
        "start_scan strategy parity"
    );

    let n_rec = node.call_tool(
        "scan_record",
        &json!({ "run": n_scan_run, "read": [{ "path": "src/app.js", "summary": "checked" }], "findings": [] }),
    );
    let r_rec = rust.call_tool(
        "scan_record",
        &json!({ "run": r_scan_run, "read": [{ "path": "src/app.js", "summary": "checked" }], "findings": [] }),
    );
    assert!(
        n_rec["result"]["isError"].is_null(),
        "node scan_record: {n_rec}"
    );
    assert!(
        r_rec["result"]["isError"].is_null(),
        "rust scan_record: {r_rec}"
    );
    assert_eq!(
        r_rec["result"]["structuredContent"]["reads"]
            .as_array()
            .map(Vec::len),
        n_rec["result"]["structuredContent"]["reads"]
            .as_array()
            .map(Vec::len),
        "scan_record reads count parity"
    );

    let n_sel = node.call_tool(
        "select_files",
        &json!({
            "run": n_scan_run,
            "allow_fallback": true,
            "flagged": [{ "path": "src/app.js", "kind": "suspicious", "reason": "sql" }]
        }),
    );
    let r_sel = rust.call_tool(
        "select_files",
        &json!({
            "run": r_scan_run,
            "allow_fallback": true,
            "flagged": [{ "path": "src/app.js", "kind": "suspicious", "reason": "sql" }]
        }),
    );
    assert!(
        n_sel["result"]["isError"].is_null(),
        "node select_files: {n_sel}"
    );
    assert!(
        r_sel["result"]["isError"].is_null(),
        "rust select_files: {r_sel}"
    );
    assert_eq!(
        r_sel["result"]["structuredContent"]["files"],
        n_sel["result"]["structuredContent"]["files"],
        "select_files count parity (max_files=1)"
    );
    assert_eq!(
        r_sel["result"]["structuredContent"]["over_limit"],
        n_sel["result"]["structuredContent"]["over_limit"],
        "select_files over_limit parity"
    );

    assert_scan_dispatch_parity(node, rust, n_scan_run, r_scan_run);
}

fn assert_map_dispatch_submit_report_parity(
    node: &mut McpClient,
    rust: &mut McpClient,
    node_map_dir: &str,
    rust_map_dir: &str,
) {
    let node_disp = node.call_tool(
        "map_dispatch",
        &json!({ "map": node_map_dir, "agents": [], "failed": [] }),
    );
    let rust_disp = rust.call_tool(
        "map_dispatch",
        &json!({ "map": rust_map_dir, "agents": [], "failed": [] }),
    );
    assert!(
        node_disp["result"]["isError"].is_null(),
        "node map_dispatch: {node_disp}"
    );
    assert!(
        rust_disp["result"]["isError"].is_null(),
        "rust map_dispatch: {rust_disp}"
    );
    assert_eq!(
        rust_disp["result"]["structuredContent"]["next"],
        node_disp["result"]["structuredContent"]["next"],
        "map_dispatch next parity"
    );

    let node_sub = node.call_tool(
        "map_submit",
        &json!({
            "map": node_map_dir,
            "batch": "main",
            "notes": ["checked login route"],
            "read": ["src/app.js"]
        }),
    );
    let rust_sub = rust.call_tool(
        "map_submit",
        &json!({
            "map": rust_map_dir,
            "batch": "main",
            "notes": ["checked login route"],
            "read": ["src/app.js"]
        }),
    );
    assert!(
        node_sub["result"]["isError"].is_null(),
        "node map_submit: {node_sub}"
    );
    assert!(
        rust_sub["result"]["isError"].is_null(),
        "rust map_submit: {rust_sub}"
    );
    assert_eq!(
        rust_sub["result"]["structuredContent"]["missing"],
        node_sub["result"]["structuredContent"]["missing"],
        "map_submit missing parity"
    );
    assert_eq!(
        rust_sub["result"]["structuredContent"]["complete"],
        node_sub["result"]["structuredContent"]["complete"],
        "map_submit complete parity"
    );

    let node_status = node.call_tool("map_status", &json!({ "map": node_map_dir }));
    let rust_status = rust.call_tool("map_status", &json!({ "map": rust_map_dir }));
    assert!(
        node_status["result"]["isError"].is_null(),
        "node map_status: {node_status}"
    );
    assert!(
        rust_status["result"]["isError"].is_null(),
        "rust map_status: {rust_status}"
    );

    let rust_report = rust.call_tool(
        "map_report",
        &json!({
            "map": rust_map_dir,
            "summary": "Surface map complete.",
            "findings": []
        }),
    );
    assert!(
        rust_report["result"]["isError"].is_null(),
        "rust map_report: {rust_report}"
    );
    let idx = rust_report["result"]["structuredContent"]["index"]
        .as_str()
        .expect("map index.html path");
    assert!(
        fs::metadata(idx).expect("index.html metadata").len() > 1000,
        "embedded security-map/index.html must be emitted"
    );
}

fn assert_surface_map_parity(
    node: &mut McpClient,
    rust: &mut McpClient,
    node_repo: &str,
    rust_repo: &str,
) {
    let node_start = node.call_tool("map_start", &json!({ "repo": node_repo }));
    let rust_start = rust.call_tool("map_start", &json!({ "repo": rust_repo }));
    assert!(node_start["result"]["isError"].is_null());
    assert!(rust_start["result"]["isError"].is_null());
    let node_map_dir = node_start["result"]["structuredContent"]["map"]
        .as_str()
        .expect("node map dir");
    let rust_map_dir = rust_start["result"]["structuredContent"]["map"]
        .as_str()
        .expect("rust map dir");
    assert!(
        rust_map_dir.contains(".potato-map"),
        "rust map path should use .potato-map: {rust_map_dir}"
    );

    let ep_args = |map_dir: &str| {
        json!({
            "map": map_dir,
            "entry_points": [{
                "kind": "route",
                "trigger": "POST /login",
                "registration": "src/app.js:1",
                "exposure": "public",
                "handler": "src/app.js:1"
            }],
            "principals": [{ "id": "anonymous", "label": "Anonymous" }]
        })
    };
    let node_add_ep = node.call_tool("map_entrypoints_add", &ep_args(node_map_dir));
    let rust_add_ep = rust.call_tool("map_entrypoints_add", &ep_args(rust_map_dir));
    assert!(
        node_add_ep["result"]["isError"].is_null(),
        "node map_entrypoints_add: {node_add_ep}"
    );
    assert!(
        rust_add_ep["result"]["isError"].is_null(),
        "rust map_entrypoints_add: {rust_add_ep}"
    );

    let node_plan = node.call_tool("map_plan", &json!({ "map": node_map_dir }));
    let rust_plan = rust.call_tool("map_plan", &json!({ "map": rust_map_dir }));
    assert!(
        node_plan["result"]["isError"].is_null(),
        "node map_plan: {node_plan}"
    );
    assert!(
        rust_plan["result"]["isError"].is_null(),
        "rust map_plan: {rust_plan}"
    );

    assert_map_dispatch_submit_report_parity(node, rust, node_map_dir, rust_map_dir);
}

#[test]
fn potato_review_workflow_differential_parity_against_node_reference() {
    if skip_node_differential() {
        return;
    }

    let node_repo = create_fixture_git_repo();
    let rust_repo = create_fixture_git_repo();
    let node_repo_str = node_repo.path().to_str().expect("utf-8").to_owned();
    let rust_repo_str = rust_repo.path().to_str().expect("utf-8").to_owned();

    let mut node = McpClient::spawn(
        ServerKind::PotatoReview,
        Implementation::NodeReference,
        node_repo.path(),
    );
    let mut rust = McpClient::spawn(
        ServerKind::PotatoReview,
        Implementation::RustBinary,
        rust_repo.path(),
    );

    let (n_run, r_run) =
        assert_review_start_and_status(&mut node, &mut rust, &node_repo_str, &rust_repo_str);
    assert_repo_inspection_parity(&mut node, &mut rust, &n_run, &r_run);
    assert_findings_and_report_parity(&mut node, &mut rust, &n_run, &r_run);
    assert_entrypoints_scan_parity(&mut node, &mut rust, &node_repo_str, &rust_repo_str);
    assert_depth_scan_parity(&mut node, &mut rust, &node_repo_str, &rust_repo_str);
    assert_surface_map_parity(&mut node, &mut rust, &node_repo_str, &rust_repo_str);

    let _ = node.close();
    let _ = rust.close();
}

fn assert_loopback_http_and_confinement(url: &str) {
    let after_scheme = url.trim_start_matches("http://");
    let (addr, path) = after_scheme
        .split_once('/')
        .map_or((after_scheme, "/"), |(a, p)| (a, p));
    let req_path = if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("/{path}")
    };
    let mut stream = TcpStream::connect(addr).expect("connect to loopback report server");
    write!(
        stream,
        "GET {req_path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
    )
    .expect("write HTTP request");
    let mut response = String::new();
    stream
        .read_to_string(&mut response)
        .expect("read HTTP response");
    assert!(
        response.starts_with("HTTP/1.1 200"),
        "expected HTTP 200 from loopback server, got: {}",
        response.lines().next().unwrap_or_default()
    );
    assert!(response.contains("Potato Security Review Report"));

    let slug_prefix = req_path.trim_end_matches('/');
    for bad_path in [
        format!("{slug_prefix}//etc/passwd"),
        format!("{slug_prefix}/../run.json"),
        format!("{slug_prefix}/%2e%2e/run.json"),
    ] {
        let mut bad_stream = TcpStream::connect(addr).expect("connect for confinement test");
        write!(
            bad_stream,
            "GET {bad_path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
        )
        .expect("write bad HTTP request");
        let mut bad_resp = String::new();
        bad_stream
            .read_to_string(&mut bad_resp)
            .expect("read bad HTTP response");
        assert!(
            bad_resp.starts_with("HTTP/1.1 403"),
            "expected HTTP 403 for {bad_path}, got: {}",
            bad_resp.lines().next().unwrap_or_default()
        );
    }
}

#[test]
fn potato_review_runs_standalone_with_native_search_and_loopback_http() {
    let repo = create_fixture_git_repo();
    let isolated_cwd = tempfile::tempdir().expect("isolated cwd");
    let bin = find_rust_binary(ServerKind::PotatoReview);

    // Run from an empty directory with POTATO_RG=none (and VIBE_SURFACE unset
    // for local CLI/Desktop mode) so native ignore+grep-searcher, embedded
    // security-map/index.html, and open_report loopback HTTP are verified.
    let mut cmd = Command::new(&bin);
    cmd.current_dir(isolated_cwd.path())
        .env("POTATO_RG", "none")
        .env_remove("VIBE_SURFACE")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut client = McpClient::spawn_command(&mut cmd);
    let init = client.initialize();
    assert_eq!(init["result"]["serverInfo"]["name"], "potato-review");

    let repo_str = repo.path().to_str().expect("utf-8");
    let start = client.call_tool(
        "start_review",
        &json!({ "repo": repo_str, "base": "HEAD~1" }),
    );
    let run_dir = start["result"]["structuredContent"]["run"]
        .as_str()
        .expect("run dir")
        .to_owned();

    // Native grep-searcher (no external rg binary)
    let search = client.call_tool(
        "repo_search",
        &json!({ "run": run_dir, "pattern": "hardcoded-secret" }),
    );
    assert_eq!(search["result"]["structuredContent"]["matches"], 1);

    // Reset + fail + submit state transitions
    let fail = client.call_tool(
        "file_fail",
        &json!({ "run": run_dir, "file": "src/app.js", "reason": "transient error" }),
    );
    assert!(fail["result"]["isError"].is_null());
    let reset = client.call_tool(
        "reset_file",
        &json!({ "run": run_dir, "file": "src/app.js" }),
    );
    assert!(reset["result"]["isError"].is_null());
    let sub = client.call_tool(
        "file_submit",
        &json!({ "run": run_dir, "file": "src/app.js", "summary": "clean" }),
    );
    assert!(sub["result"]["isError"].is_null());

    // Generate report and serve it via open_report on 127.0.0.1:<ephemeral>
    let rep = client.call_tool("review_report", &json!({ "run": run_dir }));
    assert!(rep["result"]["isError"].is_null());

    let open = client.call_tool("open_report", &json!({ "run": run_dir }));
    assert!(
        open["result"]["isError"].is_null(),
        "open_report failed: {open}"
    );
    let url = open["result"]["structuredContent"]["url"]
        .as_str()
        .expect("loopback url");
    assert!(
        url.starts_with("http://127.0.0.1:"),
        "open_report must bind to 127.0.0.1 loopback: {url}"
    );
    assert_loopback_http_and_confinement(url);

    let _ = client.close();
}
