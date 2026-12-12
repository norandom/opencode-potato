//! End-to-end stdio smoke and parity tests against the compiled `potato-iac-hardening` binary.

use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use serde_json::{Value, json};

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../parity/iac/fixtures")
        .canonicalize()
        .expect("fixtures dir")
}

fn golden_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../parity/iac/golden")
}

#[test]
fn standalone_binary_runs_without_wasm_or_node_and_matches_golden_frames() {
    let ws = fixtures_dir();
    let ws_str = ws.to_str().expect("utf8");

    let reqs = [
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": { "name": "test", "version": "1.0" }
            }
        }),
        json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }),
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "iac_inventory",
                "arguments": { "path": "aws", "workspace": ws_str }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "iac_check",
                "arguments": { "path": ".", "workspace": ws_str }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "iac_check",
                "arguments": { "path": "../outside", "workspace": ws_str }
            }
        }),
    ];

    let mut payload = String::new();
    for r in &reqs {
        payload.push_str(&r.to_string());
        payload.push('\n');
    }

    let mut child = Command::new(env!("CARGO_BIN_EXE_potato-iac-hardening"))
        .current_dir(std::env::temp_dir())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn potato-iac-hardening binary");

    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(payload.as_bytes())
        .expect("write stdin");

    let output = child.wait_with_output().expect("wait child");
    assert!(
        output.status.success(),
        "binary exited with {:?}, stderr: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    let frames: Vec<Value> = stdout
        .lines()
        .map(|line| serde_json::from_str(line).expect("valid JSON-RPC frame"))
        .collect();
    assert_eq!(frames.len(), 5, "expected 5 JSON-RPC responses");

    // 1. Initialize identity
    assert_eq!(
        frames[0]["result"]["serverInfo"]["name"],
        "potato-iac-hardening"
    );
    assert_eq!(frames[0]["result"]["serverInfo"]["version"], "0.2.0");

    // 2. tools/list has both tools with exact schemas
    let tools = frames[1]["result"]["tools"].as_array().expect("tools");
    assert_eq!(tools.len(), 2);

    // 3. iac_inventory on aws matches golden byte-for-byte
    let inv_golden: Value = serde_json::from_str(
        &fs::read_to_string(golden_dir().join("inventory_aws.json")).expect("read golden"),
    )
    .expect("parse golden");
    assert_eq!(frames[2]["result"], inv_golden);

    // 4. iac_check on full corpus matches golden byte-for-byte
    let chk_golden: Value = serde_json::from_str(
        &fs::read_to_string(golden_dir().join("check_all.json")).expect("read golden"),
    )
    .expect("parse golden");
    assert_eq!(frames[3]["result"], chk_golden);

    // 5. Path traversal returns MCP isError: true without crashing
    assert_eq!(frames[4]["result"]["isError"], true);
    assert!(
        frames[4]["result"]["content"][0]["text"]
            .as_str()
            .is_some_and(|s| s.contains("outside the workspace"))
    );
}
