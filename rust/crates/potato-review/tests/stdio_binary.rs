//! End-to-end stdio integration tests for the `potato-review` binary.

use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

use serde_json::{Value, json};

fn init_git_repo() -> tempfile::TempDir {
    let tmp = tempfile::tempdir().expect("tempdir");
    let git = |args: &[&str]| {
        let st = Command::new("git")
            .args(args)
            .current_dir(tmp.path())
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .status()
            .expect("git");
        assert!(st.success(), "git {args:?} failed");
    };
    git(&["init", "-b", "main"]);
    std::fs::create_dir_all(tmp.path().join("src")).expect("mkdir");
    std::fs::write(
        tmp.path().join("src/app.js"),
        "export function login(req) {\n  return db.query(req.body.user);\n}\n",
    )
    .expect("write");
    git(&["add", "."]);
    git(&["commit", "-m", "initial"]);

    std::fs::write(
        tmp.path().join("src/app.js"),
        "export function login(req) {\n  console.log(req.body.user);\n  return db.query(req.body.user);\n}\n",
    )
    .expect("write");
    git(&["add", "."]);
    git(&["commit", "-m", "add log"]);
    tmp
}

#[test]
fn potato_review_stdio_end_to_end() {
    let repo = init_git_repo();
    let bin = env!("CARGO_BIN_EXE_potato-review");

    let mut child = Command::new(bin)
        .env("VIBE_SURFACE", "work")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn potato-review");

    let mut stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let mut reader = BufReader::new(stdout);

    let mut next_id = 1u64;
    let mut rpc = |method: &str, params: Value| -> Value {
        let id = next_id;
        next_id += 1;
        let req = json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params });
        writeln!(stdin, "{req}").expect("write req");
        stdin.flush().expect("flush");
        let mut line = String::new();
        reader.read_line(&mut line).expect("read resp");
        serde_json::from_str(&line).expect("parse resp")
    };

    let init = rpc(
        "initialize",
        json!({
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": { "name": "test", "version": "1.0" }
        }),
    );
    assert_eq!(init["result"]["serverInfo"]["name"], "potato-review");

    let list = rpc("tools/list", json!({}));
    let tools = list["result"]["tools"].as_array().expect("tools array");
    assert_eq!(tools.len(), 32, "must expose all 32 tools");

    let repo_str = repo.path().to_string_lossy().into_owned();
    let start = rpc(
        "tools/call",
        json!({ "name": "start_review", "arguments": { "repo": repo_str, "base": "HEAD~1" } }),
    );
    assert!(start["result"]["isError"].is_null());
    let run_dir = start["result"]["structuredContent"]["run"]
        .as_str()
        .expect("run dir")
        .to_owned();

    let read_res = rpc(
        "tools/call",
        json!({ "name": "repo_read", "arguments": { "run": run_dir, "path": "src/app.js", "from": 1, "to": 10 } }),
    );
    assert!(
        read_res["result"]["structuredContent"]["text"]
            .as_str()
            .unwrap_or_default()
            .contains("db.query")
    );

    let trav = rpc(
        "tools/call",
        json!({ "name": "repo_read", "arguments": { "run": run_dir, "path": "../etc/passwd" } }),
    );
    assert_eq!(trav["result"]["isError"], true);

    let search = rpc(
        "tools/call",
        json!({ "name": "repo_search", "arguments": { "run": run_dir, "pattern": "db\\.query" } }),
    );
    assert_eq!(search["result"]["structuredContent"]["matches"], 1);

    verify_findings_and_report(&mut rpc, &run_dir);
    verify_surface_map(&mut rpc, &repo_str);
    verify_scope_dialogue(&mut rpc, repo.path());

    drop(stdin);
    let status = child.wait().expect("wait");
    assert!(status.success());
}

fn verify_findings_and_report(rpc: &mut impl FnMut(&str, Value) -> Value, run_dir: &str) {
    let add_f = rpc(
        "tools/call",
        json!({
            "name": "findings_add",
            "arguments": {
                "run": run_dir,
                "file": "src/app.js",
                "findings": [{
                    "title": "SQL injection",
                    "severity": "high",
                    "confidence": "high",
                    "line": 3,
                    "cwe_id": 89,
                    "summary": "Unsanitized user input in query"
                }]
            }
        }),
    );
    assert_eq!(add_f["result"]["structuredContent"]["count"], 1);

    let submit = rpc(
        "tools/call",
        json!({ "name": "file_submit", "arguments": { "run": run_dir, "file": "src/app.js", "summary": "done" } }),
    );
    assert_eq!(submit["result"]["structuredContent"]["findings"], 1);

    let report = rpc(
        "tools/call",
        json!({ "name": "review_report", "arguments": { "run": run_dir } }),
    );
    assert_eq!(report["result"]["structuredContent"]["counts"]["high"], 1);
    let md_path = report["result"]["structuredContent"]["files"]["markdown"]
        .as_str()
        .expect("md path");
    assert!(
        std::fs::read_to_string(md_path)
            .expect("read md")
            .contains("Potato Security Review Report")
    );
}

fn verify_surface_map(rpc: &mut impl FnMut(&str, Value) -> Value, repo_str: &str) {
    let map_start = rpc(
        "tools/call",
        json!({ "name": "map_start", "arguments": { "repo": repo_str } }),
    );
    let map_dir = map_start["result"]["structuredContent"]["map"]
        .as_str()
        .expect("map dir")
        .to_owned();
    let _ = rpc(
        "tools/call",
        json!({
            "name": "map_entrypoints_add",
            "arguments": {
                "map": map_dir,
                "entry_points": [{ "kind": "http", "trigger": "POST /login", "exposure": "public", "handler": "src/app.js:1" }]
            }
        }),
    );
    let _ = rpc(
        "tools/call",
        json!({ "name": "map_plan", "arguments": { "map": map_dir } }),
    );
    let map_sub = rpc(
        "tools/call",
        json!({
            "name": "map_submit",
            "arguments": {
                "map": map_dir,
                "batch": "main",
                "rows": [{ "id": "EP-1", "status": "ok" }],
                "notes": ["checked login route"]
            }
        }),
    );
    assert!(
        map_sub["result"]["isError"].is_null(),
        "map_submit failed: {map_sub}"
    );
    let map_rep = rpc(
        "tools/call",
        json!({ "name": "map_report", "arguments": { "map": map_dir, "summary": "All reviewed.", "findings": [] } }),
    );
    let idx_path = map_rep["result"]["structuredContent"]["index"]
        .as_str()
        .expect("index path");
    assert!(std::fs::metadata(idx_path).expect("index exists").len() > 1000);
}

fn verify_scope_dialogue(rpc: &mut impl FnMut(&str, Value) -> Value, repo: &std::path::Path) {
    // The existing fixture contains one tracked file under src.
    let folder = repo.join("notes");
    std::fs::create_dir(&folder).expect("create notes");
    for i in 0..41 {
        std::fs::write(folder.join(format!("{i}.txt")), "").expect("empty note");
    }
    assert!(
        Command::new("git")
            .args(["add", "notes"])
            .current_dir(repo)
            .status()
            .expect("stage notes")
            .success()
    );
    std::fs::write(folder.join("untracked.txt"), "").expect("untracked note");

    let response = rpc(
        "tools/call",
        json!({
            "name": "start_scan", "arguments": {"repo": repo, "paths": ["notes"]}
        }),
    );
    let preview = &response["result"]["structuredContent"];
    assert_eq!(preview["tracked_total"], 42);
    assert_eq!(preview["outside_scope"], 1);
    assert_eq!(preview["eligible"], 41);
    assert_eq!(preview["folder_counts"], json!({"notes": 41}));
    assert_eq!(preview["folders"], json!(["notes"]));
    assert_eq!(preview["ask"], true);
    let text = response["result"]["content"][0]["text"]
        .as_str()
        .expect("prompt");
    assert!(text.contains(preview["estimate"].as_str().expect("estimate")));
    assert!(text.contains("up to 40 of 41"));
    assert!(text.contains("ASK FIRST"));

    let adjusted = rpc(
        "tools/call",
        json!({
            "name": "start_scan", "arguments": {"repo": repo, "paths": ["src"], "parallel": 0}
        }),
    );
    let preview = &adjusted["result"]["structuredContent"];
    assert_eq!(preview["parallel"], 1);
    assert_eq!(preview["ask"], true);
    assert_eq!(
        preview["adjustments"],
        json!(["parallel requested 0, effective 1"])
    );
}
