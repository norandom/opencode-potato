//! Differential parity test harness comparing the reference Node.js MCP
//! servers (`server/iac/index.mjs`, `server/generated/index.mjs`) against the
//! compiled Rust single binaries (`potato-iac-hardening`, `potato-review`) over stdio.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use serde_json::{Value, json};
use tempfile::TempDir;

/// Which MCP server pair is under test.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerKind {
    /// `potato-iac-hardening` vs `server/iac/index.mjs`.
    IacHardening,
    /// `potato-review` vs `server/generated/index.mjs`.
    PotatoReview,
}

impl ServerKind {
    /// Binary name of the Rust server (without platform `.exe` suffix).
    #[must_use]
    pub const fn rust_binary_name(self) -> &'static str {
        match self {
            Self::IacHardening => "potato-iac-hardening",
            Self::PotatoReview => "potato-review",
        }
    }

    /// Environment variable override for the Rust binary path.
    #[must_use]
    pub const fn bin_env_var(self) -> &'static str {
        match self {
            Self::IacHardening => "POTATO_IAC_HARDENING_BIN",
            Self::PotatoReview => "POTATO_REVIEW_BIN",
        }
    }

    /// Path to the reference Node.js `.mjs` server relative to the repository root.
    #[must_use]
    pub const fn node_script_rel(self) -> &'static str {
        match self {
            Self::IacHardening => "vibe-security/vibe-security/server/iac/index.mjs",
            Self::PotatoReview => "vibe-security/vibe-security/server/generated/index.mjs",
        }
    }
}

/// Which implementation to spawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Implementation {
    /// Reference Node.js `.mjs` server.
    NodeReference,
    /// Compiled Rust binary.
    RustBinary,
}

/// Returns the `rust/` workspace root directory.
///
/// # Panics
///
/// Panics if the `rust/` workspace directory cannot be canonicalized.
#[must_use]
pub fn rust_workspace_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("rust workspace root must exist")
}

/// Returns the repository root directory (parent of `rust/`).
///
/// # Panics
///
/// Panics if `rust/` has no parent directory.
#[must_use]
pub fn repo_root() -> PathBuf {
    rust_workspace_dir()
        .parent()
        .expect("rust/ must have a parent repository root")
        .to_path_buf()
}

/// Returns the shared `IaC` characterization fixtures directory.
#[must_use]
pub fn iac_fixtures_dir() -> PathBuf {
    rust_workspace_dir().join("parity/iac/fixtures")
}

/// Returns the shared `IaC` characterization fixtures directory as a clean
/// absolute path string (stripping Windows `\\?\` verbatim prefixes so both
/// Node.js and Rust servers see an identical path).
///
/// # Panics
///
/// Panics if the fixtures directory cannot be canonicalized or is not UTF-8.
#[must_use]
pub fn iac_fixtures_path_string() -> String {
    let canonical = iac_fixtures_dir()
        .canonicalize()
        .expect("canonicalize iac fixtures");
    let s = canonical.to_str().expect("utf-8 fixture path");
    #[cfg(windows)]
    {
        s.strip_prefix(r"\\?\").unwrap_or(s).to_owned()
    }
    #[cfg(not(windows))]
    {
        s.to_owned()
    }
}

/// Returns the protocol probe JSONL corpus path.
#[must_use]
pub fn protocol_probes_path() -> PathBuf {
    rust_workspace_dir().join("parity/protocol-probes.jsonl")
}

/// Returns `true` when Node.js differential tests should be skipped.
///
/// Live Node differential tests are skipped when:
/// - `PARITY_SKIP_NODE=1` (or `true`) is explicitly set, OR
/// - the optional local upstream reference `.mjs` servers under `vibe-security/`
///   are not present in the checkout (for example, in clean CI checkouts where
///   `vibe-security/` is gitignored).
///
/// Standalone single-binary tests, schema tests, and golden tests always run.
#[must_use]
pub fn skip_node_differential() -> bool {
    if env::var("PARITY_SKIP_NODE").is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true")) {
        return true;
    }
    let root = repo_root();
    let has_iac = root
        .join(ServerKind::IacHardening.node_script_rel())
        .is_file();
    let has_review = root
        .join(ServerKind::PotatoReview.node_script_rel())
        .is_file();
    !(has_iac && has_review)
}

/// Locates the compiled Rust binary for `kind`.
///
/// Resolution order:
/// 1. Explicit env override (`POTATO_IAC_HARDENING_BIN` / `POTATO_REVIEW_BIN`).
/// 2. Ancestor directories of `std::env::current_exe()` (handles both Cargo
///    `target/<profile>/deps` and Cargo `target/<profile>/build/<pkg>/<hash>/out`
///    as well as `--target <triple>` layouts).
/// 3. `<CARGO_TARGET_DIR or rust/target>/<debug|release>/<bin>`.
///
/// # Panics
///
/// Panics if the binary cannot be found on disk.
#[must_use]
pub fn find_rust_binary(kind: ServerKind) -> PathBuf {
    if let Ok(explicit) = env::var(kind.bin_env_var()) {
        let p = PathBuf::from(explicit);
        assert!(
            p.is_file(),
            "{} points to missing binary: {}",
            kind.bin_env_var(),
            p.display()
        );
        return p;
    }

    let file_name = format!("{}{}", kind.rust_binary_name(), env::consts::EXE_SUFFIX);

    if let Ok(exe) = env::current_exe() {
        for ancestor in exe.ancestors().skip(1) {
            let candidate = ancestor.join(&file_name);
            if candidate.is_file() {
                return candidate;
            }
            if ancestor.file_name().is_some_and(|n| n == "target") {
                break;
            }
        }
    }

    let target_dir = env::var_os("CARGO_TARGET_DIR")
        .map_or_else(|| rust_workspace_dir().join("target"), PathBuf::from);
    let profile = if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    };
    let candidate = target_dir.join(profile).join(&file_name);
    assert!(
        candidate.is_file(),
        "Rust binary {} not found at {} (run `cargo build --workspace` or set {})",
        kind.rust_binary_name(),
        candidate.display(),
        kind.bin_env_var()
    );
    candidate
}

/// Returns the path to the reference Node.js `.mjs` server script.
///
/// # Panics
///
/// Panics if the reference script does not exist.
#[must_use]
pub fn find_node_server(kind: ServerKind) -> PathBuf {
    let path = repo_root().join(kind.node_script_rel());
    assert!(
        path.is_file(),
        "Reference Node server not found at {}",
        path.display()
    );
    path
}

fn build_command(kind: ServerKind, imp: Implementation, cwd: &Path) -> Command {
    let mut cmd = match imp {
        Implementation::NodeReference => {
            let script = find_node_server(kind);
            let mut c = Command::new("node");
            c.arg(script);
            c
        }
        Implementation::RustBinary => Command::new(find_rust_binary(kind)),
    };
    cmd.current_dir(cwd)
        .env("VIBE_SURFACE", "work")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

/// Interactive line-delimited JSON-RPC 2.0 client over stdio.
pub struct McpClient {
    child: Option<Child>,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
}

impl McpClient {
    /// Spawns `kind` under `imp` with `cwd` as its working directory.
    ///
    /// # Panics
    ///
    /// Panics if spawning the child process fails.
    #[must_use]
    pub fn spawn(kind: ServerKind, imp: Implementation, cwd: &Path) -> Self {
        let mut cmd = build_command(kind, imp, cwd);
        Self::spawn_command(&mut cmd)
    }

    /// Spawns from a caller-configured [`Command`] (for example with a stripped
    /// environment or isolated temp directory).
    ///
    /// # Panics
    ///
    /// Panics if spawning fails or pipes are missing.
    #[must_use]
    pub fn spawn_command(cmd: &mut Command) -> Self {
        let mut child = cmd.spawn().expect("failed to spawn MCP server process");
        let stdin = child.stdin.take().expect("child stdin must be piped");
        let stdout = child.stdout.take().expect("child stdout must be piped");
        Self {
            child: Some(child),
            stdin: Some(stdin),
            stdout: BufReader::new(stdout),
            next_id: 1,
        }
    }

    /// Sends one JSON-RPC request and returns the parsed response frame.
    ///
    /// # Panics
    ///
    /// Panics if writing fails, EOF is reached unexpectedly, or stdout contains non-JSON.
    pub fn request(&mut self, method: &str, params: &Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        let req = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        let stdin = self.stdin.as_mut().expect("stdin already closed");
        writeln!(stdin, "{req}").expect("write JSON-RPC request");
        stdin.flush().expect("flush JSON-RPC request");

        let mut line = String::new();
        let n = self
            .stdout
            .read_line(&mut line)
            .expect("read JSON-RPC response line");
        assert!(
            n > 0,
            "unexpected EOF from MCP server waiting for response to {method} (id={id})"
        );
        serde_json::from_str(&line).unwrap_or_else(|e| {
            panic!("non-JSON output on stdout for {method} (id={id}): {e}; raw={line:?}")
        })
    }

    /// Sends `initialize` with protocol `2025-11-25` and returns the response frame.
    pub fn initialize(&mut self) -> Value {
        self.request(
            "initialize",
            &json!({
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": { "name": "parity-harness", "version": "1.0" }
            }),
        )
    }

    /// Sends `tools/list` and returns the response frame.
    pub fn tools_list(&mut self) -> Value {
        self.request("tools/list", &json!({}))
    }

    /// Sends `tools/call` for `name` with `arguments` and returns the response frame.
    pub fn call_tool(&mut self, name: &str, arguments: &Value) -> Value {
        self.request(
            "tools/call",
            &json!({ "name": name, "arguments": arguments }),
        )
    }

    /// Closes stdin, waits for the server to exit cleanly, and returns stderr text.
    ///
    /// # Panics
    ///
    /// Panics if the server exits with a non-zero exit code.
    #[must_use]
    pub fn close(mut self) -> String {
        drop(self.stdin.take());
        let child = self.child.take().expect("child already closed");
        let output = child.wait_with_output().expect("wait for MCP server exit");
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        assert!(
            output.status.success(),
            "MCP server exited with {:?}; stderr:\n{stderr}",
            output.status
        );
        stderr
    }
}

impl Drop for McpClient {
    fn drop(&mut self) {
        drop(self.stdin.take());
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// Pipes raw JSONL `payload` into the server's stdin, closes stdin, asserts clean
/// exit, and returns every stdout line.
///
/// # Panics
///
/// Panics if spawning fails or the server exits non-zero.
#[must_use]
pub fn pipe_raw_lines(kind: ServerKind, imp: Implementation, payload: &str) -> Vec<String> {
    let mut cmd = build_command(kind, imp, &env::temp_dir());
    let mut child = cmd.spawn().expect("spawn MCP server for raw probe");
    child
        .stdin
        .take()
        .expect("piped stdin")
        .write_all(payload.as_bytes())
        .expect("write raw JSONL payload");
    let output = child.wait_with_output().expect("wait for probe exit");
    assert!(
        output.status.success(),
        "{kind:?}/{imp:?} exited with {:?}; stderr: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("valid UTF-8 stdout");
    stdout.lines().map(ToOwned::to_owned).collect()
}

/// Indexes a `tools/list` response into a deterministic `name -> tool JSON` map.
///
/// # Panics
///
/// Panics if `response` is not a valid `tools/list` result.
#[must_use]
pub fn index_tools_list(response: &Value) -> BTreeMap<String, Value> {
    let tools = response
        .get("result")
        .and_then(|r| r.get("tools"))
        .and_then(Value::as_array)
        .expect("tools/list must return result.tools array");
    let mut out = BTreeMap::new();
    for tool in tools {
        let name = tool
            .get("name")
            .and_then(Value::as_str)
            .expect("tool must have string name")
            .to_owned();
        let prev = out.insert(name.clone(), tool.clone());
        assert!(prev.is_none(), "duplicate tool name in tools/list: {name}");
    }
    out
}

/// Creates a deterministic temporary Git repository with two commits suitable
/// for differential `sunfire-review` / `potato-review` testing.
///
/// # Panics
///
/// Panics if `git` fails or filesystem operations fail.
#[must_use]
pub fn create_fixture_git_repo() -> TempDir {
    let dir = tempfile::tempdir().expect("create temp git repo");
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .args(args)
            .current_dir(dir.path())
            .env("GIT_AUTHOR_NAME", "Parity Test")
            .env("GIT_AUTHOR_EMAIL", "parity@example.com")
            .env("GIT_COMMITTER_NAME", "Parity Test")
            .env("GIT_COMMITTER_EMAIL", "parity@example.com")
            .env("GIT_AUTHOR_DATE", "2026-01-01T00:00:00Z")
            .env("GIT_COMMITTER_DATE", "2026-01-01T00:00:00Z")
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };

    git(&["init", "-b", "main"]);
    git(&["config", "core.autocrlf", "false"]);
    fs::create_dir_all(dir.path().join("src")).expect("create src/");
    fs::write(
        dir.path().join("src/app.js"),
        "export function login(req) {\n  const user = req.body.user;\n  return db.query(\"SELECT * FROM users WHERE name = \" + user);\n}\n",
    )
    .expect("write src/app.js");
    fs::write(
        dir.path().join("src/auth.js"),
        "export function verifyToken(token) {\n  return token === \"hardcoded-secret\";\n}\n",
    )
    .expect("write src/auth.js");
    git(&["add", "."]);
    git(&["commit", "-m", "initial commit"]);

    fs::write(
        dir.path().join("src/app.js"),
        "export function login(req) {\n  const user = req.body.user;\n  console.log(user);\n  return db.query(\"SELECT * FROM users WHERE name = \" + user);\n}\n",
    )
    .expect("update src/app.js");
    git(&["add", "."]);
    git(&["commit", "-m", "add request logging"]);

    dir
}
