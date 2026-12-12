# Design Document

## Overview
This design specifies the architecture for porting the two Node.js/WASM MCP servers in `vibe-security` (`server/generated/index.mjs` → `potato-review`, and `server/iac/index.mjs` → `iac-hardening`) into a Cargo workspace producing self-contained native binaries for Windows, Linux, and macOS.

### Goals
- **Zero-dependency single binaries**: Eliminate Node.js, `.mjs` bundles, `.wasm` runtime files, and external HTML asset lookups.
- **Native Tree-sitter**: Compile `tree-sitter` and `tree-sitter-hcl` C grammars directly into `iac-hardening` via Rust crates.
- **Drop-in MCP parity**: Preserve exact tool names, JSON schemas, response shapes, and error semantics from `ai.mistral.vibe/mcp-manifest.json`.
- **Cross-platform reliability**: Consistent path normalization, `git` invocation, and loopback HTTP serving on Windows, Linux, and macOS.

### Non-Goals
- Redesigning the MCP tool surface or changing skill prompts.
- Supporting HTTP/SSE MCP transports (both servers are stdio-only).

## Architecture

### Workspace Layout
```
rust/
├── Cargo.toml                  # Workspace manifest
├── crates/
│   ├── mcp-core/               # Shared stdio JSON-RPC 2.0 + MCP server framework (or rmcp wrapper)
│   ├── iac-hardening/          # Binary: iac-hardening (tree-sitter-hcl + YAML + 74 rules)
│   └── potato-review/         # Binary: potato-review (32 tools + git + search + reports + HTTP)
└── tests/
    └── parity/                 # Differential test harness (Node .mjs vs Rust binaries)
```

### Technology Stack & Key Crates
| Concern | Rust Crate / Approach | Rationale |
|---|---|---|
| MCP stdio server | `rmcp` (official Rust MCP SDK) or lightweight JSON-RPC 2.0 over `tokio::io::stdin/stdout` + `schemars` | Exact schema control matching `mcp-manifest.json`, zero stdout pollution |
| Async runtime | `tokio` (`rt-multi-thread`, `io-std`, `net`, `process`, `fs`) | Required for async stdio + concurrent local HTTP server (`open_report`) |
| HCL parsing | `tree-sitter` + `tree-sitter-hcl` | Native C grammar statically compiled via `cc`; replaces `web-tree-sitter.wasm` + `tree-sitter-hcl.wasm` |
| YAML parsing | `saphyr` or `yaml-rust2` (with span/line tracking) | Multi-document Kubernetes YAML parsing with accurate line numbers |
| Repo search | `ignore` + `grep-regex` + `grep-searcher` (with optional `POTATO_RG` override) | Built-in ripgrep-grade search without requiring `rg` on PATH |
| Git integration | `tokio::process::Command::new("git")` | Preserves exact `git diff` / `git status` / `git rev-parse` semantics |
| HTTP report server | `axum` or `tiny_http` / `hyper` bound to `127.0.0.1:0` | Serves generated HTML reports and embedded `security-map/index.html` |
| Static assets | `include_str!("../../../vibe-security/vibe-security/server/pages/security-map/index.html")` | Zero runtime file dependencies |
| Serialization | `serde`, `serde_json`, `schemars` | Fast JSON-RPC, state persistence, SARIF 2.1.0 output |

## Components and Interfaces

### 1. `mcp-core` Crate
- **Responsibility**: Stdio JSON-RPC 2.0 framing (newline-delimited JSON), MCP lifecycle (`initialize`, `notifications/initialized`, `tools/list`, `tools/call`), structured tool response helper (`text` + structured payload), and strict `stderr`-only logging (`tracing-subscriber`).
- **Interface**:
  ```rust
  pub trait ToolHandler: Send + Sync {
      fn name(&self) -> &'static str;
      fn title(&self) -> &'static str;
      fn description(&self) -> &'static str;
      fn input_schema(&self) -> serde_json::Value;
      fn call(&self, args: serde_json::Value) -> BoxFuture<'_, ToolResult>;
  }
  ```

### 2. `iac-hardening` Binary (`v0.2.0`)
- **Modules**:
  - `scanner`: Walks target directories (respecting ignore rules, `.tf`, `.tf.json`, `.yaml`, `.yml`).
  - `hcl_parser`: Initializes `tree_sitter::Parser` with `tree_sitter_hcl::LANGUAGE`, extracts Terraform `resource`, `data`, `module`, `provider`, `variable`, `locals` blocks into an intermediate AST with exact 1-based line ranges and attribute maps. Also handles `.tf.json`.
  - `k8s_parser`: Parses multi-document YAML files with line-number tracking, classifies Kubernetes `apiVersion`/`kind`/`metadata`/`spec` objects, and records per-document parse errors without aborting.
  - `inventory`: Implements `iac_inventory` tool output.
  - `rules/`:
    - `aws.rs`: 28 rules (`AWS-NET-01` .. `AWS-KMS-01`), in the reference's `implemented_checks` order
    - `gcp.rs`: 26 rules (`GCP-GCE-01` .. `GCP-SQL-02`)
    - `k8s.rs`: 20 rules (`K8S-CTRL-01` .. `K8S-RBAC-03`)
  - `engine`: Runs applicable rules, deduplicates/sorts findings, formats `iac_check` response.

### 3. `potato-review` Binary (`v0.1.0`)
- **Modules**:
  - `state`: Run directory management (JSON state files for runs, files, entrypoints, findings, batches, surface maps, audit log). Atomic file writes (write temp + rename) for crash safety.
  - `git`: Thin wrapper around `git` CLI (`diff`, `status`, `rev-parse`, `ls-files`, `show`) with cross-platform path normalization (`/` separators).
  - `repo`: Path-confined `repo_read`, `repo_list`, `repo_search` (native `ignore`+`grep-searcher` with `POTATO_RG` override), `file_diff`.
  - `review`: `start_review`, `review_status`, `reset_file`, `start_scan`, `select_files`, `dispatch`, `batch_instructions`, `scan_record`.
  - `records`: `entrypoints_{add,list,replace,delete,submit}`, `findings_{add,list,replace,delete}`, `file_submit`, `file_fail`.
  - `surface_map`: `map_{start,entrypoints_add,plan,dispatch,submit,status,report}`.
  - `report`: Markdown, SARIF 2.1.0, and standalone HTML report generators (embedding `security-map/index.html` and review viewer template).
  - `http_server`: On-demand loopback HTTP server (`127.0.0.1:0`) for `open_report` serving report artifacts cleanly until process exit.

## Cross-Compilation & Packaging Strategy

### Tree-sitter C Compilation Across Targets
`tree-sitter` and `tree-sitter-hcl` compile C source files (`parser.c`, `scanner.c`) via the `cc` crate in `build.rs`:
- **Windows (`x86_64-pc-windows-msvc`)**: Built natively on `windows-latest` GitHub Actions runner with MSVC toolchain. Produces `potato-review.exe` and `iac-hardening.exe`.
- **Linux (`x86_64-unknown-linux-gnu` / `musl`, `aarch64-unknown-linux-gnu`)**: Built on `ubuntu-latest` (using `musl-tools` or `zigbuild`/`cross` for static musl and aarch64). Produces `potato-review` and `iac-hardening`.
- **macOS (`aarch64-apple-darwin`, `x86_64-apple-darwin`)**: Built on `macos-latest` with Xcode Clang (`cc` handles both architectures natively). Produces `potato-review` and `iac-hardening` (optionally `lipo`'d into universal binaries).

### Plugin Integration (`opencode-potato` OpenCode V2 Plugin)
In addition to standalone binaries, the project ships an OpenCode V2 plugin (`opencode-plugin/`):
```
opencode-plugin/
├── package.json            # name: "opencode-potato", exports: { ".": "./src/index.ts" }, dep: "@opencode/plugin"
├── src/
│   ├── index.ts            # Plugin.define({ id: "potato", async setup(ctx) { ... } })
│   ├── binaries.ts         # OS/arch binary resolver (bundled bin/<target>/ or ctx.options override)
│   └── skills.ts           # Loads and registers the 7 SKILL.md definitions
├── assets/
│   ├── skills/             # Bundled vibe-security skills (7 SKILL.md + iac references)
│   └── knowledge/          # Bundled review-method & severity-scale docs
└── bin/                    # Platform binaries (or optional platform-specific npm optionalDependencies)
    ├── linux-x64/{potato-review,iac-hardening}
    ├── linux-arm64/{potato-review,iac-hardening}
    ├── darwin-arm64/{potato-review,iac-hardening}
    ├── darwin-x64/{potato-review,iac-hardening}
    └── win32-x64/{potato-review.exe,iac-hardening.exe}
```
- **MCP registration**: `setup(ctx)` resolves the two platform binaries and registers them via `ctx.mcp.transform((editor) => { editor.set("potato-review", { type: "local", command: [sunfireBin] }); editor.set("iac-hardening", { type: "local", command: [iacBin] }); })`.
- **Skill registration**: `ctx.skill.transform` registers all 7 security skills with `Skill.ID.make(...)` and `Skill.Name.make(...)`.
- **Reference registration**: `ctx.reference.transform` registers `assets/knowledge` as a local reference (`{ type: "local", path: knowledgeDir }`).
- **Installation**: Users add `"opencode-potato"` (or a local path `./opencode-plugin`) to `plugins` in `opencode.json(c)`, or drop it into `.opencode/plugins/`.

## Error Handling & Security
- **Path confinement**: All repository and IaC file reads canonicalize and verify paths stay within the requested workspace root (blocking `..` traversal and symlink escapes).
- **Stdout hygiene**: `stdout` is exclusively owned by the MCP stdio writer; panics and logs go to `stderr`.
- **Graceful parse failures**: Malformed HCL or YAML files emit structured diagnostics in tool output rather than panicking.

## Testing Strategy
1. **Unit tests**: HCL AST extraction, YAML multi-doc line tracking, each of the 74 IaC rules (positive + negative fixtures), `potato-review` state machine transitions, SARIF schema validation.
2. **Differential parity tests**: Spawns `node server/iac/index.mjs` vs `iac-hardening` and `node server/generated/index.mjs` vs `potato-review` on shared fixture repos, comparing `tools/list` schemas and `tools/call` outputs.
3. **Cross-platform CI**: Runs `cargo test` and smoke-tests the compiled single binaries on `ubuntu-latest`, `macos-latest`, and `windows-latest`.
