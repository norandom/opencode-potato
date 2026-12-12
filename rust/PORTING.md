# Porting notes

How the Rust port in `rust/` maps to the reference servers in
`vibe-security/vibe-security/server/`, what was kept, what was changed on
purpose, and how each piece was verified. Each task group adds its section.

The reference is only available as minified bundles, so behavior was
established by probing the running servers, not by reading their source.

## 1. Transport and tool registry (`mcp-core`, group 1)

### API mapping

| Reference (TypeScript SDK and servers) | Rust |
|---|---|
| `new McpServer({ name, version })` | `ServerInfo::new(name, version)` passed to `run_stdio` |
| `server.registerTool(name, { title, description, inputSchema }, handler)` | `ToolRegistry::register(Tool::new(..).with_title(..), handler)` |
| Handler returns `{ content, structuredContent }` | `Ok(ToolOutput::new(text, value))` |
| Handler throws `McpError(InvalidParams, ..)` | `Err(McpError::invalid_arguments(tool, issues))` |
| Handler throws `Error(message)` | `Err(McpError::execution(message))` |
| A group of tools registered together | `impl Workflow`, added with `ToolRegistry::with_workflow` |
| `@modelcontextprotocol/sdk` stdio transport | `serve(server, registry, reader, writer)`; `run_stdio` wraps `stdin`/`stdout` |

`McpError::Io` and `McpError::Json` convert with `?`, so handlers can use
ordinary I/O and `serde_json` calls; both are reported like a thrown `Error`.

### Preserved behavior

Each item was observed on both reference servers and is covered by a unit
test, a verbatim frame from the reference, or both.

- **Framing.** One JSON message per line on `stdout`; nothing else is written
  there. Exit code 0 at EOF.
- **Admission.** These are ignored with no response and no log line: invalid
  JSON, a non-object, `jsonrpc` other than the string `"2.0"`, a non-string
  `method`, an `id` that is neither a string nor a safe integer (so `1.5`,
  `null`, `true` and `2^63 - 1` are dropped), and `params` that are not an
  object.
- **Notifications.** A message without an `id` is neither answered nor run,
  including `tools/call`. There is no initialization gate: `tools/list` is
  answered before `initialize`.
- **Key order.** Success frames are `{"result":..,"jsonrpc":"2.0","id":..}`;
  error frames are `{"jsonrpc":"2.0","id":..,"error":{"code":..,"message":..}}`.
  `serde_json` is built with `preserve_order` for this, and tool output will
  rely on it too.
- **Ids** are echoed in the form sent: `"str"`, `-3`, and `2.0` or `1e3` as `2`
  and `1000`.
- **`initialize`.** Negotiates `2025-11-25`, `2025-06-18`, `2025-03-26`,
  `2024-11-05`, `2024-10-07` and falls back to the latest. Reports
  `capabilities: {"tools":{"listChanged":true}}`.
- **Methods.** `ping` returns `{}`. `tools/list` ignores `cursor`. Everything
  else, including `logging/setLevel`, `resources/list` and `prompts/list`, is
  `-32601 "Method not found"`.
- **Malformed protocol parameters** (`initialize` without an object, a
  non-string `protocolVersion` or `name`, `arguments` that is not a record)
  are a JSON-RPC `-32603` error whose message is a pretty-printed JSON array
  of `{expected, code, path, message}` issues. All issues of a request are
  reported at once, in schema key order.
- **Tool failures are always tool results** with `isError: true`, never
  protocol errors:
  - unknown tool: `MCP error -32602: Tool <name> not found`
  - bad arguments: `MCP error -32602: Input validation error: Invalid arguments for tool <tool>: <issues>`
  - a thrown error: its message, verbatim

### Deliberate differences

- **Response order.** The reference dispatches messages concurrently and
  answers in completion order. The port handles requests one at a time and
  answers in arrival order, so tools that write state files cannot interleave.
  A client that pipelines requests sees the same frames in a different order.
- **Stderr.** On a failed tool call the reference prints
  `<server>: <tool> ERROR <ms>ms`. The port logs through `tracing` at `debug`
  level instead; `stderr` is not part of the protocol.
- **Nested protocol validation.** `capabilities` and `clientInfo` must be
  objects, but their contents are not checked. A request with, say,
  `clientInfo: {}` is accepted where the reference rejects it with an issue
  for `name` and `version`. Real clients do not send this.

### Verification

Run from `rust/`:

| Command | Result |
|---|---|
| `cargo fmt --all --check` | clean |
| `cargo clippy --workspace --all-targets --all-features -- -D warnings` | clean |
| `cargo test --workspace` | 29 passed |
| `cargo build --release --workspace` | two binaries, 1.29 MB each |
| Protocol differential, debug and release binaries | 21 frames, byte-identical to the reference |

`rust/parity/protocol-probes.jsonl` holds the 38 probe lines. 21 are answered;
the rest must be ignored. To repeat the differential check, run the file
through both servers, drop the `tools/list` frame (the reference lists its
tools, the port has none until group 2), sort, and diff:

```sh
node vibe-security/vibe-security/server/iac/index.mjs < rust/parity/protocol-probes.jsonl \
  | grep -v '"tools":\[' | sort > /tmp/reference.txt
rust/target/release/potato-iac-hardening < rust/parity/protocol-probes.jsonl \
  | grep -v '"tools":\[' | sort > /tmp/port.txt
diff /tmp/reference.txt /tmp/port.txt
```

The output is sorted because of the response-order difference above.

## 2. `potato-iac-hardening` MCP server (group 2)

### API mapping

| Reference (`server/iac/index.mjs`) | Rust (`crates/potato-iac-hardening/src/`) |
|---|---|
| `web-tree-sitter` + `tree-sitter-hcl.wasm` | `hcl_parser.rs` (statically linked `tree-sitter` + `tree-sitter-hcl`, plus `parse_tf_json`) |
| `yaml` (`parseAllDocuments` + `LineCounter` + `WeakMap`) | `k8s_parser.rs` (`saphyr` + `saphyr-parser`, `MarkedYaml`, merge key `<<`, `List` unwrapping, per-doc recovery) |
| Workspace confinement & walk (`FC`, `BC`, `KC`) | `scanner.rs` (`resolve_target`, `walk_directory`, `read_confined_file`, `UserFacingError`) |
| HCL expression evaluator & ~45 builtins (`pe`, `IG`, `C`, `Ue`) | `eval.rs` (`eval_expr`, `EvalValue`, `UnknownValue`, `ResourceRef`, `TriState`, `ModuleResolver`) |
| Terraform model (`NS`, `WC`, `YG`, `nH`, `CS`, `oH`, `zS`, `su`) | `tf_model.rs` (`build_tf_model`, `TfModel`, `BodyView`, `EvalState`, module arena) |
| `iac_inventory` (`KS`, `Ij`, `cJ`, `xj`) | `inventory.rs` (`scan_workspace`, `build_inventory`, `prefix_output_paths`) |
| Finding catalog, collector & helpers (`au`, `eg`, `Sr`, `jS`, `co`) | `rules/mod.rs` (`ALL_CHECKS`, `FindingCollector`, `RuleContext`, shared predicates) |
| 28 AWS rules (`QC`, `lj`, `zH`) | `rules/aws.rs` (21 non-IAM rules) + `rules/aws_iam.rs` (7 IAM/RES/remote-module rules) |
| 26 GCP rules (`pj`, `fj`) | `rules/gcp.rs` (non-IAM + `google_*_iam_*` + `data.google_iam_policy`) |
| 20 Kubernetes rules + TF `kubernetes_*` adapter (`$j`, `oJ`, `HH`) | `rules/k8s.rs` (`run_k8s_rules`, `from_tf_k8s`, `body_view_to_yaml_map`) |
| `iac_check` engine & coverage (`Pj`, `fJ`) | `engine.rs` (`run_iac_check`, `build_coverage`, `cap_check_size`) |
| Tool registration & Zod validation (`GS.registerTool`) | `tools.rs` (`IacWorkflow`, `build_registry`) + `mcp_core::Tool::{with_annotations, with_execution, with_output_schema}` |

### Preserved behavior

- **74 checks in exact order** (`AWS`: 28, `GCP`: 26, `K8S`: 20) with exact severities, titles, `verify` prompts, `severity_note` overrides, `set_aside` entries (capped at 40), `unread_policies` entries (capped at 40), `coverage` table, `counts`, `how_to_use`, `notes`, and 95,000-character output capping (`truncated` / `omitted_findings`).
- **Full HCL expression resolution**: literals, variable defaults, `terraform.tfvars` / `*.auto.tfvars` / multi-tfvars option sets, `locals`, string/heredoc templates with `__IAC_U<n>__` partial tracking, `jsonencode`/`jsondecode`/`yamldecode`/`file`/`fileexists`/`templatefile`, `aws_iam_policy_document` and `google_iam_policy` data sources, `count` (including `count = 0` disabled-unresolved), `for_each`, `dynamic` blocks, and local module call chains.
- **Strict argument validation** on known fields (`path`, `workspace`, `checks`, `severity_min`) with reference wording (`Invalid input: ...`, `Too big: ...`, `Invalid option: ...`, joined by `\n`); unknown keys are ignored (matching Zod). (This corrects the earlier Group 1 note that probed unknown keys `scope`/`severity`.)
- **Workspace confinement**: blocks `..` escapes, NUL bytes, relative `workspace`, missing folders, file paths, and symbolic links with verbatim reference errors.
- **`.tf.json` / `.tfvars.json` handling**: `hcl_parser::parse_tf_json` is implemented and unit-tested, while `scanner` / `iac_inventory` / `iac_check` preserve the reference behavior of listing `.tf.json` and `.tfvars.json` as unparsed in `out_of_scope` / `notes` for exact differential parity.

### Deliberate differences

- **`tools/list` array order**: `mcp-core::ToolRegistry` emits tools sorted by name (`iac_check`, `iac_inventory`) rather than registration order (`iac_inventory`, `iac_check`). Each individual tool definition (`name`, `title`, `description`, `inputSchema`, `annotations`, `execution`, `outputSchema`) is byte-identical to the reference.
- **YAML syntax error wording**: malformed YAML documents record the same 1-based line numbers and preserve valid sibling documents in multi-document files, while error message text comes from `saphyr` rather than the JS `yaml` library.
- **Linux static target**: Linux release builds will target **musl** (`x86_64-unknown-linux-musl` / `aarch64-unknown-linux-musl`, configured in task `4.2`). `potato-iac-hardening` depends only on pure Rust crates plus pure-C `tree-sitter`/`tree-sitter-hcl` (no C++, no dynamic C libraries).

### Test mapping & verification

Characterization corpus: `rust/parity/iac/fixtures/` (`aws/`, `gcp/`, `k8s/`, `edge_cases/`) + golden outputs in `rust/parity/iac/golden/` (`tools_list.json`, `inventory_all.json`, `inventory_aws.json`, `check_all.json`, `check_aws_iam.json`, `check_high.json`) firing all **74/74** checks (150 findings, 5 `set_aside`, 1 `unread_policies`).

Run from `rust/`:

| Command | Result |
|---|---|
| `cargo fmt --all --check` | clean |
| `cargo clippy --workspace --all-targets --all-features -- -D warnings` | clean (zero `unsafe`, zero `unwrap()` in `src/`) |
| `cargo doc --workspace --no-deps --quiet` | clean |
| `cargo test --workspace` | 58 passed (29 `mcp-core`, 28 `potato-iac-hardening` unit, 1 `stdio_binary` integration) |
| `cargo build --release --workspace` | `potato-iac-hardening` 4.0 MB, `potato-review` 1.8 MB |
| Protocol differential (`rust/parity/protocol-probes.jsonl`) | 21/21 frames byte-identical to reference |
| Live IaC differential (10 `iac_inventory`/`iac_check`/error calls) | 10/10 frames byte-identical to reference |

## 3. `potato-review` MCP server (group 3)

### API mapping

| Reference (`server/generated/index.mjs`) | Rust (`crates/potato-review/src/`) |
|---|---|
| Run/unit/entrypoint/map JSON persistence | `state.rs` (`RunId`, `FindingId`, `EntrypointId`, `RunMode`, `FileStatus`, `Severity`, atomic `write_json_atomic` via `tempfile::NamedTempFile`, `confine_path`) |
| `git` subprocess helpers | `git.rs` (`top_level`, `head_commit`, `diff_name_status`, `diff_file`, `ls_files`) |
| Tool definitions & schemas (32 tools) | `schemas.rs` (embeds `rust/parity/review/golden/tools_list.json` via `include_str!`) |
| `repo_read`, `repo_list`, `repo_search`, `file_diff` | `repo.rs` (`RepoWorkflow`, native `ignore` + `grep-regex` + `grep-searcher` with `POTATO_RG` override) |
| `start_review`, `review_status`, `reset_file`, `start_scan`, `select_files`, `dispatch`, `batch_instructions`, `scan_record` | `review.rs` (`ReviewWorkflow`) |
| `entrypoints_{add,list,replace,delete,submit}`, `findings_{add,list,replace,delete}`, `file_submit`, `file_fail` | `records.rs` (`RecordsWorkflow`) |
| `map_{start,entrypoints_add,plan,dispatch,submit,status,report}` | `surface_map.rs` (`SurfaceMapWorkflow`, embeds `crates/potato-review/assets/security-map/index.html` via `include_str!`) |
| `review_report`, `open_report` | `report.rs` (`ReportWorkflow`: Markdown, SARIF 2.1.0, HTML) + `http_server.rs` (`ReportServer` on `127.0.0.1:0`) |
| Binary entry point | `lib.rs` (`build_registry`) + `main.rs` |

### Complete 32-tool argument schemas (`*` = required)

All 32 tool `inputSchema`, `annotations`, `execution`, and `outputSchema` definitions are embedded from `rust/parity/review/golden/tools_list.json` and verified byte-for-byte against `node server/generated/index.mjs` in `rust/tests/parity/tests/review_parity.rs`.

| Workflow | Tool | Parameters (`*` = required) |
|---|---|---|
| `RepoWorkflow` (4) | `repo_read` | `run*`: string, `path*`: string, `start`: integer, `end`: integer, `compact`: boolean, `reviewing`: string |
| | `repo_list` | `run*`: string, `path`: string, `glob`: string, `reviewing`: string |
| | `repo_search` | `run*`: string, `pattern*`: string, `path`: string, `files`: array, `glob`: string, `fixed`: boolean, `ignore_case`: boolean, `output`: string, `context`: integer, `offset`: integer, `max_results`: integer, `reviewing`: string |
| | `file_diff` | `run*`: string, `path*`: string, `reviewing`: string |
| `ReviewWorkflow` (8) | `start_review` | `repo*`: string, `mode`: string, `base`: string, `paths`: array, `max_files`: integer |
| | `review_status` | `run*`: string |
| | `reset_file` | `run*`: string, `file`: string, `unfinished`: boolean |
| | `start_scan` | `repo*`: string, `paths`: array, `strategy`: string, `max_files`: integer, `parallel`: integer |
| | `select_files` | `run*`: string, `allow_fallback`: boolean, `flagged`: array |
| | `dispatch` | `run*`: string, `agents*`: array, `failed`: array |
| | `batch_instructions` | `run*`: string, `batch*`: string |
| | `scan_record` | `run*`: string, `read`: array, `findings`: array |
| `RecordsWorkflow` (11) | `entrypoints_add` | `run*`: string, `items*`: array, `reviewing`: string |
| | `entrypoints_list` | `run*`: string, `file`: string, `reviewing`: string |
| | `entrypoints_replace` | `run*`: string, `id*`: integer, `item*`: object, `reviewing`: string |
| | `entrypoints_delete` | `run*`: string, `id*`: integer, `reviewing`: string |
| | `entrypoints_submit` | `run*`: string, `summary*`: string, `shared_files`: array, `reviewing`: string |
| | `findings_add` | `run*`: string, `file*`: string, `findings*`: array |
| | `findings_list` | `run*`: string, `file`: string |
| | `findings_replace` | `run*`: string, `file*`: string, `id*`: integer, `finding*`: object |
| | `findings_delete` | `run*`: string, `file*`: string, `id*`: integer, `reason`: string |
| | `file_submit` | `run*`: string, `file*`: string, `summary*`: string, `rechecked`: boolean |
| | `file_fail` | `run*`: string, `file*`: string, `reason*`: string |
| `SurfaceMapWorkflow` (7) | `map_start` | `repo*`: string, `paths`: array, `scope`: string, `mode`: string |
| | `map_entrypoints_add` | `map*`: string, `entry_points`: array, `guards`: array, `principals`: array, `role_model`: array, `privileged_clients`: array |
| | `map_plan` | `map*`: string |
| | `map_dispatch` | `map*`: string, `agents*`: array, `failed`: array |
| | `map_submit` | `map*`: string, `batch*`: string, `rows`: array, `candidates`: array, `not_reviewed`: array, `notes`: array, `read`: array |
| | `map_status` | `map*`: string |
| | `map_report` | `map*`: string, `title`: string, `system_context`: string, `summary*`: string, `assets`: array, `findings*`: array, `candidates`: array, `open_questions`: array, `rows`: array, `coverage`: object |
| `ReportWorkflow` (2) | `review_report` | `run*`: string |
| | `open_report` | `run*`: string |

### Preserved quirks

- **Remote surface guard (`VIBE_SURFACE=work`)**: `open_report` returns `isError: true` (`"open_report works only in local CLI/Desktop mode, on the user's machine."`) and `review_report` omits the loopback `url` field when `VIBE_SURFACE=work` is set.
- **Entry-point immutability**: `entrypoints_add` / `entrypoints_submit` reject modifications once entry points are finalized.
- **Map planning prerequisite**: `map_report` returns an error if `map_plan` has not been run yet.
- **Review status & coverage arrays**: `review_status` and `review_report.coverage` report `in_progress`, `pending`, `failed`, `timeout`, and `skipped` as arrays of repository-relative paths, and `review_report.counts` emits `{critical, high, medium, low}` in severity order.
- **Path confinement**: `repo_read`, `repo_list`, `repo_search`, and `file_diff` canonicalize and reject `..` traversal and symlink escapes with `isError: true`.

### Deliberate differences (intentional `sunfire` → `potato` renames & runtime improvements)

- **Server identity**: `sunfire-review` → **`potato-review`** (`v0.1.0`).
- **Ripgrep override env var**: `SUNFIRE_RG` → **`POTATO_RG`**; when unset or `"none"`, `repo_search` uses native Rust `ignore` + `grep-regex` + `grep-searcher` without requiring an external `rg` executable.
- **Run/map storage folders**: `.sunfire/runs/` → **`.potato-review/`**, `.sunfire/maps/` → **`.potato-map/`**.
- **Report branding**: Markdown (`# Potato Security Review Report`, `# Potato Attack Surface Map`), SARIF 2.1.0 (`tool.driver.name: "potato-review"`), HTML (`<title>Potato Security Review Report</title>`).
- **Embedded HTML asset**: `security-map/index.html` is compiled into the binary via `include_str!`; no runtime lookup on disk is required.
- **Loopback HTTP server**: `open_report` binds `127.0.0.1:0` directly via `tokio::net::TcpListener` with zero external HTTP framework dependencies.
- **`tools/list` ordering**: Sorted deterministically by tool name via `mcp_core::ToolRegistry`.

## 4. Differential parity harness & verification (group 4)

### Test mapping

| Coverage area | Reference / corpus | Rust test(s) |
|---|---|---|
| Stdio framing, admission, protocol errors, `initialize`, `ping`, unknown methods | `rust/parity/protocol-probes.jsonl` (38 probes, 21 responses) | `crates/mcp-core` (29 unit tests) + `tests/parity/tests/protocol_parity.rs` (2 live Node vs Rust tests for both servers) |
| HCL parsing, `.tf.json`, YAML multi-doc & error recovery, directory confinement | `rust/parity/iac/fixtures/` (`aws/`, `gcp/`, `k8s/`, `edge_cases/`) | `crates/potato-iac-hardening` (`hcl_parser`, `k8s_parser`, `eval`, `scanner`, `inventory`, `tools` unit tests) |
| All 74 IaC rules (28 AWS, 26 GCP, 20 K8S), filters, side tables, error handling | Live `node server/iac/index.mjs` + `rust/parity/iac/golden/*.json` | `crates/potato-iac-hardening` (`rules::{aws_iam,gcp,k8s}`, `engine`, `tests/stdio_binary.rs`) + `tests/parity/tests/iac_parity.rs` (2 tests: live differential + zero-env standalone) |
| All 32 `potato-review` schemas, review/scan/entrypoints/findings/surface-map workflows, Markdown/SARIF/HTML reports, `open_report` loopback HTTP | Live `node server/generated/index.mjs` + `rust/parity/review/golden/*.json` | `crates/potato-review` (`state`, `git`, `http_server`, `tests/stdio_binary.rs`) + `tests/parity/tests/review_parity.rs` (3 tests: 32-tool schema parity, full live differential workflows, standalone `POTATO_RG=none` + loopback HTTP) |

### Parity issues caught and fixed by `rust/tests/parity`

1. `start_review` emitted `"mode": "changes"` instead of `"base"` (`RunMode::Base` in `state.rs` / `review.rs`).
2. `review_status` and `review_report.coverage` emitted integer counts instead of path arrays for `in_progress`/`pending`/`failed`/`timeout`/`skipped` (`review.rs`, `report.rs`).
3. `repo_read` read `from`/`to` instead of the advertised schema parameters `start`/`end` (`repo.rs`; now accepts `start`/`end` with `from`/`to` fallback).
4. `findings_add` required `title` instead of the canonical schema fields `vulnerability`/`cwe`/`reasoning`; `entrypoints_add` read `kind`/`name`/`notes` instead of `type`/`route`/`description` (`records.rs`).
5. `review_report.counts` included an extra `"info": 0` key and alphabetical key ordering instead of `{critical, high, medium, low}` (`report.rs`).
6. `http_server::handle_connection` read only a single `TcpStream::read` chunk without looping until `\r\n\r\n` or calling `shutdown()`, which caused `ECONNRESET` on fragmented HTTP requests under `--release` (`http_server.rs`).

### Verification (Group 4)

Run from `rust/`:

| Command | Result |
|---|---|
| `cargo fmt --all --check` | clean |
| `cargo clippy --workspace --all-targets --all-features -- -D warnings` | clean (zero `unsafe`, zero warnings) |
| `cargo doc --workspace --no-deps --quiet` | clean |
| `cargo test --workspace` | 69 passed, 0 failed (29 `mcp-core`, 28 `potato-iac-hardening` unit + 1 `stdio_binary`, 3 `potato-review` unit + 1 `stdio_binary`, 7 `parity` differential & standalone) |
| `cargo build --release --workspace` | `potato-iac-hardening` 4.0 MB, `potato-review` 3.7 MB (verified via `POTATO_IAC_HARDENING_BIN` / `POTATO_REVIEW_BIN` parity run) |
| Standalone zero-dep smoke (`env -i`, empty dir, no Node/`.wasm`/`index.html`) | passed for both release binaries; `ldd` confirms only standard libc/libm/libgcc_s (no external dynamic C/C++ libs) |
| Cross-platform CI & release workflow (`.github/workflows/rust-release.yml`) | YAML validated; covers `lint`, `test` (Linux/macOS/Windows), and 7 release targets (`x86_64`/`aarch64` Linux `musl` & `gnu`, `x86_64`/`aarch64` macOS, `x86_64` Windows MSVC) with static musl checks, standalone smoke tests, archives, and `SHA256SUMS.txt` |

### Cross-platform & static musl notes

- `rust/.cargo/config.toml` enables `-C target-feature=+crt-static` for `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl`.
- `rust/tests/parity` strips Windows verbatim `\\?\` prefixes before passing workspace paths to MCP servers, configures `git config core.autocrlf false` in fixture repos, and avoids Unix-only `env_clear()` on Windows (`PATH=""` instead).

## 5. OpenCode V2 plugin (`opencode-potato`, group 5)

### Package & module layout (`opencode-plugin/`)

| File / Directory | Purpose |
|---|---|
| `opencode-plugin/package.json` | ESM package `opencode-potato` (`type: "module"`, `exports: { ".": "./src/index.ts" }`, `@opencode/plugin@^2.3.0`, `engines.node >=22.18.0`) |
| `opencode-plugin/src/options.ts` | Defensive parser for `ctx.options`: `disabledServers`, `binaries`, `binaryDir`, `potatoRg` (plus `POTATO_RG` and `environment.POTATO_RG` aliases), with non-throwing warnings |
| `opencode-plugin/src/binaries.ts` | OS/arch target resolver (`linux-x64`, `linux-arm64`, `darwin-arm64`, `darwin-x64`, `win32-x64` + `.exe`), `~/` and relative-path resolution, POSIX `X_OK` / Windows `R_OK` executable validation, precedence `disabledServers` > `binaries` override > `binaryDir` > bundled `bin/<platform>-<arch>/` |
| `opencode-plugin/src/skills.ts` | YAML frontmatter parser (LF/CRLF, quoted strings, `disable-model-invocation` & `metadata.opencode/autoinvoke`) and loader for all 7 bundled security skills (`Skill.ID.make`, `Skill.Name.make`, `Skill.Info.fields.path.make`) |
| `opencode-plugin/src/index.ts` | `Plugin.define({ id: "potato", async setup(ctx) })` registering resolved local stdio MCP servers (`Mcp.LocalConfig` with `protocol: "legacy"`, `POTATO_RG` environment pass-through for `potato-review`), all 7 skills via `ctx.skill.transform`, local knowledge reference `potato-knowledge` via `ctx.reference.transform`, diagnostic error logging without registering broken servers, and unload cleanup |
| `opencode-plugin/assets/{skills,knowledge}/` | Verbatim bundled copies of all 7 skills (+ `iac-vulnerability-scanning/references/`) and `review-method` + `severity-scale` knowledge docs (upstream `vibe-security/` left unmodified; verified byte-identical via `diff -rq`) |
| `opencode-plugin/scripts/{stage-binaries,sync-assets,verify-opencode}.mjs` | Helpers to stage local Rust release binaries into `bin/<platform>-<arch>/`, sync verbatim assets, and verify live loading against an isolated `opencode serve` instance |
| `opencode-plugin/test/{binaries,skills,plugin}.test.ts` | 33 unit and integration tests covering manifest, `@opencode/plugin/host` resolution, options, binary validation, frontmatter parsing, and `setup(ctx)` transforms/cleanup |

### Verification (Group 5)

Run from `opencode-plugin/`:

| Command | Result |
|---|---|
| `npm run typecheck` (`tsc --noEmit`) | clean (exit 0) |
| `npm test` (`node --test test/*.test.ts`) | 33 passed, 0 failed (exit 0) |
| `npm run verify:opencode` (`opencode v2.3.0` isolated `opencode serve`) | 4/4 passed: `opencode.jsonc`, `opencode.jsonc` with `disabledServers`, `opencode.jsonc` with missing binary override skipped cleanly, and `.opencode/plugins/` auto-discovery — all verifying `plugin=potato(active)`, expected Rust MCP servers `connected`, 7/7 skills, and `potato-knowledge` reference |
| `diff -rq vibe-security/vibe-security/skills opencode-plugin/assets/skills` + knowledge | byte-identical (`ASSETS_IDENTICAL`) |

Run from `rust/`:

| Command | Result |
|---|---|
| `cargo fmt --all --check` | clean |
| `cargo clippy --workspace --all-targets --all-features -- -D warnings` | clean |
| `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --quiet` | clean |
| `cargo test --workspace` | 73 passed, 0 failed |

## 6. Feature-level validation remediation & final verification (`/kiro-validate-impl`)

Integration validation surfaced 7 local defects across `potato-review`, `potato-iac-hardening` Windows path handling, differential test coverage, and CI; all were fixed and re-verified:

1. **Loopback HTTP path confinement (`potato-review/src/http_server.rs`)**: Rejects extra leading slashes (`GET /<slug>//etc/passwd`), backslashes, NUL bytes, malformed/traversal percent-escapes (`%2e%2e`, `%2f`), non-`GET`/`HEAD` methods (`405`), and symlinks; delegates file resolution to `state::confine_path` with canonical `base_dir` verification (`403 Forbidden`).
2. **Schema-conforming integer record IDs (`potato-review/src/{state,records}.rs`)**: `FindingId(u64)` and `EntrypointId(u64)` serialize as 1-based positive integers matching `tools_list.json`, while `MapEntrypointId(String)` retains `EP-<n>` string IDs for attack-surface maps. `entrypoints_{replace,delete}` and `findings_{replace,delete}` require positive integers (`>= 1`); `entrypoints_list` honors optional `file` filtering; `findings_list` makes `file` optional; `findings_delete` records dropped reasons.
3. **`map_submit` & `map_dispatch` contract parity (`potato-review/src/surface_map.rs`)**: `map_submit` requires `map` + `batch`, makes `rows` optional, persists `notes` arrays, `candidates`, `not_reviewed`, and `read`, and computes per-batch `missing` / `complete`. `map_dispatch` validates `agents` and honors `failed` retries.
4. **Full optional parameter wiring & safe `POTATO_RG` invocation (`potato-review/src/{repo,review,git,lib}.rs`)**:
   - `repo_search` passes `--` before `pattern` to prevent flag injection (`--secret`, `-e`, etc.), normalizes Windows `\` and `\\?\` prefixes cleanly, and supports `fixed`, `ignore_case`, `glob`, `files`, `output` (`lines`/`files`/`count`), `context`, `offset`, and `max_results`.
   - `repo_list` supports `glob`; `repo_read` supports `compact`; `start_review` supports `mode`/`paths`/`max_files`; `reset_file` supports `unfinished: true` retry planning; `start_scan` supports `paths`/`strategy`/`max_files`/`parallel`; `select_files` supports `flagged`/`allow_fallback`; `dispatch` validates `agents` & `failed`; `scan_record` records `read` and `findings`.
   - All blocking `potato-review` workflow handlers execute on `tokio::task::spawn_blocking` so subprocesses (`git`, `rg`) never block `ReportServer`.
   - `RunId::generate` adds an atomic sequence suffix to prevent same-millisecond collisions.
5. **Exact tool names in `McpError::invalid_arguments`**: Replaced module strings (`"repo"`, `"review"`, `"records"`, `"map"`, `"report"`) with the exact MCP tool name in every `potato-review` handler.
6. **Windows `\\?\` verbatim path normalization (`potato-iac-hardening/src/scanner.rs`, `potato-review/src/{state,git}.rs`)**: Strips `\\?\` and `\\?\UNC\` verbatim prefixes after `fs::canonicalize` so absolute in-workspace paths and parity error messages work cleanly on Windows.
7. **Expanded differential parity & plugin CI (`rust/tests/parity/tests/review_parity.rs`, `.github/workflows/rust-release.yml`)**: Added live Node-vs-Rust differential assertions for `findings_{replace,delete}`, `entrypoints_{list(file),replace,delete}`, `reset_file(unfinished: true)`, `scan_record`, `select_files(flagged/allow_fallback)`, `repo_list(glob)`, `repo_read(compact)`, `repo_search` (`-secret` fixed, `ignore_case`+`glob`, `output=files/count`), `map_dispatch`, `map_submit`, exact tool-name errors, and loopback HTTP `403` traversal rejection; added cross-platform `plugin-test` job (`ubuntu-latest`, `macos-latest`, `windows-latest`) in `.github/workflows/rust-release.yml`.


