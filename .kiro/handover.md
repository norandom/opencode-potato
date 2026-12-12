# Handover — `rust-mcp-port` (`opencode-potato`)

## Workflow Rule
- Execute **one task group per session** (Groups 1 → 5 in `.kiro/specs/rust-mcp-port/tasks.md`).
- At the end of each task group: verify `cargo fmt --all --check`, `cargo clippy --workspace --all-targets --all-features -- -D warnings`, and `cargo test --workspace` (run from `rust/`), update `rust/PORTING.md` and this file, save the `mmhmem` checkpoint, and **stop for session clear**.
- Use the `rust-port` and `rust-best-practices` skills while implementing.

## Current Status
- **Spec**: `.kiro/specs/rust-mcp-port/{spec.json,requirements.md,design.md,tasks.md}` — complete. Rule count is **74** (28 AWS, 26 GCP, 20 K8S).
- **Completed Task Groups**:
  - **Group 1** (`1.1`, `1.2`) — Cargo workspace, `mcp-core` transport and registry.
  - **Group 2** (`2.1`–`2.8`) — Complete `iac-hardening` server (`v0.2.0`) with native statically linked `tree-sitter` + `tree-sitter-hcl`, `saphyr` multi-doc Kubernetes YAML parser, full HCL expression evaluator, `iac_inventory`, and all 74 `iac_check` rules (28 AWS, 26 GCP, 20 K8S + Terraform `kubernetes_*`).
  - **Group 3** (`3.1`–`3.6`) — Complete `potato-review` server (`v0.1.0`) with all 32 tools across 5 composable `mcp_core::Workflow` modules (`repo`, `review`, `records`, `surface_map`, `report`), atomic JSON state store, `git` CLI wrapper, native `ignore` + `grep-searcher` (`POTATO_RG` override), Markdown/SARIF 2.1.0/HTML reports, embedded `security-map/index.html`, and `127.0.0.1:0` loopback HTTP server.
  - **Group 4** (`4.1`–`4.2`) — Differential parity test harness (`rust/tests/parity`: `protocol_parity`, `iac_parity`, `review_parity` — 7 tests comparing live Node.js `.mjs` servers vs Rust binaries + zero-dependency standalone verification), 6 real parity/release fixes in `potato-review` (`RunMode::Base`, `review_status`/`review_report.coverage` path arrays, `repo_read` `start`/`end`, canonical `findings_add`/`entrypoints_add` fields, severity counts keys, `http_server` fragmented HTTP header read + clean TCP shutdown), complete `rust/PORTING.md` (including all 32 tool schemas), `rust/.cargo/config.toml` static musl flags, and `.github/workflows/rust-release.yml` (7-target matrix + standalone smoke tests + SHA-256 checksums). All gates pass (`fmt`, `clippy -D warnings`, `cargo doc`, 69 workspace tests including release-binary parity, isolated `env -i` smoke test).
  - **Group 5** (`5.1`–`5.2`) — OpenCode V2 plugin package `opencode-potato` (`opencode-plugin/`): `package.json` (`exports: { ".": "./src/index.ts" }`, `@opencode/plugin@^2.3.0`), typed `ctx.options` parser (`src/options.ts`), OS/arch binary resolver (`src/binaries.ts`), YAML frontmatter & 7-skill loader (`src/skills.ts`), `Plugin.define({ id: "potato" })` entrypoint (`src/index.ts`) registering `potato-review` & `iac-hardening` (`Mcp.LocalConfig` with `protocol: "legacy"` and `POTATO_RG` pass-through), all 7 bundled security skills, and local reference `potato-knowledge` (`assets/knowledge/`), plus verbatim bundled assets (`assets/{skills,knowledge}/`), helper scripts (`scripts/{stage-binaries,sync-assets,verify-opencode}.mjs`), and `README.md`. Independently reviewed (`kiro-review` `APPROVED` for both `5.1` and `5.2`); `npm run typecheck`, `npm test` (33/33), `npm run verify:opencode` (4/4 live `opencode v2.3.0` checks including `opencode.jsonc`, `disabledServers`, missing binary override, and `.opencode/plugins/`), and all Rust gates (`fmt`, `clippy -D warnings`, 69 workspace tests) pass cleanly.
- **Next Step**: Feature-level validation (`/kiro-validate-impl rust-mcp-port`) remediated 7 local defects (HTTP path confinement in `http_server.rs`, integer `FindingId`/`EntrypointId` + `MapEntrypointId` schema parity, `map_submit`/`map_dispatch` & optional `potato-review` parameter wiring, `POTATO_RG` `--` flag-injection fix & `spawn_blocking`, exact tool names in `McpError::invalid_arguments`, Windows `\\?\` verbatim path normalization, expanded live parity tests, and `opencode-plugin` CI job in `.github/workflows/rust-release.yml`). All Rust (73/73 + 7/7 release parity + isolated `env -i` smoke) and plugin (typecheck + 33/33 + 4/4 live `opencode v2.3.0`) gates pass. Ready for git commit / push to execute cross-platform GitHub Actions runners (Windows/macOS/Linux musl & aarch64).

## Where Things Live
- `rust/Cargo.toml` — workspace, `[workspace.dependencies]`, `[workspace.lints]`, release profile. `serde_json` uses `preserve_order`; do not remove it (output key order depends on it).
- `rust/.cargo/config.toml` — static CRT linking (`+crt-static`) for `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl`.
- `rust/crates/mcp-core/src/` — `transport.rs`, `message.rs` (including `Tool` `annotations`/`execution`/`outputSchema`), `issues.rs`, `registry.rs`, `error.rs`, `logging.rs`.
- `rust/crates/iac-hardening/src/` — `hcl_parser.rs`, `k8s_parser.rs`, `scanner.rs`, `eval.rs`, `tf_model.rs`, `inventory.rs`, `rules/{mod,aws,aws_iam,gcp,k8s}.rs`, `engine.rs`, `tools.rs`, `main.rs`, plus `tests/stdio_binary.rs`.
- `rust/crates/potato-review/src/` — `state.rs`, `git.rs`, `schemas.rs`, `repo.rs`, `review.rs`, `records.rs`, `surface_map.rs`, `report.rs`, `http_server.rs`, `lib.rs`, `main.rs`, plus `tests/stdio_binary.rs`.
- `rust/tests/parity/` — workspace differential parity harness (`src/lib.rs`, `tests/{protocol_parity,iac_parity,review_parity}.rs`).
- `opencode-plugin/` — OpenCode V2 plugin `opencode-potato` (`package.json`, `tsconfig.json`, `README.md`, `src/{index,binaries,options,skills}.ts`, `assets/{skills,knowledge}/`, `bin/linux-x64/` staged local binaries, `scripts/{stage-binaries,sync-assets,verify-opencode}.mjs`, `test/{binaries,skills,plugin}.test.ts`).
- `.github/workflows/rust-release.yml` — cross-platform CI, differential parity tests (Linux/macOS/Windows), 7-target release build matrix, standalone smoke checks, and GitHub Release publishing.
- `rust/parity/review/golden/` — `initialize.json`, `tools_list.json` (all 32 tool schemas), `workflows.json`.
- `rust/parity/protocol-probes.jsonl` — protocol-level probe corpus.
- `rust/parity/iac/{fixtures,golden}/` — IaC characterization corpus firing all 74/74 checks + golden reference outputs.
- `rust/PORTING.md` — complete API mapping, 32-tool schemas, test mapping, preserved quirks, deliberate differences, OpenCode V2 plugin documentation, and verification results for groups 1–5.

## Key Decisions
- Port targets: `potato-review` (renamed from `sunfire-review`), `iac-hardening`, plugin `opencode-potato` (`id: "potato"`), `POTATO_RG` instead of `SUNFIRE_RG`.
- **Linux release target: `musl` for fully static binaries** (`x86_64-unknown-linux-musl` / `aarch64-unknown-linux-musl`, configured in `rust/.cargo/config.toml` and `.github/workflows/rust-release.yml`). Keep crate dependencies compatible with static musl linking (pure Rust or pure C via `cc`; avoid dynamic C/C++ libs).
- Requests are handled sequentially (arrival order); the reference answers in completion order. Deliberate difference, documented in `PORTING.md`.
- Tool failures are `isError` results in the reference's wording; JSON-RPC errors only for malformed protocol input and unknown methods.
- Composable `ToolRegistry` / `Workflow` API so custom workflows can be added later without touching transport code.
- OpenCode V2 plugin registers both Rust MCP servers with `Mcp.LocalConfig` (`protocol: "legacy"`) to skip OpenCode's `2026-07-28` probe overhead, registers `assets/knowledge` as local reference `"potato-knowledge"`, and preserves `vibe-security/` unmodified.

## Open Items
- Feature-level integration validation (`/kiro-validate-impl rust-mcp-port`) is ready to run in a fresh session.
- Optional non-blocking polish notes from Task 5.1/5.2 reviews: (1) if publishing an npm tarball with bundled binaries under `bin/`, add `.npmignore` or platform-specific `optionalDependencies` since `.gitignore` ignores `bin/*/*`; (2) in `src/skills.ts`, skipping indented lines under non-`metadata` YAML keys guards against future nested frontmatter blocks; (3) constructing fresh `Mcp.LocalConfig` / `Skill.Info` objects inside transform callbacks guards against downstream `editor.update` mutation on domain reloads.
- Cross-target CI builds for Windows/macOS/aarch64 musl will run on GitHub Actions runners when pushed.

## Resume Command
In a fresh session, read this file and `rust/PORTING.md`, then run `/kiro-validate-impl rust-mcp-port` for final GO/NO-GO feature validation.
