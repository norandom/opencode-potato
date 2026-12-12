# Requirements Document

## Introduction
Port the `vibe-security` plugin's two Node.js/WASM MCP servers (`sunfire-review` in `server/generated/index.mjs`, renamed to **`potato-review`**, and `iac-hardening` in `server/iac/index.mjs`) to native Rust single-file executables targeting Windows, Linux, and macOS. The Rust port eliminates the Node.js runtime requirement and external `.wasm` files (`web-tree-sitter.wasm`, `tree-sitter-hcl.wasm`) by compiling `tree-sitter` and `tree-sitter-hcl` natively into the binary, provides a clean modular architecture for adding custom workflows later, and packages everything as an OpenCode V2 plugin (`opencode-potato`).

## Boundary Context
- **In scope**:
  - Rust implementation of the `iac-hardening` MCP server (`v0.2.0`) with `iac_inventory` and `iac_check`, native `tree-sitter` + `tree-sitter-hcl` parsing for Terraform/HCL, native YAML parsing for Kubernetes manifests, and all 74 deterministic hardening rules (28 AWS, 26 GCP, 20 K8S).
  - Rust implementation of the **`potato-review`** MCP server (ported from `sunfire-review` `v0.1.0`) with all 32 MCP tools, modular workflow/tool registration for future custom workflows, run state persistence, `git` integration, repository file reading/listing/searching (`POTATO_RG`), Markdown/SARIF/HTML report generation, embedded `security-map/index.html` asset, and local loopback HTTP report server (`open_report`).
  - Cross-platform single-binary builds and release packaging for Windows (`x86_64-pc-windows-msvc`), Linux (`x86_64-unknown-linux-gnu` / `musl`, `aarch64-unknown-linux-gnu`), and macOS (`x86_64-apple-darwin`, `aarch64-apple-darwin`).
  - OpenCode V2 plugin packaging (`opencode-potato`) and parity verification harness against the existing `.mjs` servers.
- **Out of scope**:
  - Modifying the Markdown skills (`skills/*/SKILL.md`) or knowledge base files (`ai.mistral.vibe/knowledge/**`).
  - Adding new security rules beyond parity with the existing 74 IaC checks and 32 `sunfire-review` tools.
  - Replacing `git` with `libgit2` if shelling out to `git` preserves exact diff/status semantics (optional future optimization).
- **Adjacent expectations**:
  - Existing plugin consumers (Vibe Desktop, Vibe CLI, OpenCode, MCP clients) invoke the servers over MCP stdio (`stdin`/`stdout` JSON-RPC 2.0) and expect identical tool names, parameter schemas, and output structures as defined in `ai.mistral.vibe/mcp-manifest.json`.

## Requirements

### Requirement 1: MCP Protocol and Transport Parity
**Objective:** As an MCP client (Vibe Desktop/CLI or OpenCode), I want both Rust servers to speak standard MCP over stdio with identical tool definitions, so that they act as drop-in replacements for the Node.js `.mjs` servers.

#### Acceptance Criteria
1. When an MCP client connects over `stdin`/`stdout`, each server shall complete the MCP `initialize` handshake and advertise its server identity (`potato-review` v0.1.0 or `iac-hardening` v0.2.0) and tool capabilities.
2. When `tools/list` is called, each server shall return the exact tool names, descriptions, and JSON Schema input definitions matching `ai.mistral.vibe/mcp-manifest.json`.
3. When `tools/call` is invoked with valid arguments, the server shall return both human-readable `content` text and structured output matching the Node.js server contract.
4. If `tools/call` receives invalid arguments or encounters a domain error, then the server shall return an MCP tool error (`isError: true`) or JSON-RPC error without crashing or writing non-protocol output to `stdout`.
5. While running, all diagnostic logging shall be written exclusively to `stderr` so `stdout` remains a clean JSON-RPC 2.0 stream.

### Requirement 2: Native Tree-sitter HCL and YAML Parsing for `iac-hardening`
**Objective:** As a plugin user, I want `iac-hardening` to parse Terraform/HCL and Kubernetes YAML natively in Rust without external `.wasm` files or Node.js, so that the server runs as a self-contained single binary.

#### Acceptance Criteria
1. The `iac-hardening` binary shall link `tree-sitter` and `tree-sitter-hcl` statically at compile time with zero runtime `.wasm` file dependencies.
2. When `iac_inventory` or `iac_check` scans a directory containing `.tf` / `.tf.json` files, the server shall parse HCL blocks, attributes, expressions, and line numbers accurately using native `tree-sitter-hcl`.
3. When `iac_inventory` or `iac_check` scans a directory containing Kubernetes YAML manifests (`.yaml`, `.yml`), the server shall parse multi-document YAML files, track document line numbers, and tolerate malformed documents by recording parse errors without aborting the scan.
4. When `iac_inventory` is called, the server shall return the structured inventory of discovered Terraform resources, modules, providers, and Kubernetes workloads/objects matching the Node.js server output schema.

### Requirement 3: Complete IaC Hardening Rule Parity (`iac_check`)
**Objective:** As a security engineer, I want `iac_check` in Rust to execute all 74 deterministic hardening rules with identical finding IDs, severities, and line locations, so that migration produces zero regressions.

#### Acceptance Criteria
1. The `iac-hardening` server shall implement all 28 AWS rules (`AWS-DB-01`, `AWS-EC2-01..02`, `AWS-ECR-01`, `AWS-EKS-01..02`, `AWS-ENC-01..02`, `AWS-IAM-01..06`, `AWS-KMS-01`, `AWS-LAMBDA-01`, `AWS-LOG-01..02`, `AWS-NET-01..06`, `AWS-RES-01`, `AWS-S3-01..03`).
2. The `iac-hardening` server shall implement all 26 GCP rules (`GCP-GCE-01..04`, `GCP-GCS-01..02`, `GCP-GKE-01..04`, `GCP-IAM-01..05`, `GCP-KMS-01`, `GCP-LOG-01`, `GCP-NET-01..04`, `GCP-PUB-01..02`, `GCP-REDIS-01`, `GCP-SQL-01..02`).
3. The `iac-hardening` server shall implement all 20 Kubernetes rules (`K8S-CTRL-01`, `K8S-ING-01`, `K8S-NET-01..02`, `K8S-POD-01..13`, `K8S-RBAC-01..03`).
4. When run against the same IaC fixture corpus as `server/iac/index.mjs`, the Rust `iac_check` tool shall produce identical rule IDs, file paths, and finding counts.

### Requirement 4: Complete `potato-review` Toolset Parity (32 Tools) and Workflow Extensibility
**Objective:** As a security reviewer, I want all 32 `sunfire-review` MCP tools ported to Rust as `potato-review` with a modular workflow architecture, so that code review, whole-repo scanning, attack surface mapping, and future custom workflows work seamlessly.

#### Acceptance Criteria
1. The `potato-review` server shall implement all 5 review/report lifecycle tools: `start_review`, `review_status`, `reset_file`, `review_report`, and `open_report`.
2. The `potato-review` server shall implement all 5 scan/dispatch tools: `start_scan`, `select_files`, `dispatch`, `batch_instructions`, and `scan_record`.
3. The `potato-review` server shall implement all 9 entry-point and repository inspection tools: `entrypoints_add`, `entrypoints_list`, `entrypoints_replace`, `entrypoints_delete`, `entrypoints_submit`, `file_diff`, `repo_read`, `repo_search`, and `repo_list`.
4. The `potato-review` server shall implement all 6 finding and file-state tools: `findings_add`, `findings_list`, `findings_replace`, `findings_delete`, `file_submit`, and `file_fail`.
5. The `potato-review` server shall implement all 7 attack-surface-map tools: `map_start`, `map_entrypoints_add`, `map_plan`, `map_dispatch`, `map_submit`, `map_status`, and `map_report`.
6. When `repo_search` is invoked, the server shall support `POTATO_RG` override or native Rust regex/gitignore-aware search (`ignore` + `grep-regex`) with equivalent results and path confinement.
7. When `review_report` or `map_report` is invoked, the server shall generate Markdown, SARIF, and HTML reports using embedded static assets (`security-map/index.html` compiled into the binary via `include_str!`) and `potato` branding.
8. When `open_report` is invoked, the server shall serve the generated report over a local loopback HTTP server (`127.0.0.1` on an ephemeral port) and return the URL.
9. The `potato-review` tool registry shall be structured around composable workflow modules so new custom workflows and tools can be added without modifying core MCP transport or state primitives.

### Requirement 5: Cross-Platform Single-Binary Distribution
**Objective:** As a plugin maintainer, I want reproducible single-binary builds for Windows, Linux, and macOS with zero runtime dependencies, so that users can run `vibe-security` without installing Node.js.

#### Acceptance Criteria
1. The Cargo workspace shall build standalone native executables for `potato-review` and `iac-hardening` on:
   - Windows: `x86_64-pc-windows-msvc` (`.exe`)
   - Linux: `x86_64-unknown-linux-gnu` (and/or `x86_64-unknown-linux-musl`), `aarch64-unknown-linux-gnu`
   - macOS: `x86_64-apple-darwin`, `aarch64-apple-darwin`
2. Each compiled binary shall require no external Node.js runtime, no `.mjs` files, no external `.wasm` files, and no external `security-map/index.html` file on disk at runtime.
3. Path handling, line endings (`CRLF`/`LF`), and process invocation (`git`) shall function identically across Windows, Linux, and macOS.
4. A CI/release build matrix (e.g., GitHub Actions) shall compile, test, and package release binaries and checksums for all target platforms.

### Requirement 6: Automated Parity Testing and Verification
**Objective:** As a maintainer, I want an automated parity test suite comparing the Rust binaries against the reference `.mjs` servers, so that behavioral equivalence is verified before replacing the Node.js servers.

#### Acceptance Criteria
1. A differential test harness shall spawn both the reference Node.js server and the Rust binary over stdio, send identical MCP JSON-RPC requests, and assert schema and semantic output parity.
2. Unit and integration tests shall cover HCL parsing, YAML parsing, all 74 IaC rules, `potato-review` state transitions, path confinement, and report generation (Markdown, SARIF, HTML).
3. All tests shall pass on Linux, macOS, and Windows in CI.

### Requirement 7: OpenCode V2 Plugin Packaging and Integration
**Objective:** As an OpenCode user, I want `vibe-security` packaged as a native OpenCode V2 plugin, so that adding it to `plugins` in `opencode.json(c)` (or `.opencode/plugins/`) automatically registers the Rust MCP servers, security skills, and knowledge references without manual MCP configuration.

#### Acceptance Criteria
1. The plugin shall be structured as a valid OpenCode V2 plugin package using `Plugin.define` from `@opencode/plugin` with `package.json` `exports: { ".": "./src/index.ts" }`.
2. When loaded by OpenCode, the plugin's `setup(ctx)` shall detect the current OS and CPU architecture (`process.platform`, `process.arch`), resolve the matching native Rust binaries (`potato-review` and `iac-hardening`), and register them via `ctx.mcp.transform` as local stdio MCP servers.
3. When loaded by OpenCode, the plugin shall register all 7 `potato` security skills (`code-vulnerability-scanning`, `code-review-changes`, `code-surface-map`, `discover-entry-points`, `review-file`, `iac-vulnerability-scanning`, `iac-surface-map`) via `ctx.skill.transform`.
4. When loaded by OpenCode, the plugin shall register the knowledge base (`review-method`, `severity-scale`) via `ctx.reference.transform` as a local reference.
5. If a platform binary is missing or not executable, then the plugin shall log a clear diagnostic error and avoid registering a broken MCP server entry.
6. The plugin shall support optional user configuration via `ctx.options` (e.g., `disabledServers`, custom binary path overrides, or `POTATO_RG` environment pass-through).
