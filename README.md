# opencode-potato

Native Rust MCP security servers (`potato-review` and `iac-hardening`) and an OpenCode V2 plugin (`opencode-potato`) delivering single-binary code vulnerability scanning, attack-surface mapping, and deterministic Infrastructure-as-Code hardening checks without Node.js or external `.wasm` runtime files.

## Workspace Layout

- `rust/` — Cargo workspace (`mcp-core`, `iac-hardening` v0.2.0, `potato-review` v0.1.0, `tests/parity`):
  - **`iac-hardening`**: Statically linked native `tree-sitter` + `tree-sitter-hcl` parser, multi-document Kubernetes YAML parser (`saphyr`), `iac_inventory`, and 74 deterministic hardening rules (28 AWS, 26 GCP, 20 Kubernetes).
  - **`potato-review`**: 32 MCP tools across 5 composable `Workflow` modules (`repo`, `review`, `records`, `surface_map`, `report`), atomic JSON run state, native `ignore` + `grep-searcher` search (`POTATO_RG` override), Markdown / SARIF 2.1.0 / HTML reports, embedded attack-surface-map HTML viewer, and confined loopback HTTP viewer (`127.0.0.1:0`).
  - See `rust/PORTING.md` for architecture, schema mappings, and parity verification notes.
- `opencode-plugin/` — OpenCode V2 plugin package (`opencode-potato`, `Plugin.define({ id: "potato" })`) auto-resolving platform Rust binaries (`linux-x64`, `linux-arm64`, `darwin-arm64`, `darwin-x64`, `win32-x64`), registering both MCP servers over stdio (`protocol: "legacy"`), 7 security skills, and local reference `potato-knowledge`. See `opencode-plugin/README.md`.
- `.dagger/` + `dagger.json` — Containerized Python Dagger CI/release pipeline (`check`, `build-linux-musl`, `tag`).
- `.github/workflows/rust-release.yml` — Cross-platform CI and 7-target release matrix (Linux static `musl` & `gnu` x64/arm64, macOS x64/arm64, Windows x64 MSVC) with SHA-256 checksums.

## Quick Verification

```bash
# Rust workspace
cd rust
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace
cargo build --release --workspace

# OpenCode V2 plugin
cd ../opencode-plugin
npm ci
npm run stage-binaries
npm run typecheck
npm test

# Containerized Dagger pipeline (check + static musl build + release tag validation)
cd ..
dagger call check --source=.
dagger call tag --source=. --version=v0.1.0-alpha.1
```

## License

Apache-2.0
