# Build and test

[All guides](README.md) · [Rust architecture and parity](../rust/PORTING.md) · [Release workflow](../.github/workflows/rust-release.yml)

Start at the repository root. The Dagger checks require Dagger and a container runtime.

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
