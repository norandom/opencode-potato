"""Containerized Dagger CI and release-gate module for opencode-potato."""

from __future__ import annotations

import asyncio
import re
from typing import Annotated

import dagger
from dagger import DefaultPath, Ignore, dag, function, object_type

RUST_IMAGE = "rust:1-bookworm"
NODE_IMAGE = "node:22-bookworm-slim"
MUSL_TARGET = "x86_64-unknown-linux-musl"
SEMVER_TAG_RE = re.compile(r"^v\d+\.\d+\.\d+(?:-(?:alpha|beta|rc)\.\d+)?$")

SourceDir = Annotated[
    dagger.Directory,
    DefaultPath("/"),
    Ignore(
        [
            "vibe-security",
            "rust/target",
            "opencode-plugin/node_modules",
            "opencode-plugin/bin/*/*",
            "!opencode-plugin/bin/README.md",
            ".git",
            ".dagger/.venv",
            ".dagger/sdk",
            "dist",
        ]
    ),
]


def _rust_base(source: dagger.Directory, target_cache: str = "opencode-potato-cargo-target") -> dagger.Container:
    return (
        dag.container()
        .from_(RUST_IMAGE)
        .with_env_variable("CARGO_TERM_COLOR", "always")
        .with_mounted_cache(
            "/usr/local/cargo/registry",
            dag.cache_volume("opencode-potato-cargo-registry"),
            sharing=dagger.CacheSharingMode.LOCKED,
        )
        .with_mounted_cache(
            "/usr/local/cargo/git",
            dag.cache_volume("opencode-potato-cargo-git"),
            sharing=dagger.CacheSharingMode.LOCKED,
        )
        .with_mounted_cache(
            "/src/rust/target",
            dag.cache_volume(target_cache),
            sharing=dagger.CacheSharingMode.LOCKED,
        )
        .with_mounted_directory("/src", source)
        .with_workdir("/src/rust")
    )


def _normalize_tag(version: str) -> str:
    tag = version.strip()
    if not tag.startswith("v"):
        tag = f"v{tag}"
    if not SEMVER_TAG_RE.match(tag):
        raise ValueError(
            "version must be a semantic version such as 0.1.0, v0.1.0, or v0.1.0-alpha.1"
        )
    return tag


@object_type
class OpencodePotato:
    """Dagger CI and release-gating functions for opencode-potato."""

    @function
    async def rust_fmt(self, source: SourceDir) -> str:
        """Verify Rust workspace formatting with cargo fmt --all --check."""
        await (
            _rust_base(source)
            .with_exec(["rustup", "component", "add", "rustfmt"])
            .with_exec(["cargo", "fmt", "--all", "--check"])
            .sync()
        )
        return "rust_fmt: ok"

    @function
    async def rust_clippy(self, source: SourceDir) -> str:
        """Verify clippy (-D warnings) and rustdoc (-D warnings) across the Rust workspace."""
        await (
            _rust_base(source)
            .with_exec(["rustup", "component", "add", "clippy"])
            .with_exec(
                [
                    "cargo",
                    "clippy",
                    "--workspace",
                    "--all-targets",
                    "--all-features",
                    "--",
                    "-D",
                    "warnings",
                ]
            )
            .with_env_variable("RUSTDOCFLAGS", "-D warnings")
            .with_exec(["cargo", "doc", "--workspace", "--no-deps", "--quiet"])
            .sync()
        )
        return "rust_clippy+doc: ok"

    @function
    async def rust_test(self, source: SourceDir) -> str:
        """Build and run the Rust workspace test suite in a clean container."""
        out = await (
            _rust_base(source)
            .with_exec(["cargo", "build", "--workspace"])
            .with_exec(["cargo", "test", "--workspace"])
            .stdout()
        )
        return f"rust_test: ok\n{out.strip()}"

    @function
    async def plugin_check(self, source: SourceDir) -> str:
        """Install, typecheck, and test the OpenCode V2 plugin package."""
        out = await (
            dag.container()
            .from_(NODE_IMAGE)
            .with_env_variable("CI", "true")
            .with_mounted_cache("/root/.npm", dag.cache_volume("opencode-potato-npm-cache"))
            .with_mounted_directory("/src", source)
            .with_workdir("/src/opencode-plugin")
            .with_exec(["npm", "ci"])
            .with_exec(["npm", "run", "typecheck"])
            .with_exec(["npm", "test"])
            .stdout()
        )
        return f"plugin_check: ok\n{out.strip()}"

    @function
    async def build_linux_musl(self, source: SourceDir) -> dagger.Directory:
        """Build, static-verify, smoke-test, and archive static Linux musl release binaries."""
        smoke_and_package = r"""
set -euo pipefail
for bin in potato-iac-hardening potato-review; do
  path="/src/rust/target/x86_64-unknown-linux-musl/release/${bin}"
  info="$(file "$path")"
  echo "$info"
  echo "$info" | grep -qiE "statically linked|static-pie linked"
done

iso="$(mktemp -d)"
trap 'rm -rf "$iso"' EXIT
cp /src/rust/target/x86_64-unknown-linux-musl/release/potato-iac-hardening "$iso/potato-iac-hardening"
cp /src/rust/target/x86_64-unknown-linux-musl/release/potato-review "$iso/potato-review"
chmod +x "$iso/potato-iac-hardening" "$iso/potato-review"

fixtures="/src/rust/parity/iac/fixtures"
(
  cd "$iso" && printf '%s\n' \
    '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"dagger-smoke","version":"1"}}}' \
    '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}' \
    "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"iac_check\",\"arguments\":{\"path\":\".\",\"workspace\":\"${fixtures}\"}}}" \
    | env -i ./potato-iac-hardening > "$iso/iac_out.jsonl"
)
grep -q '"name":"potato-iac-hardening"' "$iso/iac_out.jsonl"
grep -q '"version":"0.2.0"' "$iso/iac_out.jsonl"
grep -q '"AWS-S3-01"' "$iso/iac_out.jsonl"
grep -q '"K8S-POD-01"' "$iso/iac_out.jsonl"

(
  cd "$iso" && printf '%s\n' \
    '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"dagger-smoke","version":"1"}}}' \
    '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}' \
    | env -i POTATO_RG=none ./potato-review > "$iso/rev_out.jsonl"
)
grep -q '"name":"potato-review"' "$iso/rev_out.jsonl"
grep -q '"version":"0.1.0"' "$iso/rev_out.jsonl"
grep -q '"map_report"' "$iso/rev_out.jsonl"
grep -q '"open_report"' "$iso/rev_out.jsonl"

mkdir -p /out/stage
cp /src/rust/target/x86_64-unknown-linux-musl/release/potato-iac-hardening /out/stage/
cp /src/rust/target/x86_64-unknown-linux-musl/release/potato-review /out/stage/
archive="potato-mcp-x86_64-unknown-linux-musl.tar.gz"
tar -C /out/stage -czf "/out/${archive}" potato-iac-hardening potato-review
rm -rf /out/stage
(cd /out && sha256sum "${archive}" > "SHA256SUMS-x86_64-unknown-linux-musl.txt")
cat /out/SHA256SUMS-x86_64-unknown-linux-musl.txt
"""
        ctr = (
            _rust_base(source, target_cache="opencode-potato-cargo-target-musl")
            .with_exec(
                [
                    "sh",
                    "-c",
                    "apt-get update && apt-get install -y --no-install-recommends musl-tools file && rm -rf /var/lib/apt/lists/*",
                ]
            )
            .with_exec(["rustup", "target", "add", MUSL_TARGET])
            .with_env_variable("CC_x86_64_unknown_linux_musl", "musl-gcc")
            .with_exec(
                [
                    "cargo",
                    "build",
                    "--release",
                    "--target",
                    MUSL_TARGET,
                    "--bin",
                    "potato-iac-hardening",
                    "--bin",
                    "potato-review",
                ]
            )
            .with_exec(["bash", "-c", smoke_and_package])
        )
        return ctr.directory("/out")

    @function
    async def check(self, source: SourceDir) -> str:
        """Run all Rust and OpenCode V2 plugin checks concurrently."""
        results = await asyncio.gather(
            self.rust_fmt(source),
            self.rust_clippy(source),
            self.rust_test(source),
            self.plugin_check(source),
        )
        return "\n".join(line.splitlines()[0] for line in results)

    @function
    async def tag(self, source: SourceDir, version: str = "v0.1.0-alpha.1") -> str:
        """Validate checks, static musl release archive, and semantic tag format before host tagging."""
        validated_tag = _normalize_tag(version)
        check_summary, musl_dir = await asyncio.gather(
            self.check(source),
            self.build_linux_musl(source),
        )
        checksums = await musl_dir.file("SHA256SUMS-x86_64-unknown-linux-musl.txt").contents()
        return f"TAG_READY {validated_tag}\n{check_summary}\n{checksums.strip()}"
