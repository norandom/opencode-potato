# `opencode-potato`

OpenCode V2 plugin packaging the native Rust **`potato-review`** (32 code-review & attack-surface tools) and **`potato-iac-hardening`** (74 AWS/GCP/Kubernetes IaC checks) MCP servers, all 7 security skills, and the bundled `review-method` and `severity-scale` knowledge base.

## Installation

### Option 1: Configure in `opencode.jsonc`

Add the plugin directory (or published package name) to `plugins` in `opencode.jsonc`:

```jsonc
{
  "$schema": "https://opencode.ai/config.json",
  "plugins": [
    {
      "package": "./opencode-plugin",
      "options": {
        // Optional: disable one or both MCP servers
        // "disabledServers": ["potato-iac-hardening"],
        // Optional: override individual binary paths
        // "binaries": {
        //   "potato-review": "/custom/path/to/potato-review",
        //   "potato-iac-hardening": "/custom/path/to/potato-iac-hardening"
        // },
        // Optional: point to a directory containing both binaries
        // "binaryDir": "../rust/target/release",
        // Optional: pass POTATO_RG through to potato-review
        // "potatoRg": "none"
      }
    }
  ]
}
```

### Option 2: Auto-discover under `.opencode/plugins/`

Place (or symlink) the `opencode-potato` plugin directory inside `.opencode/plugins/` (project-local) or `~/.config/opencode/plugins/` (global). OpenCode V2 automatically resolves its server entrypoint through `package.json` `exports`.

## Staging Native Binaries

For local development from this repository:

```sh
cd rust && cargo build --release --workspace
cd ../opencode-plugin && npm install && npm run stage-binaries
```

Supported bundled binary directories under `bin/`:
- `bin/linux-x64/{potato-review,potato-iac-hardening}`
- `bin/linux-arm64/{potato-review,potato-iac-hardening}`
- `bin/darwin-arm64/{potato-review,potato-iac-hardening}`
- `bin/darwin-x64/{potato-review,potato-iac-hardening}`
- `bin/win32-x64/{potato-review.exe,potato-iac-hardening.exe}`

## Verification

```sh
npm run typecheck
npm test
```
