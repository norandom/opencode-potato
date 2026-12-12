# opencode-potato

Bring security review into your AI software development lifecycle (AI SDLC). In OpenCode, you can review an agent's changes before merging, check infrastructure before deployment, or map what a service is supposed to expose.

## Install in OpenCode V2

On Linux or macOS (x64 or ARM64), use the same command to install and update. You'll need Bash, curl, tar, Node.js 22.18+ and npm.

```sh
curl -fsSL https://raw.githubusercontent.com/norandom/opencode-potato/main/install.sh | bash
```

Restart OpenCode. You should see `potato-review` and `iac-hardening` connected. The [installer](install.sh) adds the plugin for your user across projects and leaves `opencode.jsonc` alone. It uses the newest stable release, or the newest prerelease until the first stable release.

[Windows and manual setup](docs/install.md#choose-a-download) · [Pin a version or roll back](docs/install.md#choose-a-version) · [Verify the installation](docs/install.md#check-the-installation)

## Pick a review

| What are you working on? | Guide |
| --- | --- |
| A pull request or an agent's uncommitted edits | [Review changes](docs/code-review-changes.md) |
| A service baseline or a release review | [Review a repository or folder](docs/code-vulnerability-scanning.md) |
| A design decision about who may use a feature | [Map application access](docs/code-surface-map.md) |
| Terraform or Kubernetes changes before deployment | [Check infrastructure settings](docs/iac-vulnerability-scanning.md) |
| A handoff between a service team and a platform team | [Map infrastructure access](docs/iac-surface-map.md) |

See the [AI SDLC guide index](docs/README.md) for review ownership and follow-up. The agent interprets code and records evidence through `potato-review`. The `iac-hardening` server runs 74 deterministic checks on AWS and GCP Terraform and plain Kubernetes YAML. A reviewer decides which changes to accept.

[Plugin options](opencode-plugin/README.md) · [Build and test](docs/development.md) · [Apache 2.0 license](LICENSE)
