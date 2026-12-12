# opencode-potato

Bring security review into your AI software development lifecycle (AI SDLC). In OpenCode, you can review an agent's changes before merging, check infrastructure before deployment, or map what a service is supposed to expose.

## Install in OpenCode V2

Check [GitHub Releases](https://github.com/norandom/opencode-potato/releases) first. If your version has a `potato-mcp-*` archive, [install the prebuilt servers](docs/install.md) to skip the Rust build. The archive contains both servers. The OpenCode plugin and its guides come from the matching source tag.

To build from source, use Git, current stable Rust with a C compiler, Node.js 22.18+ and npm. Run these commands in a directory you can keep. On Windows, replace `v0.1.0-alpha.1` with `main` to include the report viewer fix.

```sh
git clone --branch v0.1.0-alpha.1 --depth 1 https://github.com/norandom/opencode-potato.git
cd opencode-potato/rust
cargo build --locked --release --workspace
cd ../opencode-plugin
npm ci
npm run stage-binaries
node -p "process.cwd()"
```

Copy the printed plugin path into the project's `opencode.jsonc`. On Windows use forward slashes, such as `C:/tools/opencode-potato/opencode-plugin`. If you already have a `plugins` array, append the object.

```json
{
  "plugins": [
    { "package": "/absolute/path/to/opencode-potato/opencode-plugin" }
  ]
}
```

Restart OpenCode in that project. Check that `potato-review` and `iac-hardening` are connected. For a first run in the cloned repository, try this prompt.

> Use iac_inventory on rust/parity/iac/fixtures/k8s. List the Kubernetes objects and any parsing errors. Leave the files unchanged.

On the alpha tag, expect 12 Kubernetes objects from two YAML files. If the tool is missing, [check the installation](docs/install.md#check-the-installation).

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
