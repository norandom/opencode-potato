# Install or update opencode-potato

[All guides](README.md) · [Releases](https://github.com/norandom/opencode-potato/releases) · [Read the installer](../install.sh)

On Linux and macOS, install OpenCode V2, Node.js 22.18+ and npm, then run this in Bash with curl and tar available. Run it again to update.

```sh
curl -fsSL https://raw.githubusercontent.com/norandom/opencode-potato/main/install.sh | bash
```

The installer selects a static Linux or native macOS build for the architecture of Node.js. It checks the plugin and server archives against the release's `SHA256SUMS.txt`, installs locked dependencies, then switches the active plugin link. An interrupted download leaves the existing version active. Restart OpenCode after a change.

By default the link is `~/.config/opencode/plugins/opencode-potato` and versions live under `~/.local/share/opencode-potato`. The installer respects `XDG_CONFIG_HOME` and `XDG_DATA_HOME`. If you configured this plugin manually, remove that registration before switching to automatic discovery. The installer refuses to replace an unmanaged directory or link.

## Updating from alpha.2

After restarting OpenCode, type `@potato-` to find the renamed skills. In `/mcps`, look for `potato-review` and `potato-iac-hardening`. The plugin still accepts the previous `iac-hardening` key in `disabledServers` and `binaries`. Update standalone client commands and custom binary directories to use the new executable name.

## Choose a version

The default is the most recently published stable release. Until one exists, the installer selects the newest prerelease. To install or return to a particular release, pass its tag to Bash. The first compatible tag is `v0.1.0-alpha.2`.

```sh
curl -fsSL https://raw.githubusercontent.com/norandom/opencode-potato/main/install.sh | POTATO_VERSION=v0.1.0-alpha.3 bash
```

The selection applies to this invocation. Previous versions remain on disk for reuse. To uninstall, remove the installer-created symlink, then delete any versions you no longer need from the data directory.

## Choose a download

For Windows or a manual install, open [Releases](https://github.com/norandom/opencode-potato/releases). Download `potato-mcp-<target>.tar.gz` on Linux or macOS and `potato-mcp-<target>.zip` on Windows. Save the checksum file from the same release alongside it in an empty directory.

| Host | x64 | ARM64 |
| --- | --- | --- |
| Linux, static | `x86_64-unknown-linux-musl` | `aarch64-unknown-linux-musl` |
| Linux, glibc | `x86_64-unknown-linux-gnu` | `aarch64-unknown-linux-gnu` |
| macOS | `x86_64-apple-darwin` | `aarch64-apple-darwin` |
| Windows | `x86_64-pc-windows-msvc` | No native build |

## Verify and unpack

On Linux or macOS, run this in the download directory with just one archive. Continue only if the checksum tool prints `OK`.

```sh
archive=$(echo potato-mcp-*.tar.gz)
grep -F "  $archive" SHA256SUMS.txt > selected.sha256
if command -v sha256sum >/dev/null; then
  sha256sum -c selected.sha256
else
  shasum -a 256 -c selected.sha256
fi && mkdir servers && tar -xzf "$archive" -C servers
```

On Windows use PowerShell.

```powershell
$archive = 'potato-mcp-x86_64-pc-windows-msvc.zip'
$hash = (Get-FileHash $archive -Algorithm SHA256).Hash
if ((Get-Content SHA256SUMS.txt) -notcontains "$hash  $archive") { throw 'Checksum mismatch' }
Expand-Archive $archive -DestinationPath servers
```

For a standalone MCP client, register each executable in `servers` as a separate local stdio command using its absolute path. Neither executable needs Node.js. The five guided workflows in this directory use the OpenCode plugin.

## Connect OpenCode V2

With Git and Node.js 22.18+ installed, replace `RELEASE_TAG` with the exact tag you downloaded. Start in the download directory.

```sh
git clone --depth 1 --branch RELEASE_TAG https://github.com/norandom/opencode-potato.git
cd opencode-potato/opencode-plugin
npm ci
npm run stage-binaries -- ../../servers
node -p "process.cwd()"
```

Continue with [project configuration](#configure-one-project).

## Build from source

To build from source, use Git, current stable Rust with a C compiler, Node.js 22.18+ and npm. Run these commands in a directory you can keep.

```sh
git clone --branch v0.1.0-alpha.3 --depth 1 https://github.com/norandom/opencode-potato.git
cd opencode-potato/rust
cargo build --locked --release --workspace
cd ../opencode-plugin
npm ci
npm run stage-binaries
node -p "process.cwd()"
```

## Configure one project

For a manual or source install, keep the plugin directory in place. Copy the printed plugin path into the project's `opencode.jsonc`. On Windows use forward slashes, such as `C:/tools/opencode-potato/opencode-plugin`. If you already have a `plugins` array, append the object.

```json
{
  "plugins": [
    { "package": "/absolute/path/to/opencode-potato/opencode-plugin" }
  ]
}
```

## Check the installation

Open `/mcps` to check the two server connections. Open `/skills` to find the [five workflows](README.md). If `/potato-code-review-changes` returns "No matching commands", type `@potato-` and choose the skill from the suggestions. The slash menu lists commands.

To run the plugin's integration check after a Bash install, use the plugin directory below. For a manual install, use the cloned `opencode-plugin` directory instead.

```sh
cd "${XDG_CONFIG_HOME:-$HOME/.config}/opencode/plugins/opencode-potato"
npm run verify:opencode
```

Run the check with `opencode` on your PATH. This tests temporary projects and creates a directory symlink, which may need Developer Mode on Windows. The first PASS line should show both servers connected and seven skills loaded. Later cases deliberately disable or omit a server.

If this passes but your project has no tools, check the absolute plugin path and restart OpenCode there. If a binary is missing, check that staging copied both files under `bin/<platform>-<arch>/` for the machine running OpenCode. See [binary overrides](../opencode-plugin/README.md) for custom locations.
