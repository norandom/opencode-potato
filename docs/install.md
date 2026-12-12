# Install prebuilt servers

[All guides](README.md) · [Build from a tag](../README.md#install-in-opencode-v2)

Open [Releases](https://github.com/norandom/opencode-potato/releases) and choose a version with both an archive for your machine and `SHA256SUMS.txt`. A Git tag alone only gives you source. If the assets are absent, use the source build above.

## Choose a download

Download `potato-mcp-<target>.tar.gz` on Linux or macOS and `potato-mcp-<target>.zip` on Windows. Save the checksum file from the same release alongside it in an empty directory.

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

Use the printed path in the [OpenCode configuration](../README.md#install-in-opencode-v2). Keep the plugin directory in place.

## Check the installation

Run `npm run verify:opencode` from `opencode-plugin` with `opencode` on your PATH. This tests temporary projects and creates a directory symlink, which may need Developer Mode on Windows. The first PASS line should show both servers connected and seven skills loaded. Later cases deliberately disable or omit a server.

If this passes but your project has no tools, check the absolute plugin path and restart OpenCode there. If a binary is missing, check that staging copied both files under `bin/<platform>-<arch>/` for the machine running OpenCode. See [binary overrides](../opencode-plugin/README.md) for custom locations.
