#!/usr/bin/env bash
# Keep execution at the end so an incomplete pipe cannot start an install.
set -euo pipefail

fail() { printf 'opencode-potato: %s\n' "$*" >&2; exit 1; }

download() {
  curl --proto '=https' --proto-redir '=https' -fsSL --retry 3 "$1" -o "$2"
}

verify() {
  node - "$work/SHA256SUMS.txt" "$work/$1" <<'JS'
const fs = require('node:fs');
const [manifest, file] = process.argv.slice(2);
const digest = require('node:crypto').createHash('sha256').update(fs.readFileSync(file)).digest('hex');
const name = require('node:path').basename(file);
if (!fs.readFileSync(manifest, 'utf8').split(/\r?\n/).includes(digest + '  ' + name)) {
  console.error('Missing or incorrect SHA-256 for ' + name);
  process.exit(1);
}
JS
}

install_potato() {
  local repo=norandom/opencode-potato tool target platform tag url archive file plugins link root dest current
  for tool in curl tar node npm; do
    command -v "$tool" >/dev/null || fail "Install $tool first."
  done
  node -e 'const [m,n]=process.versions.node.split(".").map(Number); process.exit(m>22 || (m===22 && n>=18) ? 0 : 1)' ||
    fail 'Node.js 22.18 or newer is required.'
  platform=$(node -p 'process.platform + "-" + process.arch')
  case "$platform" in
    linux-x64) target=x86_64-unknown-linux-musl ;;
    linux-arm64) target=aarch64-unknown-linux-musl ;;
    darwin-x64) target=x86_64-apple-darwin ;;
    darwin-arm64) target=aarch64-apple-darwin ;;
    *) fail "Unsupported platform $platform. See docs/install.md for manual setup." ;;
  esac

  plugins=${XDG_CONFIG_HOME:-$HOME/.config}/opencode/plugins
  root=${XDG_DATA_HOME:-$HOME/.local/share}/opencode-potato
  link=$plugins/opencode-potato
  [[ $root == /* && $plugins == /* ]] || fail 'Use absolute XDG directories.'
  if [[ -L $link ]]; then
    current=$(readlink "$link")
    [[ ${current%/*} == "$root" && -f $current/.potato-install ]] ||
      fail "Existing unmanaged link at $link. Move it before installing."
  elif [[ -e $link ]]; then
    fail "Existing installation at $link. Move it before installing."
  fi

  mkdir -p "$root" "$plugins"
  work=$(mktemp -d "$root/.install.XXXXXXXX")
  trap 'rm -rf "$work"' EXIT
  tag=${POTATO_VERSION:-}
  if [[ -z $tag ]]; then
    download "https://api.github.com/repos/$repo/releases?per_page=100" "$work/releases.json"
    tag=$(node -e '
      const releases = require(process.argv[1]).filter(r => !r.draft)
        .sort((a,b) => Date.parse(b.published_at) - Date.parse(a.published_at));
      console.log((releases.find(r => !r.prerelease) || releases[0])?.tag_name || "");
    ' "$work/releases.json")
  fi
  [[ $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[a-zA-Z0-9.-]+)?$ ]] || fail "No valid release found: $tag"
  dest=$root/$tag-$platform
  if [[ ${current:-} == "$dest" ]]; then
    printf 'opencode-potato %s is already installed.\n' "$tag"
    return
  fi

  if [[ ! -f $dest/.potato-install ]]; then
    [[ ! -e $dest && ! -L $dest ]] || fail "Refusing to overwrite $dest"
    printf 'Installing opencode-potato %s for %s...\n' "$tag" "$platform"
    url=https://github.com/$repo/releases/download/$tag
    archive=potato-mcp-$target.tar.gz
    download "$url/SHA256SUMS.txt" "$work/SHA256SUMS.txt"
    for file in opencode-potato.tar.gz "$archive"; do
      download "$url/$file" "$work/$file"
      verify "$file"
    done
    mkdir "$work/plugin" "$work/servers"
    tar -xzf "$work/opencode-potato.tar.gz" -C "$work/plugin"
    # Stage with the matching plugin so pinned older releases use their own binary names.
    tar -xzf "$work/$archive" -C "$work/servers"
    (
      cd "$work/plugin"
      npm ci --omit=dev --ignore-scripts --no-audit --no-fund
      node scripts/stage-binaries.mjs ../servers
      node --input-type=module -e 'import "./src/index.ts"'
      touch .potato-install
    )
    node -e 'require("node:fs").renameSync(process.argv[1], process.argv[2])' "$work/plugin" "$dest"
  fi

  # Rename on the same filesystem even if the data directory is on another disk.
  node - "$dest" "$link" <<'JS'
const fs = require('node:fs');
const [dest, link] = process.argv.slice(2);
const tmp = link + '.tmp-' + process.pid;
fs.symlinkSync(dest, tmp);
try { fs.renameSync(tmp, link); } finally { fs.rmSync(tmp, {force:true}); }
JS
  printf 'Installed opencode-potato %s. Restart OpenCode to load it.\n' "$tag"
}

install_potato "$@"
