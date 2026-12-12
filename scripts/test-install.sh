#!/usr/bin/env bash
# Run from the repository root with a native server archive from the build.
set -euo pipefail
export fixture
fixture=$(mktemp -d)
trap 'rm -rf "$fixture"' EXIT
export XDG_CONFIG_HOME="$fixture/config dir" XDG_DATA_HOME="$fixture/data dir"
export PATH="$fixture:$PATH"
cp "$1" "$fixture/"
git archive --format=tar.gz HEAD:opencode-plugin > "$fixture/opencode-potato.tar.gz"
(
  cd "$fixture"
  if command -v sha256sum >/dev/null; then
    sha256sum *.tar.gz > SHA256SUMS.txt
  else
    shasum -a 256 *.tar.gz > SHA256SUMS.txt
  fi
)
cat > "$fixture/curl" <<'CURL'
#!/usr/bin/env bash
set -eu
url=${@: -3:1}
out=${@: -1}
case "$url" in
  https://api.github.com/*) echo '[{"tag_name":"v1.0.0-alpha.1","prerelease":true}]' > "$out" ;;
  *) cp "$fixture/${url##*/}" "$out" ;;
esac
CURL
chmod +x "$fixture/curl"

link=$XDG_CONFIG_HOME/opencode/plugins/opencode-potato
cat install.sh | bash
old=$(readlink "$link")
[[ $old == */v1.0.0-alpha.1-* ]]
platform=$(node -p 'process.platform + "-" + process.arch')
for server in potato-review potato-iac-hardening; do
  [[ -x $link/bin/$platform/$server ]]
done
mv "$fixture/SHA256SUMS.txt" "$fixture/checksums"
bash install.sh # already current, no asset requests
echo invalid > "$fixture/SHA256SUMS.txt"
if POTATO_VERSION=v1.0.0 bash install.sh; then exit 1; fi
[[ $(readlink "$link") == "$old" ]]
mv "$fixture/checksums" "$fixture/SHA256SUMS.txt"
POTATO_VERSION=v1.0.0 bash install.sh
[[ $(readlink "$link") == */v1.0.0-* && $(readlink "$link") != "$old" ]]
bash install.sh
[[ $(readlink "$link") == "$old" ]]
rm "$link"
mkdir "$link"
if bash install.sh; then exit 1; fi
[[ -d $link && ! -L $link ]]
