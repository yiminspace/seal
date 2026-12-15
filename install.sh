#!/bin/sh
set -eu
version=${SEAL_VERSION:-}
dir=${SEAL_INSTALL_DIR:-}
download_only=0
if [ "${1:-}" = "--download-only" ]; then
  download_only=1
  shift
fi
usage() {
  echo 'Usage: install.sh [--version X.Y.Z[-rc.N]] [--dir PATH]' >&2
  exit 2
}
github_curl() {
  curl -q -fsSL --proto '=https' --proto-redir '=https' --connect-timeout 10 "$@"
}
while [ "$#" -gt 0 ]; do
  case "$1" in
    --version) [ "$#" -ge 2 ] || usage; version=$2; shift 2;;
    --dir) [ "$#" -ge 2 ] || usage; dir=$2; shift 2;;
    *) usage;;
  esac
done
[ -n "$dir" ] || dir="${HOME:?HOME is required without --dir}/.local/bin"
case "$dir" in /*) ;; *) dir="$(pwd -P)/$dir";; esac
case "$(uname -s)" in Darwin) os=macos;; Linux) os=linux;; *) echo 'Supported: macOS and Linux' >&2; exit 1;; esac
case "$(uname -m)" in arm64|aarch64) arch=arm64;; x86_64|amd64) arch=x86_64;; *) echo 'Unsupported architecture' >&2; exit 1;; esac
if [ -z "$version" ]; then
  version=$(github_curl --max-time 30 --max-filesize 1048576 https://api.github.com/repos/yiminspace/seal/releases/latest | sed -n 's/.*"tag_name": *"v\([^"]*\)".*/\1/p' | head -n 1)
  printf '%s\n' "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' || { echo 'Stable release is not published yet; pass an explicit --version.' >&2; exit 1; }
fi
printf '%s\n' "$version" | grep -Eq '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-rc\.(0|[1-9][0-9]*))?$' || { echo 'Invalid version' >&2; exit 1; }
asset="seal-$version-$os-$arch.tar.gz"
base="https://github.com/yiminspace/seal/releases/download/v$version"
tmp=$(mktemp -d)
staging=
cleanup() {
  rm -rf "$tmp"
  [ -z "$staging" ] || rm -rf "$staging"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
github_curl --max-time 30 --max-filesize 1048576 "$base/SHA256SUMS" -o "$tmp/SHA256SUMS"
expected=$(awk -v f="$asset" '$2==f {print $1}' "$tmp/SHA256SUMS")
if [ -z "$expected" ]; then
  printf 'No prebuilt seal %s binary for %s-%s (build from source with cargo build --release -p seal).\n' "$version" "$os" "$arch" >&2
  exit 1
fi
printf '%s\n' "$expected" | grep -Eq '^[a-f0-9]{64}$' || { echo 'Missing or invalid checksum' >&2; exit 1; }
github_curl --max-time 120 --max-filesize 134217728 "$base/$asset" -o "$tmp/$asset"
if command -v sha256sum >/dev/null 2>&1; then actual=$(sha256sum "$tmp/$asset" | awk '{print $1}'); else actual=$(shasum -a 256 "$tmp/$asset" | awk '{print $1}'); fi
[ "$actual" = "$expected" ] || { echo 'Checksum mismatch' >&2; exit 1; }
tar -xzf "$tmp/$asset" -C "$tmp" seal
[ -f "$tmp/seal" ] && [ ! -L "$tmp/seal" ] || { echo 'Archive is missing the seal executable' >&2; exit 1; }
chmod 755 "$tmp/seal"
case "$("$tmp/seal" --version)" in "seal $version"*) ;; *) echo 'Release executable has an unexpected version' >&2; exit 1;; esac
mkdir -p "$dir"
dir=$(cd "$dir" && pwd -P)
if [ "$download_only" -eq 1 ]; then
  cp "$tmp/seal" "$dir/seal"
  exit 0
fi
launcher="$dir/seal"
store="$dir/.seal"
link=.seal/current
if [ -L "$launcher" ] && [ "$(readlink "$launcher")" != "$link" ]; then
  echo 'The selected directory has a seal launcher owned by another installer.' >&2
  exit 1
fi
if [ -e "$launcher" ] && [ ! -f "$launcher" ]; then
  echo 'The selected directory already contains a non-file seal entry.' >&2
  exit 1
fi
if [ -L "$launcher" ] && [ -x "$launcher" ] && [ "$("$launcher" --internal-seal-install-protocol 2>/dev/null || :)" = 1 ]; then
  "$launcher" --internal-seal-install "$dir" "$version" "$tmp/seal"
elif [ "$("$tmp/seal" --internal-seal-install-protocol 2>/dev/null || :)" = 1 ]; then
  "$tmp/seal" --internal-seal-install "$dir" "$version" "$tmp/seal"
else
  release="$store/releases/$version"
  for directory in "$store" "$store/releases" "$release"; do
    [ ! -L "$directory" ] || { echo 'Invalid seal install directory' >&2; exit 1; }
    mkdir -p "$directory"
  done
  if [ -d "$store/current" ] || [ -d "$release/seal" ]; then
    echo 'Invalid seal install layout' >&2
    exit 1
  fi
  staging=$(mktemp -d "$store/.install.XXXXXX")
  cp "$tmp/seal" "$staging/seal"
  mv -f "$staging/seal" "$release/seal"
  if [ -f "$launcher" ] && [ ! -L "$launcher" ]; then
    backup=$(mktemp "$store/previous-seal-XXXXXX")
    cp -p "$launcher" "$backup"
  fi
  ln -s "releases/$version/seal" "$staging/current"
  mv -f "$staging/current" "$store/current"
  if [ ! -L "$launcher" ]; then
    ln -s "$link" "$staging/seal"
    mv -f "$staging/seal" "$launcher"
  fi
fi
printf 'Installed seal %s at %s/seal\nAdd %s to PATH if needed.\n' "$version" "$dir" "$dir"
