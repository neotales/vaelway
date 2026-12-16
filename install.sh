#!/usr/bin/env bash
# Bash 3.2+. Downloads are authenticated by HTTPS, then checked against SHA256SUMS.
# No shell profiles are modified. Only Vaelway's binary and namespaced license change.
set -euo pipefail
set -f
export LC_ALL=C
umask 077

die() { printf 'vaelway: %s\n' "$*" >&2; exit 1; }
truthy() { case "$1" in 1|true|yes) return 0 ;; *) return 1 ;; esac; }
VERSION=${VAELWAY_VERSION-}
INSTALL_DIR=${VAELWAY_INSTALL_DIR-${VAEL_INSTALL_DIR-${HOME:?HOME is required}/.vael}}
RELEASE_BASE=${VAELWAY_RELEASE_BASE-https://github.com/vaelworks/vaelway/releases/download}
LATEST_URL=${VAELWAY_LATEST_URL-}
TARGET=${VAELWAY_TARGET-}
LIBC=${VAELWAY_LIBC-}
QUIET=0
NO_MODIFY_PATH=0
truthy "${VAELWAY_QUIET-}" && QUIET=1
truthy "${VAELWAY_NO_MODIFY_PATH-}" && NO_MODIFY_PATH=1
log() { if [[ $QUIET == 0 ]]; then printf 'vaelway: %s\n' "$*"; fi; }
usage() {
  cat <<'EOF'
Usage: install.sh [options]
  -v, --version TAG       VAELWAY_VERSION (default: remote latest.txt)
  -d, --install-dir DIR   VAELWAY_INSTALL_DIR, then VAEL_INSTALL_DIR (~/.vael)
      --release-base URL VAELWAY_RELEASE_BASE (GitHub releases/download)
      --latest-url URL   VAELWAY_LATEST_URL (vaelway.com, then GitHub dev)
      --target SLUG      VAELWAY_TARGET (normalized slug or Rust target triple)
      --libc gnu|musl    VAELWAY_LIBC (Linux only; default: detected libc)
      --no-modify-path   VAELWAY_NO_MODIFY_PATH=1/true/yes (suppress PATH hint)
  -q, --quiet            VAELWAY_QUIET=1/true/yes
  -h, --help
CLI overrides environment. Installs bin/vaelway and share/vaelway/LICENSE.md.
HTTPS/TLS 1.2+ only; VAELWAY_ALLOW_INSECURE_LOCALHOST=1 permits loopback HTTP tests.
EOF
}
while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    -q|--quiet) QUIET=1; shift ;;
    --no-modify-path) NO_MODIFY_PATH=1; shift ;;
    -v|--version|-d|--install-dir|--release-base|--latest-url|--target|--libc)
      [[ $# -ge 2 && -n $2 ]] || die "$1 requires a value"
      case "$1" in
        -v|--version) VERSION=$2 ;;
        -d|--install-dir) INSTALL_DIR=$2 ;;
        --release-base) RELEASE_BASE=$2 ;;
        --latest-url) LATEST_URL=$2 ;;
        --target) TARGET=$2 ;;
        --libc) LIBC=$2 ;;
      esac
      shift 2 ;;
    *) die "unknown argument: $1" ;;
  esac
done

# The local exception matches a complete authority, not localhost.attacker or userinfo.
check_url() {
  local url=$1 re='^http://(127\.0\.0\.1|localhost)(:[0-9]+)?(/|$)'
  [[ ! $url =~ [[:cntrl:][:space:]] && $url != *\\* ]] || return 1
  case "$url" in
    https://*) [[ $url =~ ^https://[A-Za-z0-9][A-Za-z0-9.:-]*(/|$) ]] ;;
    http://*) [[ ${VAELWAY_ALLOW_INSECURE_LOCALHOST-} == 1 && $url =~ $re ]] ;;
    *) return 1 ;;
  esac
}
download() {
  local url=$1 dest=$2 cap=$3 proto='=https'
  check_url "$url" || die "unsafe download URL"
  # Redirects may never downgrade HTTPS; local test redirects stay local by
  # disabling redirects entirely for HTTP.
  if [[ $url == http://* ]]; then
    curl -fsS --proto '=http' --max-time 300 --max-filesize "$cap" -o "$dest" "$url"
  else
    curl -fsSL --proto "$proto" --proto-redir '=https' --tlsv1.2 \
      --max-redirs 5 --max-time 300 --max-filesize "$cap" -o "$dest" "$url"
  fi || return 1
  local size
  size=$(wc -c < "$dest")
  [[ $size -gt 0 && $size -le $cap ]]
}
valid_version() {
  local re='^v[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9]+([.-][A-Za-z0-9]+)*)?$'
  [[ ${#1} -le 80 && $1 =~ $re ]]
}
[[ -n $INSTALL_DIR && ! $INSTALL_DIR =~ [[:cntrl:]] ]] || die "invalid install directory"
ancestor=$INSTALL_DIR
while [[ $ancestor != / && $ancestor != . ]]; do
  [[ ! -L $ancestor ]] || die "symlink in install path"
  parent=$(dirname -- "$ancestor")
  [[ $parent != "$ancestor" ]] || break
  ancestor=$parent
done
mkdir -p -- "$INSTALL_DIR"
INSTALL_DIR=$(cd -- "$INSTALL_DIR" && pwd -P)
[[ $INSTALL_DIR != / ]] || die "refusing root install directory"
check_url "$RELEASE_BASE" || die "unsafe release base"
if [[ -n $LATEST_URL ]]; then check_url "$LATEST_URL" || die "unsafe latest URL"; fi
command -v curl >/dev/null || die "curl is required"
TMP_ROOT=$(mktemp -d "${TMPDIR:-/tmp}/vaelway-install.XXXXXX")
PARTIAL=''
cleanup() { rm -rf -- "$TMP_ROOT"; if [[ -n $PARTIAL ]]; then rm -f -- "$PARTIAL"; fi; }
trap cleanup EXIT
trap 'exit 130' INT TERM
if [[ -z $VERSION ]]; then
  urls=(https://vaelway.com/latest.txt https://raw.githubusercontent.com/vaelworks/vaelway/dev/latest.txt)
  if [[ -n $LATEST_URL ]]; then urls=("$LATEST_URL"); fi
  for url in "${urls[@]}"; do
    if download "$url" "$TMP_ROOT/latest.txt" 128; then
      # Do not let Bash silently discard NUL bytes.
      cmp -s "$TMP_ROOT/latest.txt" <(tr -d '\000' < "$TMP_ROOT/latest.txt") || die "NUL in latest.txt"
      VERSION=$(cat "$TMP_ROOT/latest.txt")
      VERSION=${VERSION%$'\r'}
      if valid_version "$VERSION"; then break; fi
      VERSION=''
    fi
  done
fi
valid_version "$VERSION" || die "invalid or unavailable release tag"
case "$LIBC" in ''|gnu|musl) ;; *) die "unsupported libc (expected gnu or musl)" ;; esac
if [[ -z $TARGET ]]; then
  arch=$(uname -m)
  case "$(uname -s)" in
    Linux)
      os=linux
      if [[ -z $LIBC ]]; then
        LIBC=gnu
        if [[ -f /etc/alpine-release ]] || { ldd --version 2>&1 || true; } | grep -qi musl; then LIBC=musl; fi
      fi ;;
    Darwin)
      os=macos
      if [[ $(sysctl -n sysctl.proc_translated 2>/dev/null || true) == 1 ]]; then arch=arm64; fi ;;
    MINGW*|MSYS*|CYGWIN*)
      os=windows
      arch=${PROCESSOR_ARCHITEW6432:-${PROCESSOR_ARCHITECTURE:-$arch}} ;;
    *) die "unsupported operating system" ;;
  esac
  case "$arch" in x86_64|amd64|AMD64) arch=amd64 ;; aarch64|arm64|ARM64) arch=arm64 ;; armv7*|armv8l|armhf) arch=arm32 ;; *) die "unsupported architecture" ;; esac
  TARGET="$os-$arch"
  if [[ $os == linux && $LIBC == musl ]]; then TARGET="$TARGET-musl"; fi
fi
# Explicit targets (including libc suffixes) take precedence over libc detection.
case "$TARGET" in
  x86_64-unknown-linux-gnu) TARGET=linux-amd64 ;;
  aarch64-unknown-linux-gnu) TARGET=linux-arm64 ;;
  x86_64-unknown-linux-musl) TARGET=linux-amd64-musl ;;
  aarch64-unknown-linux-musl) TARGET=linux-arm64-musl ;;
  armv7-unknown-linux-gnueabihf|linux-armv7) TARGET=linux-arm32 ;;
  armv7-unknown-linux-musleabihf|linux-armv7-musl) TARGET=linux-arm32-musl ;;
  x86_64-apple-darwin) TARGET=macos-amd64 ;;
  aarch64-apple-darwin) TARGET=macos-arm64 ;;
  x86_64-pc-windows-msvc) TARGET=windows-amd64 ;;
  aarch64-pc-windows-msvc) TARGET=windows-arm64 ;;
esac
case "$TARGET" in
  linux-amd64|linux-arm64|linux-amd64-musl|linux-arm64-musl|linux-arm32|linux-arm32-musl|macos-amd64|macos-arm64) ext=tar.gz; exe=vaelway ;;
  windows-amd64|windows-arm64) ext=zip; exe=vaelway.exe ;;
  *) die "unsupported release target" ;;
esac
bundle="vaelway-$VERSION-$TARGET"
asset="$bundle.$ext"
download "${RELEASE_BASE%/}/$VERSION/SHA256SUMS" "$TMP_ROOT/SHA256SUMS" 1048576 || die "checksum download failed"
download "${RELEASE_BASE%/}/$VERSION/$asset" "$TMP_ROOT/$asset" 268435456 || die "archive download failed"
expected=$(awk -v name="$asset" '$2 == name && length($1)==64 && $1 !~ /[^0-9a-fA-F]/ { n++; hash=tolower($1) } END { if(n!=1) exit 1; print hash }' "$TMP_ROOT/SHA256SUMS") || die "missing or duplicate checksum"
if command -v sha256sum >/dev/null; then
  actual=$(sha256sum "$TMP_ROOT/$asset")
else
  actual=$(shasum -a 256 "$TMP_ROOT/$asset")
fi
[[ ${actual%% *} == "$expected" ]] || die "SHA-256 mismatch"

# Fail closed: only the exact release layout is accepted. Listings must agree;
# duplicate names and directory/file type mismatches are rejected before extract.
if [[ $ext == zip ]]; then
  command -v unzip >/dev/null || die "unzip (with zipinfo support) is required"
  unzip -Z1 "$TMP_ROOT/$asset" > "$TMP_ROOT/names"
  unzip -Z -l "$TMP_ROOT/$asset" > "$TMP_ROOT/verbose"
else
  tar -tzf "$TMP_ROOT/$asset" > "$TMP_ROOT/names"
  tar -tvzf "$TMP_ROOT/$asset" > "$TMP_ROOT/verbose"
fi
awk -v root="$bundle" -v bin="$exe" '
  {
    if (seen[$0]++ || length($0)>256) exit 1
    if ($0==root "/" || $0==root "/examples/") next
    if ($0==root "/" bin) { b++; next }
    if ($0==root "/LICENSE.md") { l++; next }
    if ($0==root "/README.md" || $0==root "/CHANGELOG.md" ||
        $0==root "/examples/vaelway.ucl" || $0==root "/examples/vaelway.toml") next
    exit 1
  }
  END { if(b!=1 || l!=1 || NR>8) exit 1 }
' "$TMP_ROOT/names" || die "unsafe archive paths"
# GNU tar and bsdtar have fixed, different size columns. Zipinfo -l uses
# column 4. Never infer a size from arbitrary owner/group names.
awk -v zip="$ext" -v root="$bundle" -v bin="$exe" '
  function fail() { bad=1; exit 1 }
  {
    if (zip=="zip" && $0 !~ /^[?dlbpcs-][rwxstST?-]/) next
    mode=substr($1,1,1)
    if(mode!="-" && mode!="d" && !(zip=="zip" && mode=="?")) fail()
    if ($0 ~ / link to | -> /) fail()
    if(zip=="zip") size=$4
    else if(index($2,"/")) { size=$3; date=$4 }
    else { size=$5; date=$6 }
    if(size !~ /^[0-9]+$/ || length(size)>12) fail()
    if(zip!="zip" && date !~ /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]$/ &&
       date !~ /^(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)$/) fail()
    name=$NF
    dir=(name==root "/" || name==root "/examples/")
    if ((mode=="d") != dir) fail()
    total+=size; count++
    if(total>268435456 || count>8) fail()
  }
  END { if(bad || count<2) exit 1; print count }
' "$TMP_ROOT/verbose" > "$TMP_ROOT/count" || die "unsafe archive types or expanded size"
[[ $(cat "$TMP_ROOT/count") -eq $(wc -l < "$TMP_ROOT/names") ]] || die "archive listing mismatch"
mkdir "$TMP_ROOT/extract"
if [[ $ext == zip ]]; then
  unzip -q "$TMP_ROOT/$asset" -d "$TMP_ROOT/extract"
else
  tar -xzf "$TMP_ROOT/$asset" -C "$TMP_ROOT/extract"
fi
[[ -z $(find "$TMP_ROOT/extract" -type l -print) ]] || die "symlink in payload"
# Do not follow a redirected bin/share directory or destination.
for path in "$INSTALL_DIR/bin" "$INSTALL_DIR/share" "$INSTALL_DIR/share/vaelway"; do
  [[ ! -L $path ]] || die "symlink in install path"
  mkdir -p -- "$path"
done
atomic_install() {
  local src=$1 dest=$2 mode=$3
  [[ -f $src && ! -L $src && ! -L $dest && ! -d $dest ]] || die "non-regular install file"
  PARTIAL=$(mktemp "${dest}.new.XXXXXX")
  cat "$src" > "$PARTIAL"
  chmod "$mode" "$PARTIAL"
  mv -f -- "$PARTIAL" "$dest"
  PARTIAL=''
}
atomic_install "$TMP_ROOT/extract/$bundle/$exe" "$INSTALL_DIR/bin/$exe" 0755
atomic_install "$TMP_ROOT/extract/$bundle/LICENSE.md" "$INSTALL_DIR/share/vaelway/LICENSE.md" 0644
output=$("$INSTALL_DIR/bin/$exe" --version) || die "installed binary failed --version"
[[ ${output%$'\r'} == "vaelway ${VERSION#v}" ]] || die "installed version mismatch"
log "$output installed in $INSTALL_DIR/bin"
if [[ $QUIET == 0 && $NO_MODIFY_PATH == 0 ]]; then
  case ":$PATH:" in
    *":$INSTALL_DIR/bin:"*) ;;
    *) printf 'Shell profiles unchanged. Add to PATH:\n  export PATH=%q:"$PATH"\n' "$INSTALL_DIR/bin" ;;
  esac
fi
