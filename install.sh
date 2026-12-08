#!/bin/sh
# Olem One-Command Installer for macOS & Linux
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/SuperGness/olem/main/install.sh | sh
#   curl -fsSL https://raw.githubusercontent.com/SuperGness/olem/main/install.sh | sh -s -- --mode full

set -eu

REPO="${OLEM_REPO:-SuperGness/olem}"
VERSION="${OLEM_VERSION:-latest}"
INSTALL_DIR="${OLEM_INSTALL_DIR:-$HOME/.local/bin}"
MODE="${OLEM_MODE:-full}"
NO_SETUP="${OLEM_NO_SETUP:-0}"
FROM_ARCHIVE="${OLEM_ARCHIVE:-}"
FROM_SHA256=""

usage() {
  cat <<'EOF'
Olem Installer (macOS & Linux)

Options:
  --version <vX.Y.Z|latest>   Release version to install (default: latest)
  --repo <owner/repo>         GitHub repository (default: SuperGness/olem)
  --install-dir <dir>         Target directory for `olem` binary (default: ~/.local/bin)
  --mode <lite|full|ultra>    Mode passed to `olem setup` (default: full)
  --no-setup                  Only install the binary; skip automatic `olem setup`
  --from-archive <path>       Install from a local .tar.gz archive (offline / CI verification)
  --sha256-file <path>        Optional .sha256 file when using --from-archive
  -h, --help                  Show this help message
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --version)
      VERSION="$2"
      shift 2
      ;;
    --repo)
      REPO="$2"
      shift 2
      ;;
    --install-dir)
      INSTALL_DIR="$2"
      shift 2
      ;;
    --mode)
      MODE="$2"
      shift 2
      ;;
    --no-setup)
      NO_SETUP="1"
      shift
      ;;
    --from-archive)
      FROM_ARCHIVE="$2"
      shift 2
      ;;
    --sha256-file)
      FROM_SHA256="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "[olem-install] Unknown argument: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

log() {
  printf '[olem-install] %s\n' "$*"
}

err() {
  printf '[olem-install] ERROR: %s\n' "$*" >&2
  exit 1
}

need_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    err "Required command '$1' was not found in PATH."
  fi
}

detect_target() {
  os_name="$(uname -s)"
  arch_name="$(uname -m)"

  case "$os_name" in
    Darwin)
      os_part="apple-darwin"
      # Prefer native arm64 binary even when running inside an x86_64 Rosetta shell on Apple Silicon
      if [ "$arch_name" = "x86_64" ] && command -v sysctl >/dev/null 2>&1; then
        if [ "$(sysctl -n hw.optional.arm64 2>/dev/null || echo 0)" = "1" ]; then
          arch_name="arm64"
        fi
      fi
      ;;
    Linux)
      os_part="unknown-linux-gnu"
      ;;
    *)
      err "Unsupported OS '$os_name'. On Windows, use install.ps1 via PowerShell."
      ;;
  esac

  case "$arch_name" in
    arm64|aarch64)
      arch_part="aarch64"
      ;;
    x86_64|amd64)
      arch_part="x86_64"
      ;;
    *)
      err "Unsupported CPU architecture '$arch_name'."
      ;;
  esac

  printf '%s-%s' "$arch_part" "$os_part"
}

fetch_file() {
  url="$1"
  dest="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --retry 3 "$url" -o "$dest"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$dest" "$url"
  else
    err "Neither 'curl' nor 'wget' is installed."
  fi
}

resolve_latest_tag() {
  if command -v curl >/dev/null 2>&1; then
    final_url="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/${REPO}/releases/latest")"
  elif command -v wget >/dev/null 2>&1; then
    final_url="$(wget --server-response --max-redirect=5 -O /dev/null "https://github.com/${REPO}/releases/latest" 2>&1 | awk '/^  Location: /{print $2}' | tail -n 1 | tr -d '\r')"
  else
    err "Neither 'curl' nor 'wget' is installed."
  fi
  tag="${final_url##*/}"
  case "$tag" in
    v*) printf '%s' "$tag" ;;
    *) err "Could not resolve latest release tag from https://github.com/${REPO}/releases/latest (got '$final_url')." ;;
  esac
}

compute_sha256() {
  file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$file" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$file" | awk '{print $1}'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 "$file" | awk '{print $NF}'
  else
    err "No SHA-256 tool found (expected sha256sum, shasum, or openssl)."
  fi
}

verify_checksum() {
  archive_file="$1"
  sha_file="$2"
  expected="$(awk '{print $1}' "$sha_file" | tr '[:upper:]' '[:lower:]')"
  if [ -z "$expected" ]; then
    err "Checksum file '$sha_file' is empty."
  fi
  actual="$(compute_sha256 "$archive_file" | tr '[:upper:]' '[:lower:]')"
  if [ "$expected" != "$actual" ]; then
    err "SHA-256 verification failed! Expected $expected, got $actual."
  fi
  log "Verified SHA-256 checksum ($actual)"
}

need_cmd tar
need_cmd mktemp

TMP_DIR="$(mktemp -d 2>/dev/null || mktemp -d -t olem-install)"
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT INT TERM

if [ -n "$FROM_ARCHIVE" ]; then
  [ -f "$FROM_ARCHIVE" ] || err "Archive not found: $FROM_ARCHIVE"
  ARCHIVE_PATH="$FROM_ARCHIVE"
  if [ -n "$FROM_SHA256" ]; then
    [ -f "$FROM_SHA256" ] || err "Checksum file not found: $FROM_SHA256"
    verify_checksum "$ARCHIVE_PATH" "$FROM_SHA256"
  elif [ -f "${FROM_ARCHIVE}.sha256" ]; then
    verify_checksum "$ARCHIVE_PATH" "${FROM_ARCHIVE}.sha256"
  fi
else
  TARGET="$(detect_target)"
  if [ "$VERSION" = "latest" ]; then
    TAG="$(resolve_latest_tag)"
  else
    case "$VERSION" in
      v*) TAG="$VERSION" ;;
      *) TAG="v$VERSION" ;;
    esac
  fi
  ARCHIVE_NAME="olem-${TAG}-${TARGET}.tar.gz"
  BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"
  ARCHIVE_PATH="${TMP_DIR}/${ARCHIVE_NAME}"
  SHA_PATH="${TMP_DIR}/${ARCHIVE_NAME}.sha256"

  log "Downloading ${ARCHIVE_NAME} from ${REPO} (${TAG})..."
  fetch_file "${BASE_URL}/${ARCHIVE_NAME}" "$ARCHIVE_PATH"
  fetch_file "${BASE_URL}/${ARCHIVE_NAME}.sha256" "$SHA_PATH"
  verify_checksum "$ARCHIVE_PATH" "$SHA_PATH"
fi

EXTRACT_DIR="${TMP_DIR}/extract"
mkdir -p "$EXTRACT_DIR"
tar -xzf "$ARCHIVE_PATH" -C "$EXTRACT_DIR"

BIN_SRC=""
if [ -f "${EXTRACT_DIR}/olem" ]; then
  BIN_SRC="${EXTRACT_DIR}/olem"
else
  found="$(find "$EXTRACT_DIR" -type f -name olem | head -n 1 || true)"
  [ -n "$found" ] && BIN_SRC="$found"
fi
[ -n "$BIN_SRC" ] || err "Extracted archive did not contain 'olem' executable."

mkdir -p "$INSTALL_DIR"
DEST_BIN="${INSTALL_DIR}/olem"
STAGE_BIN="${INSTALL_DIR}/.olem.tmp.$$"

cp "$BIN_SRC" "$STAGE_BIN"
chmod 0755 "$STAGE_BIN"
if [ "$(uname -s)" = "Darwin" ] && command -v xattr >/dev/null 2>&1; then
  xattr -d com.apple.quarantine "$STAGE_BIN" 2>/dev/null || true
fi
mv -f "$STAGE_BIN" "$DEST_BIN"

INSTALLED_VER="$("$DEST_BIN" --version 2>/dev/null || echo "olem")"
log "Installed ${INSTALLED_VER} -> ${DEST_BIN}"

if [ "$NO_SETUP" != "1" ]; then
  log "Running global host setup (mode=${MODE})..."
  OLEM_INSTALL_DIR="$INSTALL_DIR" "$DEST_BIN" setup --mode "$MODE" --binary "$DEST_BIN"
fi

case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    printf '\n'
    log "Note: '${INSTALL_DIR}' is not in your current shell PATH."
    log "Add it to ~/.zshrc or ~/.bashrc:"
    printf '  export PATH="%s:$PATH"\n' "$INSTALL_DIR"
    ;;
esac
