#!/bin/sh
# Olem One-Command Installer for macOS & Linux
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/SuperGness/olem/main/install.sh | sh
#   curl -fsSL https://raw.githubusercontent.com/SuperGness/olem/main/install.sh | sh -s -- --yes
#   curl -fsSL https://raw.githubusercontent.com/SuperGness/olem/main/install.sh | sh -s -- --host agy,claude

set -eu

REPO="${OLEM_REPO:-SuperGness/olem}"
VERSION="${OLEM_VERSION:-latest}"
INSTALL_DIR="${OLEM_INSTALL_DIR:-$HOME/.local/bin}"
MODE="${OLEM_MODE:-}"
NO_SETUP="${OLEM_NO_SETUP:-0}"
YES="${OLEM_YES:-0}"
HOSTS_ARG="${OLEM_HOSTS:-${OLEM_HOST:-}}"
FROM_ARCHIVE="${OLEM_ARCHIVE:-}"
FROM_SHA256=""

OLD_STTY=""
CURSOR_HIDDEN=0
TMP_DIR=""
STAGE_BIN=""

usage() {
  cat <<'EOF'
Olem Installer (macOS & Linux)

Detects installed AI coding tools (Google Antigravity, Claude Code, Codex CLI,
DeepSeek Harness, Pi Coding Agent, CodeBuddy, Kimi Code, Qoder) and lets you
choose which ones to configure globally.

Options:
  --version <vX.Y.Z|latest>   Release version to install (default: latest)
  --repo <owner/repo>         GitHub repository (default: SuperGness/olem)
  --install-dir <dir>         Target directory for `olem` binary (default: ~/.local/bin)
  --mode <lite|full>          Mode passed to `olem setup` (default: saved mode or full)
  --host, --hosts <list>      Comma-separated hosts to configure without prompting
                              (agy,claude,codex,dsh,pi,codebuddy,kimi,qoder, all, or none)
  -y, --yes                   Non-interactive mode: auto-configure detected hosts
  --no-setup                  Only install the binary; skip host configuration
  --from-archive <path>       Install from a local .tar.gz archive (offline / CI)
  --sha256-file <path>        Optional .sha256 file when using --from-archive
  -h, --help                  Show this help message

Environment Variables:
  OLEM_VERSION, OLEM_REPO, OLEM_INSTALL_DIR, OLEM_MODE,
  OLEM_HOSTS / OLEM_HOST, OLEM_YES=1, OLEM_NO_SETUP=1, OLEM_NON_INTERACTIVE=1
EOF
}

log() {
  printf '[olem-install] %s\n' "$*"
}

err() {
  printf '[olem-install] ERROR: %s\n' "$*" >&2
  exit 1
}

while [ "$#" -gt 0 ]; do
  option="$1"
  shift
  case "$option" in
    --version|--repo|--install-dir|--mode|--host|--hosts|--from-archive|--sha256-file)
      case "${1:-}" in
        ""|--*|-y|-h) err "Option '$option' requires a value." ;;
      esac
      case "$option" in
        --install-dir) INSTALL_DIR="$1" ;;
        --host|--hosts) HOSTS_ARG="$1" ;;
        --version) VERSION="$1" ;;
        --repo) REPO="$1" ;;
        --mode) MODE="$1" ;;
        --from-archive) FROM_ARCHIVE="$1" ;;
        --sha256-file) FROM_SHA256="$1" ;;
      esac
      shift
      ;;
    -y|--yes) YES=1 ;;
    --no-setup) NO_SETUP=1 ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      printf '[olem-install] Unknown argument: %s\n' "$option" >&2
      usage >&2
      exit 1
      ;;
  esac
done
if [ -n "$FROM_SHA256" ] && [ -z "$FROM_ARCHIVE" ]; then
  err "--sha256-file requires --from-archive."
fi
case "$MODE" in
  ""|lite|full) ;;
  *) err "Unknown mode '$MODE'. Expected lite or full." ;;
esac

enabled() {
  case "$1" in
    1|true|TRUE|yes|YES) return 0 ;;
    *) return 1 ;;
  esac
}

# Terminal colors (respect NO_COLOR and dumb terminals)
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ] && [ "${TERM:-}" != "dumb" ]; then
  C_CYAN="$(printf '\033[36m')"
  C_GREEN="$(printf '\033[32m')"
  C_YELLOW="$(printf '\033[33m')"
  C_BOLD="$(printf '\033[1m')"
  C_BCYAN="$(printf '\033[1;36m')"
  C_BGREEN="$(printf '\033[1;32m')"
  C_DIM="$(printf '\033[2m')"
  C_RESET="$(printf '\033[0m')"
else
  C_CYAN=""
  C_GREEN=""
  C_YELLOW=""
  C_BOLD=""
  C_BCYAN=""
  C_BGREEN=""
  C_DIM=""
  C_RESET=""
fi

restore_tty() {
  if [ -n "$OLD_STTY" ]; then
    stty "$OLD_STTY" </dev/tty 2>/dev/null || true
    OLD_STTY=""
  fi
  if [ "$CURSOR_HIDDEN" = "1" ]; then
    printf '\033[?25h' >/dev/tty 2>/dev/null || true
    CURSOR_HIDDEN=0
  fi
}

cleanup() {
  restore_tty
  if [ -n "$STAGE_BIN" ]; then
    rm -f "$STAGE_BIN"
  fi
  if [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ]; then
    rm -rf "$TMP_DIR"
  fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM

need_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    err "Required command '$1' was not found in PATH."
  fi
}

can_prompt_tty() {
  [ -t 1 ] || return 1
  enabled "${CI:-}" && return 1
  enabled "${OLEM_NON_INTERACTIVE:-}" && return 1
  (exec </dev/tty >/dev/tty) 2>/dev/null
}

can_use_raw_tui() {
  [ "${TERM:-}" != "dumb" ] || return 1
  command -v stty >/dev/null 2>&1 || return 1
  command -v dd >/dev/null 2>&1 || return 1
  command -v od >/dev/null 2>&1 || return 1
  stty -g </dev/tty >/dev/null 2>&1
}

format_home_path() {
  p="$1"
  case "$p" in
    "$HOME"/*) printf '%s/%s' '~' "${p#"$HOME"/}" ;;
    "$HOME") printf '~' ;;
    *) printf '%s' "$p" ;;
  esac
}

extract_managed_version() {
  file="$1"
  [ -f "$file" ] || return 0
  awk '
    /<!-- OLEM_MANAGED_START -->/ { inside=1; next }
    /<!-- OLEM_MANAGED_END -->/ { inside=0 }
    inside && /^## Olem / {
      if (match($0, /, v[0-9][^)]*/)) {
        ver = substr($0, RSTART + 3, RLENGTH - 3)
        print ver
        exit
      }
    }
  ' "$file" 2>/dev/null || true
}

# The menu has 8 fixed single-digit shortcuts. Store the selected digits
# once, in any order. Reports and commands always follow menu order.
is_checked() {
  case "$checked" in
    *"$1"*) return 0 ;;
    *) return 1 ;;
  esac
}

toggle_choice() {
  if is_checked "$1"; then
    checked="${checked%%"$1"*}${checked#*"$1"}"
  else
    checked="$checked$1"
  fi
}

toggle_all() {
  if [ "${#checked}" -eq 8 ]; then
    checked=""
  else
    checked=12345678
  fi
}

menu_item() {
  case "$1" in
    1) set -- agy 'Google Antigravity' "$agy_signal" "$agy_config" ;;
    2) set -- claude 'Claude Code' "$claude_signal" "$claude_config" ;;
    3) set -- codex 'Codex CLI' "$codex_signal" "$codex_config" ;;
    4) set -- dsh 'DeepSeek Harness (dsh)' "$dsh_signal" "$dsh_config" ;;
    5) set -- pi 'Pi Coding Agent' "$pi_signal" "$pi_config" ;;
    6) set -- codebuddy 'CodeBuddy' "$codebuddy_signal" '' ;;
    7) set -- kimi 'Kimi Code' "$kimi_signal" '' ;;
    8) set -- qoder 'Qoder' "$qoder_signal" '' ;;
  esac
  item_id="$1"
  name="$2"
  signal="$3"
  configured="$4"
}

host_signal() {
  hint=""
  cmd="$1"
  shift
  for path in "$@"; do
    if [ -e "$path" ]; then
      hint="$(format_home_path "$path")"
      break
    fi
  done
  if [ -n "$cmd" ] && command -v "$cmd" >/dev/null 2>&1; then
    hint="${hint:+$hint, }$cmd"
  fi
  printf '%s' "$hint"
}

configured_version() {
  version="$(extract_managed_version "$1")"
  printf 'configured%s' "${version:+ v$version}"
}

has_mcp_entry() {
  [ -f "$1" ] && grep -q '"mcpServers"' "$1" && grep -q '"olem"' "$1"
}

detect_dev_tools() {
  agy="${GEMINI_HOME:-$HOME/.gemini}"
  claude="${CLAUDE_CONFIG_DIR:-$HOME/.claude}"
  claude_json="${CLAUDE_CONFIG_DIR:-$HOME}/.claude.json"
  codex="${CODEX_HOME:-$HOME/.codex}"
  dsh="${DSH_HOME:-$HOME/.dsh}"
  pi="${PI_CODING_AGENT_DIR:-$HOME/.pi/agent}"
  agy_signal="$(host_signal agy "$agy")"
  jetbrains="${XDG_DATA_HOME:-$HOME/.local/share}/JetBrains"
  if [ "$(uname -s)" = Darwin ]; then jetbrains="$HOME/Library/Application Support/JetBrains"; fi
  codebuddy_signal="$(host_signal '' "$HOME"/.vscode*/extensions/tencent-cloud.coding-copilot-*/package.json "$jetbrains"/*/plugins/coding-copilot-jetbrains/lib/*.jar)"
  kimi_signal="$(host_signal kimi "${KIMI_CODE_HOME:-$HOME/.kimi-code}" "$HOME"/.vscode*/extensions/moonshot-ai.kimi-code-*/package.json)"
  qoder_signal="$(host_signal qoder)"
  if [ -z "$qoder_signal" ] && command -v qodercli >/dev/null 2>&1; then qoder_signal=qodercli; fi
  if [ "$(uname -s)" = Darwin ]; then
    for app in Antigravity CodeBuddy Qoder; do
      if [ -d "$HOME/Applications/$app.app" ] \
        || { [ "$HOME" = "/Users/$(id -un)" ] && [ -d "/Applications/$app.app" ]; }; then
        case "$app" in
          Antigravity) agy_signal="${agy_signal:-$app.app}" ;;
          CodeBuddy) codebuddy_signal="${codebuddy_signal:-$app.app}" ;;
          Qoder) qoder_signal="${qoder_signal:-$app.app}" ;;
        esac
      fi
    done
  fi
  claude_signal="$(host_signal claude "$claude" "$claude_json")"
  codex_signal="$(host_signal codex "$codex")"
  dsh_signal="$(host_signal dsh "$dsh")"
  pi_signal="$(host_signal pi "$pi")"

  plugin="$agy/config/plugins/olem"
  agy_config=""
  if [ -f "$plugin/plugin.json" ] && grep -q '"olem"' "$plugin/mcp_config.json" 2>/dev/null; then
    agy_config="$(configured_version "$plugin/rules/AGENTS.md")"
  fi
  claude_config=""
  if has_mcp_entry "$claude_json"; then
    claude_config="$(configured_version "$claude/CLAUDE.md")"
  fi
  codex_config=""
  if grep -q '\[mcp_servers\.olem\]' "$codex/config.toml" 2>/dev/null; then
    codex_config="$(configured_version "$codex/AGENTS.md")"
  fi
  dsh_config=""
  for patch in "$dsh"/profiles/*/cordis.patch.yml; do
    if [ -f "$patch" ] && grep -q 'mcp-olem' "$patch"; then
      dsh_config="$(configured_version "$dsh/AGENTS.md")"
      break
    fi
  done
  pi_config=""
  if has_mcp_entry "$pi/mcp.json" || grep -q '^// OLEM_MANAGED_EXTENSION' "$pi/extensions/olem.ts" 2>/dev/null; then
    pi_config="$(configured_version "$pi/AGENTS.md")"
  fi
  defaults=""
  for i in 1 2 3 4 5 6 7 8; do
    menu_item "$i"
    if [ -n "$signal$configured" ]; then
      defaults="$defaults$i"
    fi
  done
  checked="$defaults"
}

selected_hosts() {
  result=""
  for i in 1 2 3 4 5 6 7 8; do
    is_checked "$i" || continue
    menu_item "$i"
    if [ "$1" = names ]; then
      result="${result:+$result, }$name"
    else
      result="${result:+$result,}$item_id"
    fi
  done
  printf '%s' "$result"
}

normalize_explicit_hosts() {
  raw="$1"
  lower="$(printf '%s' "$raw" | tr '[:upper:]' '[:lower:]' | tr -d ' \t')"
  case "$lower" in
    "") err "Empty host list. Use --host none to install only the binary." ;;
    none)
      printf 'NONE'
      return 0
      ;;
    all)
      printf 'all'
      return 0
      ;;
  esac

  out=""
  tokens="$lower,"
  while [ -n "$tokens" ]; do
    tok="${tokens%%,*}"
    tokens="${tokens#*,}"
    case "$tok" in
      agy|antigravity) tok="agy" ;;
      claude|claude-code) tok="claude" ;;
      codex) tok="codex" ;;
      dsh|deepseek) tok="dsh" ;;
      pi|codebuddy|kimi|qoder) ;;
      "") continue ;;
      *)
        err "Unknown host '$tok'. Expected one of: agy, claude, codex, dsh, pi, codebuddy, kimi, qoder, all, none."
        ;;
    esac
    case ",${out}," in
      *",${tok},"*) ;;
      *) out="${out:+$out,}$tok" ;;
    esac
  done
  [ -n "$out" ] || err "Empty host list. Use --host none to install only the binary."
  printf '%s' "$out"
}

format_host_meta() {
  meta="${C_DIM}not detected${C_RESET}"
  if [ -n "$signal$configured" ]; then
    meta="${C_GREEN}detected${C_RESET}${signal:+ $C_DIM($signal)$C_RESET}"
  fi
  if [ -n "$configured" ]; then
    meta="$meta ${C_DIM}·${C_RESET} ${C_CYAN}$configured${C_RESET}"
  fi
}

render_tui_frame() {
  cursor="$1"
  prev="$2"
  if [ "$prev" -gt 0 ]; then
    printf '\033[%dA\r' "$prev" >/dev/tty
  fi

  printf '\r\033[2K%s◆%s  %sOlem Installer%s %s(mode=%s)%s\r\n' \
    "$C_CYAN" "$C_RESET" "$C_BOLD" "$C_RESET" "$C_DIM" "${MODE:-saved or full}" "$C_RESET" >/dev/tty
  printf '\r\033[2K%s│%s  Select AI coding tools to configure globally:\r\n' \
    "$C_CYAN" "$C_RESET" >/dev/tty
  printf '\r\033[2K%s│%s  %s↑/↓ move · Space toggle · a all · d detected · Enter install · q cancel%s\r\n' \
    "$C_CYAN" "$C_RESET" "$C_DIM" "$C_RESET" >/dev/tty
  printf '\r\033[2K%s│%s\r\n' "$C_CYAN" "$C_RESET" >/dev/tty

  for i in 1 2 3 4 5 6 7 8; do
    menu_item "$i"
    format_host_meta "$i"
    if [ "$i" = "$cursor" ]; then
      ptr="${C_BCYAN}❯${C_RESET}"
      label_style="$C_BOLD"
    else
      ptr=" "
      label_style=""
    fi
    if is_checked "$i"; then
      box="${C_BGREEN}[✓]${C_RESET}"
    else
      box="${C_DIM}[ ]${C_RESET}"
    fi
    printf '\r\033[2K%s│%s  %s %s %s%-24s%s %s\r\n' \
      "$C_CYAN" "$C_RESET" "$ptr" "$box" "$label_style" "$name" "${label_style:+$C_RESET}" "$meta" >/dev/tty
  done

  printf '\r\033[2K%s│%s\r\n' "$C_CYAN" "$C_RESET" >/dev/tty
  cnt="${#checked}"
  dcnt="${#defaults}"
  if [ "$cnt" -gt 0 ]; then
    printf '\r\033[2K%s└%s  %s%d selected%s %s— press Enter to install%s\r\n' \
      "$C_CYAN" "$C_RESET" "$C_BGREEN" "$cnt" "$C_RESET" "$C_DIM" "$C_RESET" >/dev/tty
  elif [ "$dcnt" -gt 0 ]; then
    printf '\r\033[2K%s└%s  %s0 selected — Space to toggle, or Enter for binary-only%s\r\n' \
      "$C_CYAN" "$C_RESET" "$C_DIM" "$C_RESET" >/dev/tty
  else
    printf '\r\033[2K%s└%s  %sNo tools auto-detected — Space to check, or Enter for binary-only%s\r\n' \
      "$C_CYAN" "$C_RESET" "$C_DIM" "$C_RESET" >/dev/tty
  fi
}

read_byte_hex() {
  dd bs=1 count=1 </dev/tty 2>/dev/null | od -An -tx1 | tr -d ' \t\r\n'
}

prompt_hosts_tui() {
  cursor=1
  for i in 1 2 3 4 5 6 7 8; do
    if is_checked "$i"; then
      cursor=$i
      break
    fi
  done

  OLD_STTY="$(stty -g </dev/tty 2>/dev/null || true)"
  stty -icanon -echo -isig min 1 time 0 </dev/tty 2>/dev/null
  printf '\033[?25l' >/dev/tty
  CURSOR_HIDDEN=1

  rendered=0
  action=""
  while :; do
    render_tui_frame "$cursor" "$rendered"
    rendered=14

    key="$(read_byte_hex)"
    if [ "$key" = "1b" ]; then
      stty -icanon -echo -isig min 0 time 1 </dev/tty 2>/dev/null || true
      case "$(read_byte_hex)" in
        "") key="" ;;
        5b|4f)
          case "$(read_byte_hex)" in
            41) key=6b ;;
            42) key=6a ;;
          esac
          ;;
      esac
      stty -icanon -echo -isig min 1 time 0 </dev/tty 2>/dev/null || true
    fi
    case "$key" in
      ""|03|04|71|51)
        action=cancel
        break
        ;;
      0d|0a) break ;;
      20) toggle_choice "$cursor" ;;
      6b|4b) cursor=$(( (cursor + 6) % 8 + 1 )) ;;
      6a|4a) cursor=$(( cursor % 8 + 1 )) ;;
      61|41) toggle_all ;;
      64|44) checked="$defaults" ;;
      3[1-8])
        cursor="${key#3}"
        toggle_choice "$cursor"
        ;;
    esac
  done

  if [ "$rendered" -gt 0 ]; then
    printf '\033[%dA\r\033[J' "$rendered" >/dev/tty
  fi
  restore_tty

  if [ "$action" = "cancel" ]; then
    printf '%s■%s  Installation cancelled %s— no files were modified.%s\n' \
      "$C_YELLOW" "$C_RESET" "$C_DIM" "$C_RESET"
    exit 0
  fi

  SELECTED_HOSTS="$(selected_hosts ids)"
  if [ -n "$SELECTED_HOSTS" ]; then
    printf '%s◇%s  Selected tools: %s%s%s\n' \
      "$C_CYAN" "$C_RESET" "$C_BOLD" "$(selected_hosts names)" "$C_RESET"
  else
    printf '%s◇%s  No tools selected %s— installing olem binary only.%s\n' \
      "$C_CYAN" "$C_RESET" "$C_DIM" "$C_RESET"
  fi
}

prompt_hosts_numbered() {
  printf 'Olem Installer (mode=%s)\n' "${MODE:-saved or full}" >/dev/tty
  while :; do
    printf '\nSelect AI coding tools to configure globally:\n' >/dev/tty
    for i in 1 2 3 4 5 6 7 8; do
      menu_item "$i"
      mark=" "
      is_checked "$i" && mark="x"
      if [ -n "$signal$configured" ]; then
        status="detected${signal:+: $signal}${configured:+, $configured}"
      else
        status="not detected"
      fi
      printf '  %d) [%s] %-24s (%s)\n' "$i" "$mark" "$name" "$status" >/dev/tty
    done
    printf "Toggle numbers (e.g. 1,2), 'a' all, 'd' detected, Enter confirm, 'q' cancel: " >/dev/tty
    if ! IFS= read -r line </dev/tty; then
      printf '\nInstallation cancelled — no files were modified.\n'
      exit 0
    fi
    trimmed="$(printf '%s' "$line" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
    if [ -z "$trimmed" ]; then
      break
    fi
    lower="$(printf '%s' "$trimmed" | tr '[:upper:]' '[:lower:]')"
    case "$lower" in
      q|quit|cancel|exit)
        printf 'Installation cancelled — no files were modified.\n'
        exit 0
        ;;
      a|all)
        toggle_all
        continue
        ;;
      d|detected)
        checked="$defaults"
        continue
        ;;
    esac

    tokens="$(printf '%s' "$lower" | tr '[:space:]' ','),"
    while [ -n "$tokens" ]; do
      tok="${tokens%%,*}"
      tokens="${tokens#*,}"
      case "$tok" in
        1|agy|antigravity) toggle_choice 1 ;;
        2|claude|claude-code) toggle_choice 2 ;;
        3|codex) toggle_choice 3 ;;
        4|dsh|deepseek) toggle_choice 4 ;;
        5|pi) toggle_choice 5 ;;
        6|codebuddy) toggle_choice 6 ;;
        7|kimi) toggle_choice 7 ;;
        8|qoder) toggle_choice 8 ;;
      esac
    done
  done

  SELECTED_HOSTS="$(selected_hosts ids)"
  if [ -n "$SELECTED_HOSTS" ]; then
    printf 'Selected tools: %s\n' "$(selected_hosts names)"
  else
    printf 'No tools selected — installing olem binary only.\n'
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
    curl -fsSL --retry 3 --connect-timeout 15 --max-time 300 "$url" -o "$dest"
  elif command -v wget >/dev/null 2>&1; then
    wget -q -T 60 -t 4 -O "$dest" "$url"
  else
    err "Neither 'curl' nor 'wget' is installed."
  fi
}

resolve_latest_tag() {
  url="https://github.com/${REPO}/releases/latest"
  if command -v curl >/dev/null 2>&1; then
    final_url="$(curl -fsSLI --retry 3 --max-time 30 -o /dev/null -w '%{url_effective}' "$url")" \
      || err "Could not resolve latest release from $url."
  elif command -v wget >/dev/null 2>&1; then
    headers="$(wget -T 30 -t 4 --server-response --max-redirect=5 -O /dev/null "$url" 2>&1)" \
      || err "Could not resolve latest release from $url."
    final_url="$(printf '%s\n' "$headers" | awk 'tolower($1)=="location:" {url=$2} END {sub(/\r$/, "", url); print url}')"
  else
    err "Neither 'curl' nor 'wget' is installed."
  fi
  tag="${final_url##*/}"
  case "$tag" in
    v[0-9]*) printf '%s' "$tag" ;;
    *) err "Could not resolve latest release tag from $url (got '$final_url')." ;;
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

# Step 1: Resolve host selection before downloading/modifying disk
SELECTED_HOSTS=""
if ! enabled "$NO_SETUP"; then
  if [ -n "$HOSTS_ARG" ]; then
    norm="$(normalize_explicit_hosts "$HOSTS_ARG")"
    if [ "$norm" = "NONE" ]; then
      NO_SETUP="1"
    else
      SELECTED_HOSTS="$norm"
      log "Target hosts specified: ${SELECTED_HOSTS}"
    fi
  elif [ -f "$INSTALL_DIR/olem" ] && [ -z "$MODE" ] && ! enabled "$YES"; then
    # An in-place upgrade must not enroll newly detected hosts.
    SELECTED_HOSTS=existing
  else
    if ! enabled "$YES" && can_prompt_tty; then
      detect_dev_tools
      if can_use_raw_tui; then
        prompt_hosts_tui
      else
        prompt_hosts_numbered
      fi
    else
      # The CLI can distinguish installed clients from leftover settings directories.
      SELECTED_HOSTS=detected
    fi
  fi
fi

need_cmd tar
need_cmd mktemp

TMP_DIR="$(mktemp -d 2>/dev/null || mktemp -d -t olem-install)"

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
[ ! -d "$DEST_BIN" ] || err "Expected a binary path, found a directory: $DEST_BIN"
STAGE_BIN="$(mktemp "${INSTALL_DIR}/.olem.XXXXXXXX")"

cp "$BIN_SRC" "$STAGE_BIN"
chmod 0755 "$STAGE_BIN"
if [ "$(uname -s)" = "Darwin" ] && command -v xattr >/dev/null 2>&1; then
  xattr -d com.apple.quarantine "$STAGE_BIN" 2>/dev/null || true
fi
INSTALLED_VER="$("$STAGE_BIN" --version)" || err "Cannot run the extracted binary. Existing installation unchanged."
case "$INSTALLED_VER" in
  "olem "[0-9]*) ;;
  *) err "Unexpected --version response: $INSTALLED_VER" ;;
esac
if [ -z "$FROM_ARCHIVE" ] && [ "${INSTALLED_VER#olem }" != "${TAG#v}" ]; then
  err "Expected $TAG, got $INSTALLED_VER. Existing installation unchanged."
fi
mv -f "$STAGE_BIN" "$DEST_BIN"
STAGE_BIN=""
log "Installed ${INSTALLED_VER} -> ${DEST_BIN}"

if ! enabled "$NO_SETUP"; then
  if [ "$SELECTED_HOSTS" = existing ]; then
    # An explicitly selected older release may predate the migrate command.
    if "$DEST_BIN" migrate --help >/dev/null 2>&1; then
      OLEM_INSTALL_DIR="$INSTALL_DIR" "$DEST_BIN" migrate
    else
      log "This release lacks automatic host migration. Run 'olem setup' to refresh your hosts."
    fi
  elif [ -n "$SELECTED_HOSTS" ]; then
    log "Configuring selected host(s): ${SELECTED_HOSTS} (mode=${MODE:-saved or full})..."
    set -- setup --binary "$DEST_BIN"
    case "$SELECTED_HOSTS" in
      all|agy,claude,codex,dsh,pi,codebuddy,kimi,qoder) set -- "$@" --all ;;
      detected) set -- "$@" --yes ;;
      *) set -- "$@" --host "$SELECTED_HOSTS" ;;
    esac
    if [ -n "$MODE" ]; then
      set -- "$@" --mode "$MODE"
    fi
    OLEM_INSTALL_DIR="$INSTALL_DIR" "$DEST_BIN" "$@"
  else
    log "Skipped host configuration. Run 'olem setup' anytime to interactively select AI coding tools."
  fi
fi

case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    printf '\n'
    log "Note: '${INSTALL_DIR}' is not in your current shell PATH."
    log "Add it to ~/.zshrc or ~/.bashrc:"
    printf '  export PATH="%s:%s"\n' "$INSTALL_DIR" "\$PATH"
    ;;
esac
