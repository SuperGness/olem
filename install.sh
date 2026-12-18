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

usage() {
  cat <<'EOF'
Olem Installer (macOS & Linux)

Detects installed AI coding tools (Google Antigravity, Claude Code, Codex CLI,
DeepSeek Harness) and lets you interactively check which ones to configure.

Options:
  --version <vX.Y.Z|latest>   Release version to install (default: latest)
  --repo <owner/repo>         GitHub repository (default: SuperGness/olem)
  --install-dir <dir>         Target directory for `olem` binary (default: ~/.local/bin)
  --mode <lite|full|ultra>    Mode passed to `olem setup` (default: saved mode or full)
  --host, --hosts <list>      Comma-separated hosts to configure without prompting
                              (agy,claude,codex,dsh,pi, all, or none)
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

require_value() {
  if [ "$2" -lt 2 ]; then
    err "Option '$1' requires a value."
  fi
}

while [ $# -gt 0 ]; do
  case "$1" in
    --version)
      require_value "$1" "$#"
      VERSION="$2"
      shift 2
      ;;
    --repo)
      require_value "$1" "$#"
      REPO="$2"
      shift 2
      ;;
    --install-dir)
      require_value "$1" "$#"
      INSTALL_DIR="$2"
      shift 2
      ;;
    --mode)
      require_value "$1" "$#"
      MODE="$2"
      shift 2
      ;;
    --host|--hosts)
      require_value "$1" "$#"
      HOSTS_ARG="$2"
      shift 2
      ;;
    -y|--yes)
      YES="1"
      shift
      ;;
    --no-setup)
      NO_SETUP="1"
      shift
      ;;
    --from-archive)
      require_value "$1" "$#"
      FROM_ARCHIVE="$2"
      shift 2
      ;;
    --sha256-file)
      require_value "$1" "$#"
      FROM_SHA256="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      printf '[olem-install] Unknown argument: %s\n' "$1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

case "$YES" in
  1|true|TRUE|yes|YES) YES="1" ;;
  *) YES="0" ;;
esac

case "$NO_SETUP" in
  1|true|TRUE|yes|YES) NO_SETUP="1" ;;
  *) NO_SETUP="0" ;;
esac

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
  if [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ]; then
    rm -rf "$TMP_DIR"
  fi
}
trap cleanup EXIT INT TERM

need_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    err "Required command '$1' was not found in PATH."
  fi
}

can_prompt_tty() {
  [ -t 1 ] || return 1
  case "${CI:-}" in
    1|true|TRUE|yes|YES) return 1 ;;
  esac
  case "${OLEM_NON_INTERACTIVE:-}" in
    1|true|TRUE|yes|YES) return 1 ;;
  esac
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
    "$HOME"/*) printf '~/%s' "${p#"$HOME"/}" ;;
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

append_signal() {
  cur="$1"
  add="$2"
  if [ -z "$cur" ]; then
    printf '%s' "$add"
  else
    printf '%s, %s' "$cur" "$add"
  fi
}

# Host table (indices 1..5) — pure POSIX without arrays
DET_1=0; CFG_1=0; VER_1=""; SIG_1=""; CHK_1=0
DET_2=0; CFG_2=0; VER_2=""; SIG_2=""; CHK_2=0
DET_3=0; CFG_3=0; VER_3=""; SIG_3=""; CHK_3=0
DET_4=0; CFG_4=0; VER_4=""; SIG_4=""; CHK_4=0
DET_5=0; CFG_5=0; VER_5=""; SIG_5=""; CHK_5=0

host_id() {
  case "$1" in
    1) printf 'agy' ;;
    2) printf 'claude' ;;
    3) printf 'codex' ;;
    4) printf 'dsh' ;;
    5) printf 'pi' ;;
  esac
}

host_name() {
  case "$1" in
    1) printf 'Google Antigravity' ;;
    2) printf 'Claude Code' ;;
    3) printf 'Codex CLI' ;;
    4) printf 'DeepSeek Harness (dsh)' ;;
    5) printf 'Pi Coding Agent' ;;
  esac
}

get_det() {
  case "$1" in
    1) printf '%s' "$DET_1" ;;
    2) printf '%s' "$DET_2" ;;
    3) printf '%s' "$DET_3" ;;
    4) printf '%s' "$DET_4" ;;
    5) printf '%s' "$DET_5" ;;
  esac
}

get_cfg() {
  case "$1" in
    1) printf '%s' "$CFG_1" ;;
    2) printf '%s' "$CFG_2" ;;
    3) printf '%s' "$CFG_3" ;;
    4) printf '%s' "$CFG_4" ;;
    5) printf '%s' "$CFG_5" ;;
  esac
}

get_ver() {
  case "$1" in
    1) printf '%s' "$VER_1" ;;
    2) printf '%s' "$VER_2" ;;
    3) printf '%s' "$VER_3" ;;
    4) printf '%s' "$VER_4" ;;
    5) printf '%s' "$VER_5" ;;
  esac
}

get_sig() {
  case "$1" in
    1) printf '%s' "$SIG_1" ;;
    2) printf '%s' "$SIG_2" ;;
    3) printf '%s' "$SIG_3" ;;
    4) printf '%s' "$SIG_4" ;;
    5) printf '%s' "$SIG_5" ;;
  esac
}

get_chk() {
  case "$1" in
    1) printf '%s' "$CHK_1" ;;
    2) printf '%s' "$CHK_2" ;;
    3) printf '%s' "$CHK_3" ;;
    4) printf '%s' "$CHK_4" ;;
    5) printf '%s' "$CHK_5" ;;
  esac
}

set_chk() {
  case "$1" in
    1) CHK_1="$2" ;;
    2) CHK_2="$2" ;;
    3) CHK_3="$2" ;;
    4) CHK_4="$2" ;;
    5) CHK_5="$2" ;;
  esac
}

toggle_chk() {
  cur="$(get_chk "$1")"
  if [ "$cur" = "1" ]; then
    set_chk "$1" 0
  else
    set_chk "$1" 1
  fi
}

count_checked() {
  printf '%d' $((CHK_1 + CHK_2 + CHK_3 + CHK_4 + CHK_5))
}

count_detected() {
  printf '%d' $((DET_1 + DET_2 + DET_3 + DET_4 + DET_5))
}

detect_dev_tools() {
  # 1. Google Antigravity
  agy_root="${GEMINI_HOME:-$HOME/.gemini}"
  agy_cfg="${agy_root}/config"
  SIG_1=""
  if [ -e "$agy_root" ]; then
    SIG_1="$(append_signal "$SIG_1" "$(format_home_path "$agy_root")")"
  fi
  if command -v agy >/dev/null 2>&1; then
    SIG_1="$(append_signal "$SIG_1" "agy")"
  fi
  if [ "$(uname -s)" = "Darwin" ] && [ -z "$SIG_1" ]; then
    if [ -d "$HOME/Applications/Antigravity.app" ]; then
      SIG_1="$(append_signal "$SIG_1" "Antigravity.app")"
    else
      cur_user="$(id -un 2>/dev/null || true)"
      if [ -n "$cur_user" ] && [ "$HOME" = "/Users/${cur_user}" ] && [ -d "/Applications/Antigravity.app" ]; then
        SIG_1="$(append_signal "$SIG_1" "Antigravity.app")"
      fi
    fi
  fi
  if [ -f "$agy_cfg/plugins/olem/plugin.json" ] \
    && grep -q '"olem"' "$agy_cfg/plugins/olem/mcp_config.json" 2>/dev/null; then
    CFG_1=1
    VER_1="$(extract_managed_version "$agy_cfg/plugins/olem/rules/AGENTS.md")"
  fi
  if [ -n "$SIG_1" ] || [ "$CFG_1" = "1" ]; then
    DET_1=1
  fi

  # 2. Claude Code
  claude_dir="${CLAUDE_CONFIG_DIR:-$HOME/.claude}"
  claude_json="$HOME/.claude.json"
  SIG_2=""
  if [ -e "$claude_dir" ]; then
    SIG_2="$(append_signal "$SIG_2" "$(format_home_path "$claude_dir")")"
  elif [ -e "$claude_json" ]; then
    SIG_2="$(append_signal "$SIG_2" "$(format_home_path "$claude_json")")"
  fi
  if command -v claude >/dev/null 2>&1; then
    SIG_2="$(append_signal "$SIG_2" "claude")"
  fi
  if [ -f "$claude_json" ] \
    && grep -q '"mcpServers"' "$claude_json" 2>/dev/null \
    && grep -q '"olem"' "$claude_json" 2>/dev/null; then
    CFG_2=1
    VER_2="$(extract_managed_version "$claude_dir/CLAUDE.md")"
  fi
  if [ -n "$SIG_2" ] || [ "$CFG_2" = "1" ]; then
    DET_2=1
  fi

  # 3. Codex CLI
  codex_dir="${CODEX_HOME:-$HOME/.codex}"
  SIG_3=""
  if [ -e "$codex_dir" ]; then
    SIG_3="$(append_signal "$SIG_3" "$(format_home_path "$codex_dir")")"
  fi
  if command -v codex >/dev/null 2>&1; then
    SIG_3="$(append_signal "$SIG_3" "codex")"
  fi
  if [ -f "$codex_dir/config.toml" ] \
    && grep -q '\[mcp_servers\.olem\]' "$codex_dir/config.toml" 2>/dev/null; then
    CFG_3=1
    VER_3="$(extract_managed_version "$codex_dir/AGENTS.md")"
  fi
  if [ -n "$SIG_3" ] || [ "$CFG_3" = "1" ]; then
    DET_3=1
  fi

  # 4. DeepSeek Harness (dsh)
  dsh_dir="${DSH_HOME:-$HOME/.dsh}"
  SIG_4=""
  if [ -e "$dsh_dir" ]; then
    SIG_4="$(append_signal "$SIG_4" "$(format_home_path "$dsh_dir")")"
  fi
  if command -v dsh >/dev/null 2>&1; then
    SIG_4="$(append_signal "$SIG_4" "dsh")"
  fi
  if [ -d "$dsh_dir/profiles" ]; then
    for patch in "$dsh_dir"/profiles/*/cordis.patch.yml; do
      if [ -f "$patch" ] && grep -q 'mcp-olem' "$patch" 2>/dev/null; then
        CFG_4=1
        break
      fi
    done
  fi
  if [ "$CFG_4" = "1" ]; then
    VER_4="$(extract_managed_version "$dsh_dir/AGENTS.md")"
  fi
  if [ -n "$SIG_4" ] || [ "$CFG_4" = "1" ]; then
    DET_4=1
  fi

  # 5. Pi Coding Agent
  pi_dir="${PI_CODING_AGENT_DIR:-$HOME/.pi/agent}"
  SIG_5=""
  if [ -e "$pi_dir" ]; then
    SIG_5="$(append_signal "$SIG_5" "$(format_home_path "$pi_dir")")"
  fi
  if command -v pi >/dev/null 2>&1; then
    SIG_5="$(append_signal "$SIG_5" "pi")"
  fi
  if [ -f "$pi_dir/mcp.json" ] \
    && grep -q '"mcpServers"' "$pi_dir/mcp.json" 2>/dev/null \
    && grep -q '"olem"' "$pi_dir/mcp.json" 2>/dev/null; then
    CFG_5=1
    VER_5="$(extract_managed_version "$pi_dir/AGENTS.md")"
  fi
  if [ -n "$SIG_5" ] || [ "$CFG_5" = "1" ]; then
    DET_5=1
  fi

  CHK_1="$DET_1"
  CHK_2="$DET_2"
  CHK_3="$DET_3"
  CHK_4="$DET_4"
  CHK_5="$DET_5"
}

build_selected_csv() {
  out=""
  for i in 1 2 3 4 5; do
    if [ "$(get_chk "$i")" = "1" ]; then
      id="$(host_id "$i")"
      if [ -z "$out" ]; then
        out="$id"
      else
        out="${out},${id}"
      fi
    fi
  done
  printf '%s' "$out"
}

build_selected_names() {
  out=""
  for i in 1 2 3 4 5; do
    if [ "$(get_chk "$i")" = "1" ]; then
      name="$(host_name "$i")"
      if [ -z "$out" ]; then
        out="$name"
      else
        out="${out}, ${name}"
      fi
    fi
  done
  printf '%s' "$out"
}

normalize_explicit_hosts() {
  raw="$1"
  lower="$(printf '%s' "$raw" | tr '[:upper:]' '[:lower:]' | tr -d ' \t')"
  case "$lower" in
    "")
      printf ''
      return 0
      ;;
    none)
      printf 'NONE'
      return 0
      ;;
    all)
      printf 'agy,claude,codex,dsh,pi'
      return 0
      ;;
  esac

  out=""
  old_ifs="$IFS"
  IFS=','
  for tok in $lower; do
    case "$tok" in
      agy|antigravity) tok="agy" ;;
      claude|claude-code) tok="claude" ;;
      codex) tok="codex" ;;
      dsh|deepseek) tok="dsh" ;;
      pi) tok="pi" ;;
      "") continue ;;
      *)
        IFS="$old_ifs"
        err "Unknown host '$tok'. Expected one of: agy, claude, codex, dsh, pi, all, none."
        ;;
    esac
    case ",${out}," in
      *",${tok},"*) ;;
      *)
        if [ -z "$out" ]; then
          out="$tok"
        else
          out="${out},${tok}"
        fi
        ;;
    esac
  done
  IFS="$old_ifs"
  printf '%s' "$out"
}

format_host_meta() {
  i="$1"
  det="$(get_det "$i")"
  sig="$(get_sig "$i")"
  cfg="$(get_cfg "$i")"
  ver="$(get_ver "$i")"
  meta=""
  if [ "$det" = "1" ]; then
    if [ -n "$sig" ]; then
      meta="${C_GREEN}detected${C_RESET} ${C_DIM}(${sig})${C_RESET}"
    else
      meta="${C_GREEN}detected${C_RESET}"
    fi
  else
    meta="${C_DIM}not detected${C_RESET}"
  fi
  if [ "$cfg" = "1" ]; then
    if [ -n "$ver" ]; then
      meta="${meta} ${C_DIM}·${C_RESET} ${C_CYAN}configured v${ver}${C_RESET}"
    else
      meta="${meta} ${C_DIM}·${C_RESET} ${C_CYAN}configured${C_RESET}"
    fi
  fi
  printf '%s' "$meta"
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

  for i in 1 2 3 4 5; do
    name="$(host_name "$i")"
    chk="$(get_chk "$i")"
    meta="$(format_host_meta "$i")"
    if [ "$i" = "$cursor" ]; then
      ptr="${C_BCYAN}❯${C_RESET}"
      label="$(printf '%s%-24s%s' "$C_BOLD" "$name" "$C_RESET")"
    else
      ptr=" "
      label="$(printf '%-24s' "$name")"
    fi
    if [ "$chk" = "1" ]; then
      box="${C_BGREEN}[✓]${C_RESET}"
    else
      box="${C_DIM}[ ]${C_RESET}"
    fi
    printf '\r\033[2K%s│%s  %s %s %s %s\r\n' \
      "$C_CYAN" "$C_RESET" "$ptr" "$box" "$label" "$meta" >/dev/tty
  done

  printf '\r\033[2K%s│%s\r\n' "$C_CYAN" "$C_RESET" >/dev/tty
  cnt="$(count_checked)"
  dcnt="$(count_detected)"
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
  for i in 1 2 3 4 5; do
    if [ "$(get_det "$i")" = "1" ]; then
      cursor="$i"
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
    rendered=11

    b1="$(read_byte_hex)"
    case "$b1" in
      ""|03|04|71|51)
        action="cancel"
        break
        ;;
      0d|0a)
        action="confirm"
        break
        ;;
      20)
        toggle_chk "$cursor"
        ;;
      6b|4b)
        cursor=$((cursor - 1))
        [ "$cursor" -lt 1 ] && cursor=5
        ;;
      6a|4a)
        cursor=$((cursor + 1))
        [ "$cursor" -gt 5 ] && cursor=1
        ;;
      61|41)
        if [ "$(count_checked)" -eq 5 ]; then
          CHK_1=0; CHK_2=0; CHK_3=0; CHK_4=0; CHK_5=0
        else
          CHK_1=1; CHK_2=1; CHK_3=1; CHK_4=1; CHK_5=1
        fi
        ;;
      64|44)
        CHK_1="$DET_1"; CHK_2="$DET_2"; CHK_3="$DET_3"; CHK_4="$DET_4"; CHK_5="$DET_5"
        ;;
      31) cursor=1; toggle_chk 1 ;;
      32) cursor=2; toggle_chk 2 ;;
      33) cursor=3; toggle_chk 3 ;;
      34) cursor=4; toggle_chk 4 ;;
      35) cursor=5; toggle_chk 5 ;;
      1b)
        stty -icanon -echo -isig min 0 time 1 </dev/tty 2>/dev/null || true
        b2="$(read_byte_hex)"
        if [ -z "$b2" ]; then
          stty -icanon -echo -isig min 1 time 0 </dev/tty 2>/dev/null || true
          action="cancel"
          break
        elif [ "$b2" = "5b" ] || [ "$b2" = "4f" ]; then
          b3="$(read_byte_hex)"
          case "$b3" in
            41)
              cursor=$((cursor - 1))
              [ "$cursor" -lt 1 ] && cursor=5
              ;;
            42)
              cursor=$((cursor + 1))
              [ "$cursor" -gt 5 ] && cursor=1
              ;;
          esac
        fi
        stty -icanon -echo -isig min 1 time 0 </dev/tty 2>/dev/null || true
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

  SELECTED_HOSTS="$(build_selected_csv)"
  if [ -n "$SELECTED_HOSTS" ]; then
    printf '%s◇%s  Selected tools: %s%s%s\n' \
      "$C_CYAN" "$C_RESET" "$C_BOLD" "$(build_selected_names)" "$C_RESET"
  else
    printf '%s◇%s  No tools selected %s— installing olem binary only.%s\n' \
      "$C_CYAN" "$C_RESET" "$C_DIM" "$C_RESET"
  fi
}

prompt_hosts_numbered() {
  printf 'Olem Installer (mode=%s)\n' "${MODE:-saved or full}" >/dev/tty
  while :; do
    printf '\nSelect AI coding tools to configure globally:\n' >/dev/tty
    for i in 1 2 3 4 5; do
      mark=" "
      [ "$(get_chk "$i")" = "1" ] && mark="x"
      name="$(host_name "$i")"
      det="$(get_det "$i")"
      sig="$(get_sig "$i")"
      cfg="$(get_cfg "$i")"
      ver="$(get_ver "$i")"
      if [ "$det" = "1" ]; then
        if [ -n "$sig" ]; then
          status="detected: $sig"
        else
          status="detected"
        fi
      else
        status="not detected"
      fi
      if [ "$cfg" = "1" ]; then
        if [ -n "$ver" ]; then
          status="${status}, configured v${ver}"
        else
          status="${status}, configured"
        fi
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
        if [ "$(count_checked)" -eq 5 ]; then
          CHK_1=0; CHK_2=0; CHK_3=0; CHK_4=0; CHK_5=0
        else
          CHK_1=1; CHK_2=1; CHK_3=1; CHK_4=1; CHK_5=1
        fi
        continue
        ;;
      d|detected)
        CHK_1="$DET_1"; CHK_2="$DET_2"; CHK_3="$DET_3"; CHK_4="$DET_4"; CHK_5="$DET_5"
        continue
        ;;
    esac

    tokens="$(printf '%s' "$lower" | tr ',' ' ')"
    for tok in $tokens; do
      case "$tok" in
        1|agy|antigravity) toggle_chk 1 ;;
        2|claude|claude-code) toggle_chk 2 ;;
        3|codex) toggle_chk 3 ;;
        4|dsh|deepseek) toggle_chk 4 ;;
        5|pi) toggle_chk 5 ;;
      esac
    done
  done

  SELECTED_HOSTS="$(build_selected_csv)"
  if [ -n "$SELECTED_HOSTS" ]; then
    printf 'Selected tools: %s\n' "$(build_selected_names)"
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

# Step 1: Resolve host selection before downloading/modifying disk
SELECTED_HOSTS=""
if [ "$NO_SETUP" != "1" ]; then
  if [ -n "$HOSTS_ARG" ]; then
    norm="$(normalize_explicit_hosts "$HOSTS_ARG")"
    if [ "$norm" = "NONE" ]; then
      NO_SETUP="1"
    else
      SELECTED_HOSTS="$norm"
      log "Target hosts specified: ${SELECTED_HOSTS}"
    fi
  else
    detect_dev_tools
    if [ "$YES" != "1" ] && can_prompt_tty; then
      if can_use_raw_tui; then
        prompt_hosts_tui
      else
        prompt_hosts_numbered
      fi
    else
      SELECTED_HOSTS="$(build_selected_csv)"
      if [ -n "$SELECTED_HOSTS" ]; then
        log "Detected hosts (non-interactive): ${SELECTED_HOSTS}"
      else
        log "No supported AI coding tools detected (non-interactive); will install binary only."
      fi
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
  if [ -n "$SELECTED_HOSTS" ]; then
    log "Configuring selected host(s): ${SELECTED_HOSTS} (mode=${MODE:-saved or full})..."
    set -- setup --binary "$DEST_BIN" --host "$SELECTED_HOSTS"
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
    printf '  export PATH="%s:$PATH"\n' "$INSTALL_DIR"
    ;;
esac
