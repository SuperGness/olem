#!/bin/sh
# Olem Interactive Uninstaller for macOS & Linux
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/SuperGness/olem/main/uninstall.sh | sh
#   curl -fsSL https://raw.githubusercontent.com/SuperGness/olem/main/uninstall.sh | sh -s -- --yes
#   curl -fsSL https://raw.githubusercontent.com/SuperGness/olem/main/uninstall.sh | sh -s -- --host claude --keep-binary

set -eu

INSTALL_DIR="${OLEM_INSTALL_DIR:-$HOME/.local/bin}"
HOSTS_ARG="${OLEM_HOSTS:-${OLEM_HOST:-}}"
YES="${OLEM_YES:-0}"
KEEP_BINARY="${OLEM_KEEP_BINARY:-0}"
PURGE="${OLEM_PURGE:-0}"
DRY_RUN="0"

OLD_STTY=""
CURSOR_HIDDEN=0

usage() {
  cat <<'EOF'
Olem Uninstaller (macOS & Linux)

Detects configured AI coding tools (Google Antigravity, Claude Code, Codex CLI,
DeepSeek Harness), the installed `olem` binary, and local cache/config, then
lets you interactively check which items to remove while preserving your own
host settings.

Options:
  --install-dir <dir>         Directory containing `olem` binary (default: ~/.local/bin)
  --host, --hosts <list>      Comma-separated hosts to clean without prompting
                              (agy,claude,codex,dsh,pi, all, or none)
  --keep-binary               Keep the `olem` executable; only clean host configs
  --purge                     Also remove verification cache and ~/.config/olem
  --dry-run                   Preview what would be removed without modifying files
  -y, --yes                   Non-interactive mode: uninstall configured items directly
  -h, --help                  Show this help message

Environment Variables:
  OLEM_INSTALL_DIR, OLEM_HOSTS / OLEM_HOST, OLEM_YES=1,
  OLEM_KEEP_BINARY=1, OLEM_PURGE=1, OLEM_CACHE_DIR, OLEM_NON_INTERACTIVE=1
EOF
}

log() {
  printf '[olem-uninstall] %s\n' "$*"
}

err() {
  printf '[olem-uninstall] ERROR: %s\n' "$*" >&2
  exit 1
}

require_value() {
  if [ "$2" -lt 2 ]; then
    err "Option '$1' requires a value."
  fi
}

while [ $# -gt 0 ]; do
  case "$1" in
    --install-dir)
      require_value "$1" "$#"
      INSTALL_DIR="$2"
      shift 2
      ;;
    --host|--hosts)
      require_value "$1" "$#"
      HOSTS_ARG="$2"
      shift 2
      ;;
    --keep-binary)
      KEEP_BINARY="1"
      shift
      ;;
    --purge)
      PURGE="1"
      shift
      ;;
    --dry-run)
      DRY_RUN="1"
      shift
      ;;
    -y|--yes)
      YES="1"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      printf '[olem-uninstall] Unknown argument: %s\n' "$1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

case "$YES" in
  1|true|TRUE|yes|YES) YES="1" ;;
  *) YES="0" ;;
esac
case "$KEEP_BINARY" in
  1|true|TRUE|yes|YES) KEEP_BINARY="1" ;;
  *) KEEP_BINARY="0" ;;
esac
case "$PURGE" in
  1|true|TRUE|yes|YES) PURGE="1" ;;
  *) PURGE="0" ;;
esac

# Terminal colors (respect NO_COLOR and dumb terminals)
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ] && [ "${TERM:-}" != "dumb" ]; then
  C_CYAN="$(printf '\033[36m')"
  C_GREEN="$(printf '\033[32m')"
  C_YELLOW="$(printf '\033[33m')"
  C_BOLD="$(printf '\033[1m')"
  C_BCYAN="$(printf '\033[1;36m')"
  C_BYELLOW="$(printf '\033[1;33m')"
  C_DIM="$(printf '\033[2m')"
  C_RESET="$(printf '\033[0m')"
else
  C_CYAN=""
  C_GREEN=""
  C_YELLOW=""
  C_BOLD=""
  C_BCYAN=""
  C_BYELLOW=""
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
trap restore_tty EXIT INT TERM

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

resolve_cache_dir() {
  if [ -n "${OLEM_CACHE_DIR:-}" ]; then
    printf '%s' "$OLEM_CACHE_DIR"
  elif [ "$(uname -s)" = "Darwin" ]; then
    printf '%s/Library/Caches/olem' "$HOME"
  elif [ -n "${XDG_CACHE_HOME:-}" ]; then
    printf '%s/olem' "$XDG_CACHE_HOME"
  else
    printf '%s/.cache/olem' "$HOME"
  fi
}

dir_size_human() {
  d="$1"
  if [ -d "$d" ] && command -v du >/dev/null 2>&1; then
    du -sh "$d" 2>/dev/null | awk '{print $1}' || true
  fi
}

# Uninstallable items (indices 1..7) — pure POSIX without arrays
# 1=agy, 2=claude, 3=codex, 4=dsh, 5=pi, 6=binary, 7=cache
PRES_1=0; VER_1=""; INFO_1=""; CHK_1=0; DEF_1=0
PRES_2=0; VER_2=""; INFO_2=""; CHK_2=0; DEF_2=0
PRES_3=0; VER_3=""; INFO_3=""; CHK_3=0; DEF_3=0
PRES_4=0; VER_4=""; INFO_4=""; CHK_4=0; DEF_4=0
PRES_5=0; VER_5=""; INFO_5=""; CHK_5=0; DEF_5=0
PRES_6=0; VER_6=""; INFO_6=""; CHK_6=0; DEF_6=0
PRES_7=0; VER_7=""; INFO_7=""; CHK_7=0; DEF_7=0

OLEM_BIN=""
BIN_KIND="none" # standalone | homebrew | npm | cargo | none
BIN_PATH=""
CACHE_DIR=""
CONFIG_DIR="$HOME/.config/olem"

item_id() {
  case "$1" in
    1) printf 'agy' ;;
    2) printf 'claude' ;;
    3) printf 'codex' ;;
    4) printf 'dsh' ;;
    5) printf 'pi' ;;
    6) printf 'binary' ;;
    7) printf 'cache' ;;
  esac
}

item_name() {
  case "$1" in
    1) printf 'Google Antigravity' ;;
    2) printf 'Claude Code' ;;
    3) printf 'Codex CLI' ;;
    4) printf 'DeepSeek Harness (dsh)' ;;
    5) printf 'Pi Coding Agent' ;;
    6) printf 'Olem Binary' ;;
    7) printf 'Cache & Global Config' ;;
  esac
}

get_pres() {
  case "$1" in
    1) printf '%s' "$PRES_1" ;;
    2) printf '%s' "$PRES_2" ;;
    3) printf '%s' "$PRES_3" ;;
    4) printf '%s' "$PRES_4" ;;
    5) printf '%s' "$PRES_5" ;;
    6) printf '%s' "$PRES_6" ;;
    7) printf '%s' "$PRES_7" ;;
  esac
}

get_def() {
  case "$1" in
    1) printf '%s' "$DEF_1" ;;
    2) printf '%s' "$DEF_2" ;;
    3) printf '%s' "$DEF_3" ;;
    4) printf '%s' "$DEF_4" ;;
    5) printf '%s' "$DEF_5" ;;
    6) printf '%s' "$DEF_6" ;;
    7) printf '%s' "$DEF_7" ;;
  esac
}

get_ver() {
  case "$1" in
    1) printf '%s' "$VER_1" ;;
    2) printf '%s' "$VER_2" ;;
    3) printf '%s' "$VER_3" ;;
    4) printf '%s' "$VER_4" ;;
    5) printf '%s' "$VER_5" ;;
    6) printf '%s' "$VER_6" ;;
    7) printf '%s' "$VER_7" ;;
  esac
}

get_info() {
  case "$1" in
    1) printf '%s' "$INFO_1" ;;
    2) printf '%s' "$INFO_2" ;;
    3) printf '%s' "$INFO_3" ;;
    4) printf '%s' "$INFO_4" ;;
    5) printf '%s' "$INFO_5" ;;
    6) printf '%s' "$INFO_6" ;;
    7) printf '%s' "$INFO_7" ;;
  esac
}

get_chk() {
  case "$1" in
    1) printf '%s' "$CHK_1" ;;
    2) printf '%s' "$CHK_2" ;;
    3) printf '%s' "$CHK_3" ;;
    4) printf '%s' "$CHK_4" ;;
    5) printf '%s' "$CHK_5" ;;
    6) printf '%s' "$CHK_6" ;;
    7) printf '%s' "$CHK_7" ;;
  esac
}

set_chk() {
  case "$1" in
    1) CHK_1="$2" ;;
    2) CHK_2="$2" ;;
    3) CHK_3="$2" ;;
    4) CHK_4="$2" ;;
    5) CHK_5="$2" ;;
    6) CHK_6="$2" ;;
    7) CHK_7="$2" ;;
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
  printf '%d' $((CHK_1 + CHK_2 + CHK_3 + CHK_4 + CHK_5 + CHK_6 + CHK_7))
}

count_present() {
  printf '%d' $((PRES_1 + PRES_2 + PRES_3 + PRES_4 + PRES_5 + PRES_6 + PRES_7))
}

detect_installed_components() {
  # 1. Google Antigravity
  agy_root="${GEMINI_HOME:-$HOME/.gemini}"
  agy_plugin="${agy_root}/config/plugins/olem"
  if [ -d "$agy_plugin" ]; then
    PRES_1=1
    DEF_1=1
    VER_1="$(extract_managed_version "$agy_plugin/rules/AGENTS.md")"
    INFO_1="$(format_home_path "$agy_root")"
  fi

  # 2. Claude Code
  claude_dir="${CLAUDE_CONFIG_DIR:-$HOME/.claude}"
  claude_json="$HOME/.claude.json"
  claude_hit=0
  if [ -f "$claude_json" ] && grep -q '"mcpServers"' "$claude_json" 2>/dev/null && grep -q '"olem"' "$claude_json" 2>/dev/null; then
    claude_hit=1
  fi
  if [ -f "$claude_dir/CLAUDE.md" ] && grep -q '<!-- OLEM_MANAGED_START -->' "$claude_dir/CLAUDE.md" 2>/dev/null; then
    claude_hit=1
  fi
  if [ -f "$claude_dir/settings.json" ] && grep -qE 'mcp__olem__|hook (session-start|pre-compact|pre-tool-use|post-tool-use)' "$claude_dir/settings.json" 2>/dev/null; then
    claude_hit=1
  fi
  if [ "$claude_hit" = "1" ]; then
    PRES_2=1
    DEF_2=1
    VER_2="$(extract_managed_version "$claude_dir/CLAUDE.md")"
    INFO_2="$(format_home_path "$claude_dir")"
  fi

  # 3. Codex CLI
  codex_dir="${CODEX_HOME:-$HOME/.codex}"
  codex_hit=0
  if [ -f "$codex_dir/config.toml" ] && grep -q '\[mcp_servers\.olem\]' "$codex_dir/config.toml" 2>/dev/null; then
    codex_hit=1
  fi
  if [ -d "$codex_dir/skills/olem" ]; then
    codex_hit=1
  fi
  if [ -f "$codex_dir/AGENTS.md" ] && grep -q '<!-- OLEM_MANAGED_START -->' "$codex_dir/AGENTS.md" 2>/dev/null; then
    codex_hit=1
  fi
  if [ "$codex_hit" = "1" ]; then
    PRES_3=1
    DEF_3=1
    VER_3="$(extract_managed_version "$codex_dir/AGENTS.md")"
    INFO_3="$(format_home_path "$codex_dir")"
  fi

  # 4. DeepSeek Harness (dsh)
  dsh_dir="${DSH_HOME:-$HOME/.dsh}"
  dsh_hit=0
  if [ -d "$dsh_dir/profiles" ]; then
    for patch in "$dsh_dir"/profiles/*/cordis.patch.yml; do
      if [ -f "$patch" ] && grep -q 'mcp-olem' "$patch" 2>/dev/null; then
        dsh_hit=1
        break
      fi
    done
  fi
  if [ -d "$dsh_dir/skills/olem" ]; then
    dsh_hit=1
  fi
  if [ -f "$dsh_dir/AGENTS.md" ] && grep -q '<!-- OLEM_MANAGED_START -->' "$dsh_dir/AGENTS.md" 2>/dev/null; then
    dsh_hit=1
  fi
  if [ "$dsh_hit" = "1" ]; then
    PRES_4=1
    DEF_4=1
    VER_4="$(extract_managed_version "$dsh_dir/AGENTS.md")"
    INFO_4="$(format_home_path "$dsh_dir")"
  fi

  # 5. Pi Coding Agent
  pi_dir="${PI_CODING_AGENT_DIR:-$HOME/.pi/agent}"
  pi_hit=0
  if [ -f "$pi_dir/mcp.json" ] && grep -q '"mcpServers"' "$pi_dir/mcp.json" 2>/dev/null && grep -q '"olem"' "$pi_dir/mcp.json" 2>/dev/null; then
    pi_hit=1
  fi
  if [ -f "$pi_dir/AGENTS.md" ] && grep -q '<!-- OLEM_MANAGED_START -->' "$pi_dir/AGENTS.md" 2>/dev/null; then
    pi_hit=1
  fi
  if [ -f "$pi_dir/extensions/olem.ts" ] && grep -q 'OLEM_MANAGED_EXTENSION' "$pi_dir/extensions/olem.ts" 2>/dev/null; then
    pi_hit=1
  fi
  if [ "$pi_hit" = "1" ]; then
    PRES_5=1
    DEF_5=1
    VER_5="$(extract_managed_version "$pi_dir/AGENTS.md")"
    INFO_5="$(format_home_path "$pi_dir")"
  fi

  # 6. Olem binary
  if [ -x "${INSTALL_DIR}/olem" ] || [ -f "${INSTALL_DIR}/olem" ]; then
    BIN_PATH="${INSTALL_DIR}/olem"
    OLEM_BIN="$BIN_PATH"
    BIN_KIND="standalone"
    PRES_6=1
    [ "$KEEP_BINARY" != "1" ] && DEF_6=1
    VER_6="$("$BIN_PATH" --version 2>/dev/null | awk '{print $NF}' || true)"
    INFO_6="$(format_home_path "$BIN_PATH")"
  elif found_bin="$(command -v olem 2>/dev/null || true)" && [ -n "$found_bin" ]; then
    BIN_PATH="$found_bin"
    OLEM_BIN="$found_bin"
    resolved_link=""
    if [ -L "$found_bin" ] && command -v readlink >/dev/null 2>&1; then
      resolved_link="$(readlink "$found_bin" 2>/dev/null || true)"
    fi
    case "${found_bin}:${resolved_link}" in
      *Cellar*|*homebrew*)
        BIN_KIND="homebrew"
        PRES_6=1
        DEF_6=0
        INFO_6="Homebrew (brew uninstall olem)"
        ;;
      *node_modules*|*@olemer*)
        BIN_KIND="npm"
        PRES_6=1
        DEF_6=0
        INFO_6="npm (npm uninstall -g @olemer/cli)"
        ;;
      */.cargo/bin/*)
        BIN_KIND="cargo"
        PRES_6=1
        [ "$KEEP_BINARY" != "1" ] && DEF_6=1
        INFO_6="$(format_home_path "$found_bin")"
        ;;
      *)
        BIN_KIND="standalone"
        PRES_6=1
        [ "$KEEP_BINARY" != "1" ] && DEF_6=1
        INFO_6="$(format_home_path "$found_bin")"
        ;;
    esac
    VER_6="$("$found_bin" --version 2>/dev/null | awk '{print $NF}' || true)"
  fi

  # 7. Cache & global config
  CACHE_DIR="$(resolve_cache_dir)"
  cache_parts=""
  if [ -d "$CACHE_DIR" ]; then
    PRES_7=1
    sz="$(dir_size_human "$CACHE_DIR")"
    if [ -n "$sz" ]; then
      cache_parts="cache ${sz}"
    else
      cache_parts="cache"
    fi
  fi
  if [ -d "$CONFIG_DIR" ]; then
    PRES_7=1
    if [ -z "$cache_parts" ]; then
      cache_parts="~/.config/olem"
    else
      cache_parts="${cache_parts}, ~/.config/olem"
    fi
  fi
  if [ "$PRES_7" = "1" ]; then
    INFO_7="$cache_parts"
    [ "$PURGE" = "1" ] && DEF_7=1
  fi

  CHK_1="$DEF_1"
  CHK_2="$DEF_2"
  CHK_3="$DEF_3"
  CHK_4="$DEF_4"
  CHK_5="$DEF_5"
  CHK_6="$DEF_6"
  CHK_7="$DEF_7"
}

apply_explicit_hosts() {
  raw="$1"
  lower="$(printf '%s' "$raw" | tr '[:upper:]' '[:lower:]' | tr -d ' \t')"
  CHK_1=0; CHK_2=0; CHK_3=0; CHK_4=0; CHK_5=0
  case "$lower" in
    none) return 0 ;;
    all) CHK_1=1; CHK_2=1; CHK_3=1; CHK_4=1; CHK_5=1; return 0 ;;
  esac
  old_ifs="$IFS"
  IFS=','
  for tok in $lower; do
    case "$tok" in
      agy|antigravity) CHK_1=1 ;;
      claude|claude-code) CHK_2=1 ;;
      codex) CHK_3=1 ;;
      dsh|deepseek) CHK_4=1 ;;
      pi) CHK_5=1 ;;
      "") continue ;;
      *)
        IFS="$old_ifs"
        err "Unknown host '$tok'. Expected one of: agy, claude, codex, dsh, pi, all, none."
        ;;
    esac
  done
  IFS="$old_ifs"
}

build_selected_names() {
  out=""
  for i in 1 2 3 4 5 6 7; do
    if [ "$(get_chk "$i")" = "1" ]; then
      name="$(item_name "$i")"
      if [ -z "$out" ]; then
        out="$name"
      else
        out="${out}, ${name}"
      fi
    fi
  done
  printf '%s' "$out"
}

format_item_meta() {
  i="$1"
  pres="$(get_pres "$i")"
  ver="$(get_ver "$i")"
  info="$(get_info "$i")"
  if [ "$i" -le 5 ]; then
    if [ "$pres" = "1" ]; then
      if [ -n "$ver" ]; then
        printf '%sconfigured v%s%s %s(%s)%s' "$C_CYAN" "$ver" "$C_RESET" "$C_DIM" "$info" "$C_RESET"
      else
        printf '%sconfigured%s %s(%s)%s' "$C_CYAN" "$C_RESET" "$C_DIM" "$info" "$C_RESET"
      fi
    else
      printf '%snot configured%s' "$C_DIM" "$C_RESET"
    fi
  elif [ "$i" = "6" ]; then
    if [ "$pres" = "1" ]; then
      if [ -n "$ver" ]; then
        printf '%sinstalled v%s%s %s(%s)%s' "$C_CYAN" "$ver" "$C_RESET" "$C_DIM" "$info" "$C_RESET"
      else
        printf '%sinstalled%s %s(%s)%s' "$C_CYAN" "$C_RESET" "$C_DIM" "$info" "$C_RESET"
      fi
    else
      printf '%snot installed%s' "$C_DIM" "$C_RESET"
    fi
  else
    if [ "$pres" = "1" ]; then
      printf '%sfound%s %s(%s)%s' "$C_CYAN" "$C_RESET" "$C_DIM" "$info" "$C_RESET"
    else
      printf '%snot found%s' "$C_DIM" "$C_RESET"
    fi
  fi
}

render_tui_frame() {
  cursor="$1"
  prev="$2"
  if [ "$prev" -gt 0 ]; then
    printf '\033[%dA\r' "$prev" >/dev/tty
  fi

  dry_tag=""
  [ "$DRY_RUN" = "1" ] && dry_tag=" · dry-run"
  printf '\r\033[2K%s◆%s  %sOlem Uninstaller%s %s(preserves user host configs%s)%s\r\n' \
    "$C_CYAN" "$C_RESET" "$C_BOLD" "$C_RESET" "$C_DIM" "$dry_tag" "$C_RESET" >/dev/tty
  printf '\r\033[2K%s│%s  Select components to uninstall:\r\n' \
    "$C_CYAN" "$C_RESET" >/dev/tty
  printf '\r\033[2K%s│%s  %s↑/↓ move · Space toggle · a all · d installed · Enter remove · q cancel%s\r\n' \
    "$C_CYAN" "$C_RESET" "$C_DIM" "$C_RESET" >/dev/tty
  printf '\r\033[2K%s│%s\r\n' "$C_CYAN" "$C_RESET" >/dev/tty

  for i in 1 2 3 4 5 6 7; do
    name="$(item_name "$i")"
    chk="$(get_chk "$i")"
    meta="$(format_item_meta "$i")"
    if [ "$i" = "$cursor" ]; then
      ptr="${C_BCYAN}❯${C_RESET}"
      label="$(printf '%s%-24s%s' "$C_BOLD" "$name" "$C_RESET")"
    else
      ptr=" "
      label="$(printf '%-24s' "$name")"
    fi
    if [ "$chk" = "1" ]; then
      box="${C_BYELLOW}[✓]${C_RESET}"
    else
      box="${C_DIM}[ ]${C_RESET}"
    fi
    printf '\r\033[2K%s│%s  %s %s %s %s\r\n' \
      "$C_CYAN" "$C_RESET" "$ptr" "$box" "$label" "$meta" >/dev/tty
  done

  printf '\r\033[2K%s│%s\r\n' "$C_CYAN" "$C_RESET" >/dev/tty
  cnt="$(count_checked)"
  pcnt="$(count_present)"
  if [ "$cnt" -gt 0 ]; then
    printf '\r\033[2K%s└%s  %s%d selected%s %s— press Enter to uninstall%s\r\n' \
      "$C_CYAN" "$C_RESET" "$C_BYELLOW" "$cnt" "$C_RESET" "$C_DIM" "$C_RESET" >/dev/tty
  elif [ "$pcnt" -gt 0 ]; then
    printf '\r\033[2K%s└%s  %s0 selected — Space to check an item, or Enter to exit%s\r\n' \
      "$C_CYAN" "$C_RESET" "$C_DIM" "$C_RESET" >/dev/tty
  else
    printf '\r\033[2K%s└%s  %sNo Olem installation found — press Enter to exit%s\r\n' \
      "$C_CYAN" "$C_RESET" "$C_DIM" "$C_RESET" >/dev/tty
  fi
}

read_byte_hex() {
  dd bs=1 count=1 </dev/tty 2>/dev/null | od -An -tx1 | tr -d ' \t\r\n'
}

prompt_uninstall_tui() {
  cursor=1
  for i in 1 2 3 4 5 6 7; do
    if [ "$(get_chk "$i")" = "1" ]; then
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
    rendered=13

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
        [ "$cursor" -lt 1 ] && cursor=7
        ;;
      6a|4a)
        cursor=$((cursor + 1))
        [ "$cursor" -gt 7 ] && cursor=1
        ;;
      61|41)
        if [ "$(count_checked)" -eq 7 ]; then
          CHK_1=0; CHK_2=0; CHK_3=0; CHK_4=0; CHK_5=0; CHK_6=0; CHK_7=0
        else
          CHK_1=1; CHK_2=1; CHK_3=1; CHK_4=1; CHK_5=1; CHK_6=1; CHK_7=1
        fi
        ;;
      64|44)
        CHK_1="$DEF_1"; CHK_2="$DEF_2"; CHK_3="$DEF_3"
        CHK_4="$DEF_4"; CHK_5="$DEF_5"; CHK_6="$DEF_6"; CHK_7="$DEF_7"
        ;;
      31) cursor=1; toggle_chk 1 ;;
      32) cursor=2; toggle_chk 2 ;;
      33) cursor=3; toggle_chk 3 ;;
      34) cursor=4; toggle_chk 4 ;;
      35) cursor=5; toggle_chk 5 ;;
      36) cursor=6; toggle_chk 6 ;;
      37) cursor=7; toggle_chk 7 ;;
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
              [ "$cursor" -lt 1 ] && cursor=7
              ;;
            42)
              cursor=$((cursor + 1))
              [ "$cursor" -gt 7 ] && cursor=1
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
    printf '%s■%s  Uninstall cancelled %s— no files were modified.%s\n' \
      "$C_YELLOW" "$C_RESET" "$C_DIM" "$C_RESET"
    exit 0
  fi

  if [ "$(count_checked)" -eq 0 ]; then
    printf '%s◇%s  Nothing selected %s— no files were modified.%s\n' \
      "$C_CYAN" "$C_RESET" "$C_DIM" "$C_RESET"
    exit 0
  fi

  printf '%s◇%s  Removing: %s%s%s\n' \
    "$C_CYAN" "$C_RESET" "$C_BOLD" "$(build_selected_names)" "$C_RESET"
}

prompt_uninstall_numbered() {
  printf 'Olem Uninstaller (preserves user host configs)\n' >/dev/tty
  while :; do
    printf '\nSelect components to uninstall:\n' >/dev/tty
    for i in 1 2 3 4 5 6 7; do
      mark=" "
      [ "$(get_chk "$i")" = "1" ] && mark="x"
      name="$(item_name "$i")"
      pres="$(get_pres "$i")"
      info="$(get_info "$i")"
      if [ "$pres" = "1" ]; then
        status="found: ${info}"
      else
        status="not found"
      fi
      printf '  %d) [%s] %-24s (%s)\n' "$i" "$mark" "$name" "$status" >/dev/tty
    done
    printf "Toggle numbers (e.g. 1,6), 'a' all, 'd' installed, Enter confirm, 'q' cancel: " >/dev/tty
    if ! IFS= read -r line </dev/tty; then
      printf '\nUninstall cancelled — no files were modified.\n'
      exit 0
    fi
    trimmed="$(printf '%s' "$line" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
    if [ -z "$trimmed" ]; then
      break
    fi
    lower="$(printf '%s' "$trimmed" | tr '[:upper:]' '[:lower:]')"
    case "$lower" in
      q|quit|cancel|exit)
        printf 'Uninstall cancelled — no files were modified.\n'
        exit 0
        ;;
      a|all)
        if [ "$(count_checked)" -eq 7 ]; then
          CHK_1=0; CHK_2=0; CHK_3=0; CHK_4=0; CHK_5=0; CHK_6=0; CHK_7=0
        else
          CHK_1=1; CHK_2=1; CHK_3=1; CHK_4=1; CHK_5=1; CHK_6=1; CHK_7=1
        fi
        continue
        ;;
      d|installed|detected)
        CHK_1="$DEF_1"; CHK_2="$DEF_2"; CHK_3="$DEF_3"
        CHK_4="$DEF_4"; CHK_5="$DEF_5"; CHK_6="$DEF_6"; CHK_7="$DEF_7"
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
        6|binary|bin) toggle_chk 6 ;;
        7|cache|config) toggle_chk 7 ;;
      esac
    done
  done

  if [ "$(count_checked)" -eq 0 ]; then
    printf 'Nothing selected — no files were modified.\n'
    exit 0
  fi
  printf 'Removing: %s\n' "$(build_selected_names)"
}

strip_managed_block_file() {
  file="$1"
  start_marker="$2"
  end_marker="$3"
  [ -f "$file" ] || return 0
  grep -qF "$start_marker" "$file" 2>/dev/null || return 0
  if [ "$DRY_RUN" = "1" ]; then
    log "[dry-run] Would remove OLEM_MANAGED block from $file"
    return 0
  fi
  cp "$file" "${file}.olem.bak" 2>/dev/null || true
  tmp="${file}.olem-uninst.$$"
  awk -v s="$start_marker" -v e="$end_marker" '
    index($0, s) > 0 { skip=1; next }
    skip && index($0, e) > 0 { skip=0; next }
    !skip { print }
  ' "$file" > "$tmp"
  mv -f "$tmp" "$file"
  log "Removed OLEM_MANAGED block from $file"
}

fallback_clean_claude_json() {
  claude_json="$HOME/.claude.json"
  claude_settings="${CLAUDE_CONFIG_DIR:-$HOME/.claude}/settings.json"
  if command -v python3 >/dev/null 2>&1; then
    python3 - "$claude_json" "$claude_settings" "$DRY_RUN" <<'PY'
import json, os, shutil, sys
cj, cs, dry = sys.argv[1], sys.argv[2], sys.argv[3] == "1"
if os.path.isfile(cj):
    with open(cj, "r", encoding="utf-8") as f:
        data = json.load(f)
    servers = data.get("mcpServers")
    if isinstance(servers, dict) and "olem" in servers:
        if dry:
            print(f"[olem-uninstall] [dry-run] Would remove mcpServers.olem from {cj}")
        else:
            shutil.copy2(cj, cj + ".olem.bak")
            del servers["olem"]
            with open(cj, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2)
                f.write("\n")
            print(f"[olem-uninstall] Removed mcpServers.olem from {cj}")
if os.path.isfile(cs):
    with open(cs, "r", encoding="utf-8") as f:
        data = json.load(f)
    changed = False
    perms = data.get("permissions")
    if isinstance(perms, dict) and isinstance(perms.get("allow"), list):
        before = len(perms["allow"])
        perms["allow"] = [x for x in perms["allow"] if not (isinstance(x, str) and x.startswith("mcp__olem__"))]
        if len(perms["allow"]) != before:
            changed = True
    hooks = data.get("hooks")
    if isinstance(hooks, dict):
        for ev in list(hooks.keys()):
            if isinstance(hooks[ev], list):
                kept = []
                for grp in hooks[ev]:
                    blob = json.dumps(grp)
                    if "hook " in blob and "--host claude" in blob:
                        changed = True
                        continue
                    kept.append(grp)
                if kept:
                    hooks[ev] = kept
                else:
                    del hooks[ev]
        if not hooks:
            del data["hooks"]
    if changed:
        if dry:
            print(f"[olem-uninstall] [dry-run] Would remove Olem hooks/permissions from {cs}")
        else:
            shutil.copy2(cs, cs + ".olem.bak")
            with open(cs, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2)
                f.write("\n")
            print(f"[olem-uninstall] Removed Olem hooks & permissions from {cs}")
PY
  else
    log "Note: 'olem' binary and 'python3' not found; remove mcpServers.olem from ${claude_json} manually if present."
  fi
}

fallback_clean_codex_toml() {
  cfg="${CODEX_HOME:-$HOME/.codex}/config.toml"
  [ -f "$cfg" ] || return 0
  grep -q '\[mcp_servers\.olem\]' "$cfg" 2>/dev/null || return 0
  if [ "$DRY_RUN" = "1" ]; then
    log "[dry-run] Would remove [mcp_servers.olem] from $cfg"
    return 0
  fi
  cp "$cfg" "${cfg}.olem.bak" 2>/dev/null || true
  tmp="${cfg}.olem-uninst.$$"
  awk '
    /^\[mcp_servers\.olem\][[:space:]]*$/ { skip=1; next }
    skip && /^\[/ { skip=0 }
    !skip { print }
  ' "$cfg" > "$tmp"
  mv -f "$tmp" "$cfg"
  log "Removed [mcp_servers.olem] from $cfg"
}

fallback_clean_pi_mcp_json() {
  pi_mcp="$1"
  [ -f "$pi_mcp" ] || return 0
  grep -q '"olem"' "$pi_mcp" 2>/dev/null || return 0
  if command -v python3 >/dev/null 2>&1; then
    python3 - "$pi_mcp" "$DRY_RUN" <<'PY'
import json, shutil, sys
path, dry = sys.argv[1], sys.argv[2] == "1"
with open(path, "r", encoding="utf-8") as f:
    data = json.load(f)
servers = data.get("mcpServers")
if isinstance(servers, dict) and "olem" in servers:
    if dry:
        print(f"[olem-uninstall] [dry-run] Would remove mcpServers.olem from {path}")
    else:
        shutil.copy2(path, path + ".olem.bak")
        del servers["olem"]
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
            f.write("\n")
        print(f"[olem-uninstall] Removed mcpServers.olem from {path}")
PY
  else
    log "Note: 'olem' binary and 'python3' not found; remove mcpServers.olem from ${pi_mcp} manually if present."
  fi
}

uninstall_host() {
  id="$1"
  if [ -n "$OLEM_BIN" ] && [ -x "$OLEM_BIN" ]; then
    if [ "$DRY_RUN" = "1" ]; then
      "$OLEM_BIN" uninstall --global --host "$id" --dry-run
    else
      "$OLEM_BIN" uninstall --global --host "$id"
    fi
    return 0
  fi

  # Safe fallback when `olem` binary is already absent
  case "$id" in
    agy)
      plugin_dir="${GEMINI_HOME:-$HOME/.gemini}/config/plugins/olem"
      if [ -d "$plugin_dir" ]; then
        if [ "$DRY_RUN" = "1" ]; then
          log "[dry-run] Would remove $plugin_dir"
        else
          rm -rf "$plugin_dir"
          log "Removed $plugin_dir"
        fi
      fi
      ;;
    claude)
      fallback_clean_claude_json
      strip_managed_block_file "${CLAUDE_CONFIG_DIR:-$HOME/.claude}/CLAUDE.md" \
        "<!-- OLEM_MANAGED_START -->" "<!-- OLEM_MANAGED_END -->"
      ;;
    codex)
      codex_dir="${CODEX_HOME:-$HOME/.codex}"
      fallback_clean_codex_toml
      if [ -d "$codex_dir/skills/olem" ]; then
        if [ "$DRY_RUN" = "1" ]; then
          log "[dry-run] Would remove $codex_dir/skills/olem"
        else
          rm -rf "$codex_dir/skills/olem"
          log "Removed $codex_dir/skills/olem"
        fi
      fi
      strip_managed_block_file "$codex_dir/AGENTS.md" \
        "<!-- OLEM_MANAGED_START -->" "<!-- OLEM_MANAGED_END -->"
      ;;
    dsh)
      dsh_dir="${DSH_HOME:-$HOME/.dsh}"
      if [ -d "$dsh_dir/profiles" ]; then
        for patch in "$dsh_dir"/profiles/*/cordis.patch.yml; do
          [ -f "$patch" ] && strip_managed_block_file "$patch" \
            "# --- OLEM_MANAGED_START ---" "# --- OLEM_MANAGED_END ---"
        done
      fi
      if [ -d "$dsh_dir/skills/olem" ]; then
        if [ "$DRY_RUN" = "1" ]; then
          log "[dry-run] Would remove $dsh_dir/skills/olem"
        else
          rm -rf "$dsh_dir/skills/olem"
          log "Removed $dsh_dir/skills/olem"
        fi
      fi
      strip_managed_block_file "$dsh_dir/AGENTS.md" \
        "<!-- OLEM_MANAGED_START -->" "<!-- OLEM_MANAGED_END -->"
      ;;
    pi)
      pi_dir="${PI_CODING_AGENT_DIR:-$HOME/.pi/agent}"
      fallback_clean_pi_mcp_json "$pi_dir/mcp.json"
      strip_managed_block_file "$pi_dir/AGENTS.md" \
        "<!-- OLEM_MANAGED_START -->" "<!-- OLEM_MANAGED_END -->"
      pi_ext="$pi_dir/extensions/olem.ts"
      if [ -f "$pi_ext" ] && grep -q 'OLEM_MANAGED_EXTENSION' "$pi_ext" 2>/dev/null; then
        if [ "$DRY_RUN" = "1" ]; then
          log "[dry-run] Would remove $pi_ext"
        else
          rm -f "$pi_ext"
          log "Removed $pi_ext"
        fi
      fi
      ;;
  esac
}

# Step 1: Detect installed Olem components
detect_installed_components

# Step 2: Resolve user selection (explicit flags vs interactive TUI vs non-interactive)
if [ -n "$HOSTS_ARG" ]; then
  apply_explicit_hosts "$HOSTS_ARG"
  # With explicit --host (and without --yes), only clean the requested hosts unless --purge was passed
  if [ "$YES" != "1" ]; then
    CHK_6=0
    [ "$PURGE" != "1" ] && CHK_7=0
  fi
elif [ "$YES" != "1" ] && can_prompt_tty; then
  if can_use_raw_tui; then
    prompt_uninstall_tui
  else
    prompt_uninstall_numbered
  fi
else
  if [ "$(count_checked)" -eq 0 ]; then
    log "No Olem components found to uninstall."
    exit 0
  fi
  log "Selected for uninstall (non-interactive): $(build_selected_names)"
fi

# Step 3: Clean selected host integrations FIRST (while `olem` binary is still available)
for i in 1 2 3 4 5; do
  if [ "$(get_chk "$i")" = "1" ]; then
    hid="$(item_id "$i")"
    log "Cleaning host integration: $(item_name "$i") (${hid})..."
    uninstall_host "$hid"
  fi
done

# Step 4: Remove `olem` binary if selected
if [ "$CHK_6" = "1" ]; then
  case "$BIN_KIND" in
    standalone|cargo)
      if [ -n "$BIN_PATH" ] && [ -e "$BIN_PATH" ]; then
        if [ "$DRY_RUN" = "1" ]; then
          log "[dry-run] Would remove binary: $BIN_PATH"
        else
          rm -f "$BIN_PATH"
          log "Removed binary: $BIN_PATH"
        fi
      else
        log "Binary not found at ${INSTALL_DIR}/olem (already removed)."
      fi
      ;;
    homebrew)
      log "Olem is managed by Homebrew (${BIN_PATH}). Run: brew uninstall olem"
      ;;
    npm)
      log "Olem is managed by npm (${BIN_PATH}). Run: npm uninstall -g @olemer/cli"
      ;;
    none)
      log "Olem binary is not installed."
      ;;
  esac
fi

# Step 5: Remove cache & global config if selected
if [ "$CHK_7" = "1" ]; then
  if [ -n "$CACHE_DIR" ] && [ -d "$CACHE_DIR" ]; then
    if [ "$DRY_RUN" = "1" ]; then
      log "[dry-run] Would remove cache directory: $CACHE_DIR"
    else
      rm -rf "$CACHE_DIR"
      log "Removed cache directory: $CACHE_DIR"
    fi
  fi
  if [ -d "$CONFIG_DIR" ]; then
    if [ "$DRY_RUN" = "1" ]; then
      log "[dry-run] Would remove config directory: $CONFIG_DIR"
    else
      rm -rf "$CONFIG_DIR"
      log "Removed config directory: $CONFIG_DIR"
    fi
  fi
fi

if [ "$DRY_RUN" = "1" ]; then
  log "Dry-run complete — no files were modified."
else
  log "Uninstall complete. User configurations in each AI tool were preserved."
fi
