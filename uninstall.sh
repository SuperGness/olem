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
DeepSeek Harness, Pi Coding Agent, CodeBuddy, Kimi Code, Qoder), custom clients,
the installed `olem` binary and local cache/config. Choose which items to remove
while preserving your own host settings.

Options:
  --install-dir <dir>         Directory containing `olem` binary (default: ~/.local/bin)
  --host, --hosts <list>      Comma-separated hosts to clean without prompting
                              (agy,claude,codex,dsh,pi,codebuddy,kimi,qoder, all, or none)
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

while [ "$#" -gt 0 ]; do
  option="$1"
  shift
  case "$option" in
    --install-dir|--host|--hosts)
      case "${1:-}" in
        ""|--*|-y|-h) err "Option '$option' requires a value." ;;
      esac
      case "$option" in
        --install-dir) INSTALL_DIR="$1" ;;
        --host|--hosts) HOSTS_ARG="$1" ;;
      esac
      shift
      ;;
    -y|--yes) YES=1 ;;
    --keep-binary) KEEP_BINARY=1 ;;
    --purge) PURGE=1 ;;
    --dry-run) DRY_RUN=1 ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      printf '[olem-uninstall] Unknown argument: %s\n' "$option" >&2
      usage >&2
      exit 1
      ;;
  esac
done

enabled() {
  case "$1" in
    1|true|TRUE|yes|YES) return 0 ;;
    *) return 1 ;;
  esac
}

# Terminal colors (respect NO_COLOR and dumb terminals)
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ] && [ "${TERM:-}" != "dumb" ]; then
  C_CYAN="$(printf '\033[36m')"
  C_YELLOW="$(printf '\033[33m')"
  C_BOLD="$(printf '\033[1m')"
  C_BCYAN="$(printf '\033[1;36m')"
  C_BYELLOW="$(printf '\033[1;33m')"
  C_DIM="$(printf '\033[2m')"
  C_RESET="$(printf '\033[0m')"
else
  C_CYAN=""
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
trap restore_tty EXIT
trap 'exit 130' INT TERM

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
  "$interactive" || return 0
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
    1) set -- agy 'Google Antigravity' "$agy_info" "$agy_ver" ;;
    2) set -- claude 'Claude Code' "$claude_info" "$claude_ver" ;;
    3) set -- codex 'Codex CLI' "$codex_info" "$codex_ver" ;;
    4) set -- dsh 'DeepSeek Harness (dsh)' "$dsh_info" "$dsh_ver" ;;
    5) set -- pi 'Pi Coding Agent' "$pi_info" "$pi_ver" ;;
    6) set -- binary 'Olem Binary' "$binary_info" "$binary_ver" ;;
    7) set -- cache 'Cache & Global Config' "$cache_info" "$cache_ver" ;;
    8) set -- "${managed_hosts:-managed}" 'Managed clients' "$managed_info" '' ;;
  esac
  item_id="$1"
  name="$2"
  info="$3"
  version="$4"
}

contains() {
  [ -f "$1" ] && grep -qE "$2" "$1"
}

has_mcp_entry() {
  contains "$1" '"mcpServers"' && contains "$1" '"olem"'
}

detect_installed_components() {
  agy="${GEMINI_HOME:-$HOME/.gemini}"
  plugin="$agy/config/plugins/olem"
  claude="${CLAUDE_CONFIG_DIR:-$HOME/.claude}"
  claude_json="${CLAUDE_CONFIG_DIR:-$HOME}/.claude.json"
  codex="${CODEX_HOME:-$HOME/.codex}"
  dsh="${DSH_HOME:-$HOME/.dsh}"
  pi="${PI_CODING_AGENT_DIR:-$HOME/.pi/agent}"
  marker='<!-- OLEM_MANAGED_START -->'

  agy_info=""
  agy_ver=""
  if [ -d "$plugin" ]; then
    agy_info="$(format_home_path "$agy")"
    agy_ver="$(extract_managed_version "$plugin/rules/AGENTS.md")"
  fi
  claude_info=""
  claude_ver=""
  if [ -f "$claude/olem-install.json" ] || has_mcp_entry "$claude_json" || contains "$claude/CLAUDE.md" "$marker" \
    || contains "$claude/settings.json" 'mcp__olem__|hook (session-start|session-end|pre-compact|pre-tool-use|post-tool-use)'; then
    claude_info="$(format_home_path "$claude")"
    claude_ver="$(extract_managed_version "$claude/CLAUDE.md")"
  fi
  codex_info=""
  codex_ver=""
  if [ -f "$codex/olem-install.json" ] || contains "$codex/config.toml" '\[mcp_servers\.olem\]' || [ -d "$codex/skills/olem" ] \
    || contains "$codex/AGENTS.md" "$marker"; then
    codex_info="$(format_home_path "$codex")"
    codex_ver="$(extract_managed_version "$codex/AGENTS.md")"
  fi
  dsh_info=""
  dsh_ver=""
  for patch in "$dsh"/profiles/*/cordis.patch.yml; do
    if contains "$patch" 'mcp-olem'; then
      dsh_info="$(format_home_path "$dsh")"
      break
    fi
  done
  if [ -n "$dsh_info" ] || [ -f "$dsh/olem-install.json" ] || [ -d "$dsh/skills/olem" ] || contains "$dsh/AGENTS.md" "$marker"; then
    dsh_info="$(format_home_path "$dsh")"
    dsh_ver="$(extract_managed_version "$dsh/AGENTS.md")"
  fi
  pi_info=""
  pi_ver=""
  if [ -f "$pi/olem-install.json" ] || has_mcp_entry "$pi/mcp.json" || contains "$pi/AGENTS.md" "$marker" \
    || contains "$pi/extensions/olem.ts" 'OLEM_MANAGED_EXTENSION'; then
    pi_info="$(format_home_path "$pi")"
    pi_ver="$(extract_managed_version "$pi/AGENTS.md")"
  fi

  BIN_KIND="none"
  BIN_PATH="$INSTALL_DIR/olem"
  binary_info=""
  binary_ver=""
  if [ -f "$BIN_PATH" ]; then
    BIN_KIND=standalone
  elif BIN_PATH="$(command -v olem 2>/dev/null)"; then
    target=""
    if [ -L "$BIN_PATH" ]; then
      target="$(readlink "$BIN_PATH" 2>/dev/null || true)"
    fi
    case "$BIN_PATH:$target" in
      *Cellar*|*homebrew*)
        BIN_KIND=homebrew
        binary_info="Homebrew (brew uninstall olem)"
        ;;
      *node_modules*|*@olemer*)
        BIN_KIND=npm
        binary_info="npm (npm uninstall -g @olemer/cli)"
        ;;
      *) BIN_KIND=standalone ;;
    esac
  fi
  if [ "$BIN_KIND" != none ]; then
    if [ -z "$binary_info" ]; then
      binary_info="$(format_home_path "$BIN_PATH")"
    fi
    if "$interactive"; then
      binary_ver="$("$BIN_PATH" --version 2>/dev/null | awk '{print $NF}')"
    fi
  fi

  CONFIG_DIR="$HOME/.config/olem"
  managed_hosts=""
  managed_info=""
  if [ -f "${XDG_CONFIG_HOME:-$HOME/.config}/olem/hosts.json" ]; then
    managed_info='CodeBuddy, Kimi Code, Qoder, custom'
  fi
  cache_info=""
  cache_ver=""
  if [ -d "$CACHE_DIR" ]; then
    size=""
    if "$interactive"; then
      size="$(dir_size_human "$CACHE_DIR")"
    fi
    cache_info="cache${size:+ $size}"
  fi
  if [ -d "$CONFIG_DIR" ]; then
    cache_info="${cache_info:+$cache_info, }~/.config/olem"
  fi

  present=""
  defaults=""
  for i in 1 2 3 4 5 6 7 8; do
    menu_item "$i"
    [ -n "$info" ] || continue
    present="$present$i"
    case "$item_id" in
      binary)
        if [ "$BIN_KIND" != standalone ] || enabled "$KEEP_BINARY"; then
          continue
        fi
        ;;
      cache) enabled "$PURGE" || continue ;;
    esac
    defaults="$defaults$i"
  done
  checked="$defaults"
}

apply_explicit_hosts() {
  lower="$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]' | tr -d ' \t')"
  checked=""
  case "$lower" in
    none) ;;
    all) checked="12345${managed_info:+8}" ;;
    *)
      tokens="$lower,"
      while [ -n "$tokens" ]; do
        tok="${tokens%%,*}"
        tokens="${tokens#*,}"
        case "$tok" in
          agy|antigravity) i=1 ;;
          claude|claude-code) i=2 ;;
          codex) i=3 ;;
          dsh|deepseek) i=4 ;;
          pi) i=5 ;;
          codebuddy|kimi|qoder)
            i=8
            case ",$managed_hosts," in
              *",$tok,"*) ;;
              *) managed_hosts="${managed_hosts:+$managed_hosts,}$tok" ;;
            esac
            ;;
          "") continue ;;
          *) err "Unknown host '$tok'. Expected one of: agy, claude, codex, dsh, pi, codebuddy, kimi, qoder, all, none." ;;
        esac
        is_checked "$i" || checked="$checked$i"
      done
      [ -n "$checked" ] || err "Empty host list. Use --host none to skip host cleanup."
      ;;
  esac
  if enabled "$YES" && ! enabled "$KEEP_BINARY" && [ "$BIN_KIND" = standalone ]; then
    checked="${checked}6"
  fi
  if enabled "$PURGE" && [ -n "$cache_info" ]; then
    checked="${checked}7"
  fi
}

build_selected_names() {
  out=""
  for i in 1 2 3 4 5 6 7 8; do
    is_checked "$i" || continue
    menu_item "$i"
    out="${out:+$out, }$name"
  done
  printf '%s' "$out"
}

format_item_meta() {
  case "$item_id" in
    binary) state=installed ;;
    cache) state=found ;;
    *) state=configured ;;
  esac
  if [ -n "$info" ]; then
    meta="${C_CYAN}$state${version:+ v$version}${C_RESET} ${C_DIM}($info)${C_RESET}"
  else
    meta="${C_DIM}not $state${C_RESET}"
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

  for i in 1 2 3 4 5 6 7 8; do
    menu_item "$i"
    format_item_meta "$i"
    if [ "$i" = "$cursor" ]; then
      ptr="${C_BCYAN}❯${C_RESET}"
      label_style="$C_BOLD"
    else
      ptr=" "
      label_style=""
    fi
    if is_checked "$i"; then
      box="${C_BYELLOW}[✓]${C_RESET}"
    else
      box="${C_DIM}[ ]${C_RESET}"
    fi
    printf '\r\033[2K%s│%s  %s %s %s%-24s%s %s\r\n' \
      "$C_CYAN" "$C_RESET" "$ptr" "$box" "$label_style" "$name" "${label_style:+$C_RESET}" "$meta" >/dev/tty
  done

  printf '\r\033[2K%s│%s\r\n' "$C_CYAN" "$C_RESET" >/dev/tty
  cnt="${#checked}"
  pcnt="${#present}"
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
    printf '%s■%s  Uninstall cancelled %s— no files were modified.%s\n' \
      "$C_YELLOW" "$C_RESET" "$C_DIM" "$C_RESET"
    exit 0
  fi

  if [ "${#checked}" -eq 0 ]; then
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
    for i in 1 2 3 4 5 6 7 8; do
      menu_item "$i"
      mark=" "
      is_checked "$i" && mark="x"
      if [ -n "$info" ]; then
        status="found: $info"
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
        toggle_all
        continue
        ;;
      d|installed|detected)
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
        6|binary|bin) toggle_choice 6 ;;
        7|cache|config) toggle_choice 7 ;;
        8|managed) toggle_choice 8 ;;
      esac
    done
  done

  if [ "${#checked}" -eq 0 ]; then
    printf 'Nothing selected — no files were modified.\n'
    exit 0
  fi
  printf 'Removing: %s\n' "$(build_selected_names)"
}

# Edit only complete Olem blocks. Abort before replacing a file if its
# delimiters are damaged. Keep the original mode when replacing private files.
remove_section() (
  file="$1"
  [ -f "$file" ] || return 0
  case "$file" in
    */config.toml)
      start='[mcp_servers.olem]'
      end=""
      label="$start"
      ;;
    */cordis.patch.yml)
      start='# --- OLEM_MANAGED_START ---'
      end='# --- OLEM_MANAGED_END ---'
      label="OLEM_MANAGED block"
      ;;
    *)
      start='<!-- OLEM_MANAGED_START -->'
      end='<!-- OLEM_MANAGED_END -->'
      label="OLEM_MANAGED block"
      ;;
  esac
  [ -r "$file" ] || err "Cannot read $file"
  grep -qF "$start" "$file" || return 0
  if [ "$DRY_RUN" = 1 ]; then
    log "[dry-run] Would remove $label from $file"
    return 0
  fi
  backup="$file.olem.bak"
  [ ! -d "$backup" ] && [ ! -L "$backup" ] || err "Cannot create backup: $backup"
  tmp="$(mktemp "$file.olem.XXXXXXXX")"
  trap 'rm -f "$tmp"' EXIT
  cp -p "$file" "$tmp"
  newline=0
  if [ -z "$(tail -c 1 "$file")" ]; then newline=1; fi
  awk -v start="$start" -v end="$end" -v newline="$newline" '
    # A line starting with [ may be data inside a multiline string or array.
    function toml_line(text,    i, c, n) {
      if (!quote && !depth && text ~ /^\[/) {
        skip=(text ~ /^\[mcp_servers\.olem\][[:space:]]*(#.*)?$/)
      }
      for (i=1; i<=length(text); i++) {
        c=substr(text,i,1)
        if (quote && c=="\\" && substr(quote,1,1)=="\"") { i++; continue }
        if (quote && substr(text,i,length(quote))==quote) {
          i+=length(quote)-1
          if (length(quote)==3) while (substr(text,i+1,1)==c) i++
          quote=""
        } else if (!quote) {
          if (c=="#") break
          if (c=="[" || c=="]") depth+=(c=="[" ? 1 : -1)
          if (c=="\"" || c==sprintf("%c",39)) {
            n=(substr(text,i,3)==(c c c) ? 3 : 1)
            quote=substr(text,i,n)
            i+=n-1
          }
        }
      }
    }
    {
      text=$0
      sub(/^[[:space:]]*/, "", text)
      sub(/[[:space:]]*$/, "", text)
      if (end == "") {
        toml_line(text)
      } else if (text == start) {
        if (skip) exit 1
        skip=1
      } else if (text == end) {
        if (!skip) exit 1
        skip=0
        next
      }
      if (!skip) {
        printf "%s%s", separator, $0
        separator="\n"
      }
    }
    END {
      if ((skip && end != "") || quote || depth) exit 1
      if (separator && newline) printf "\n"
    }
  ' "$file" > "$tmp" || err "Cannot remove $label safely from $file. Check the delimiters."
  cmp -s "$file" "$tmp" && return 0
  if [ "$file" = "$plugin/rules/AGENTS.md" ] && [ ! -s "$tmp" ]; then
    remove_file "$file"
    return 0
  fi
  cp -p "$file" "$backup"
  mv -f "$tmp" "$file"
  log "Removed $label from $file"
)

# Standalone fallback for hosts with JSON configuration, when Olem is absent.
clean_json() {
  if ! command -v python3 >/dev/null 2>&1; then
    log "Note: neither olem nor python3 was found. Remove Olem settings from $* manually."
    return 0
  fi
  python3 -B - "$DRY_RUN" "$@" <<'PY'
import json, os, shlex, shutil, sys, tempfile
from pathlib import Path

dry, host, mcp, settings = sys.argv[1:]
def load(path):
    if not path or not Path(path).is_file():
        return {}
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as error:
        sys.exit(f"[olem-uninstall] Cannot read {path}: {error}")
    if not isinstance(data, dict):
        sys.exit(f"[olem-uninstall] Expected a JSON object in {path}")
    return data

def save(path, data, what):
    if dry == "1":
        print(f"[olem-uninstall] [dry-run] Would remove {what} from {path}")
        return
    target = Path(path).resolve()
    backup = Path(path + ".olem.bak")
    if backup.is_dir() or backup.is_symlink():
        sys.exit(f"[olem-uninstall] Cannot create backup: {backup}")
    changes.append((target, backup, data, what))

changes = []
main = load(mcp)
prefs = load(settings)
servers = main.get("mcpServers")
previous = None
if isinstance(servers, dict) and "olem" in servers:
    entry = servers.pop("olem")
    if isinstance(entry, dict):
        previous = entry.get("command")
    save(mcp, main, "mcpServers.olem")

def managed(handler):
    if not isinstance(handler, dict) or not isinstance(handler.get("command"), str):
        return False
    try:
        args = shlex.split(handler["command"])
    except ValueError:
        return False
    return (len(args) == 5 and args[1] == "hook" and args[-2:] == ["--host", host]
            and args[2] in ("session-start", "session-end", "pre-compact", "pre-tool-use", "post-tool-use")
            and (Path(args[0]).name == "olem" or args[0] == previous))

original = json.dumps(prefs)
perms = prefs.get("permissions")
if host == "claude" and isinstance(perms, dict) and isinstance(perms.get("allow"), list):
    perms["allow"] = [s for s in perms["allow"] if not (isinstance(s, str) and s.startswith("mcp__olem__"))]
hooks = prefs.get("hooks")
if isinstance(hooks, dict) and hooks:
    for event, groups in list(hooks.items()):
        if not isinstance(groups, list) or not groups:
            continue
        for group in groups[:]:
            handlers = group.get("hooks") if isinstance(group, dict) else None
            if isinstance(handlers, list) and handlers:
                group["hooks"] = [h for h in handlers if not managed(h)]
                if not group["hooks"]:
                    groups.remove(group)
        if not groups:
            del hooks[event]
    if not hooks:
        del prefs["hooks"]
if json.dumps(prefs) != original:
    save(settings, prefs, "Olem hooks & permissions")

# Read both files and create all backups before publishing any change.
for target, backup, _, _ in changes:
    shutil.copy2(target, backup)
for target, _, data, what in changes:
    tmp = tempfile.NamedTemporaryFile(dir=target.parent, mode="w", encoding="utf-8", delete=False)
    try:
        with tmp:
            json.dump(data, tmp, indent=2)
            tmp.write("\n")
        shutil.copymode(target, tmp.name)
        os.replace(tmp.name, target)
    finally:
        if os.path.exists(tmp.name):
            os.unlink(tmp.name)
    print(f"[olem-uninstall] Removed {what} from {target}")
PY
}

remove_file() {
  [ -f "$1" ] || return 0
  if [ "$DRY_RUN" = 1 ]; then
    log "[dry-run] Would remove $1"
  else
    rm -f "$1"
    log "Removed $1"
  fi
}

remove_skill() {
  dir="$1/skills/olem"
  [ ! -L "$dir" ] || return 0
  if contains "$dir/SKILL.md" '^# Olem (Skill|CLI Fallback) \(mode='; then
    remove_file "$dir/SKILL.md"
    if [ "$DRY_RUN" != 1 ]; then
      rmdir "$dir" 2>/dev/null || true
    fi
  fi
}

uninstall_host() {
  if [ -x "$BIN_PATH" ]; then
    if [ "$1" = managed ]; then
      set -- uninstall --global --managed-only
    else
      set -- uninstall --global --host "$1"
    fi
    if [ "$DRY_RUN" = 1 ]; then
      set -- "$@" --dry-run
    fi
    "$BIN_PATH" "$@"
    return 0
  fi

  case "$1" in
    agy)
      root="$plugin"
      remove_section "$root/rules/AGENTS.md"
      for file in plugin.json mcp_config.json hooks.json assets/logo.svg; do
        remove_file "$root/$file"
      done
      ;;
    claude)
      root="$claude"
      clean_json claude "$claude_json" "$root/settings.json"
      remove_section "$root/CLAUDE.md"
      ;;
    codex)
      root="$codex"
      remove_section "$root/AGENTS.md"
      if [ -f "$root/hooks.json" ]; then
        clean_json codex "" "$root/hooks.json"
      fi
      remove_section "$root/config.toml"
      remove_skill "$root"
      ;;
    dsh)
      root="$dsh"
      for patch in "$root"/profiles/*/cordis.patch.yml; do
        remove_section "$patch"
      done
      remove_section "$root/AGENTS.md"
      remove_skill "$root"
      ;;
    pi)
      root="$pi"
      if contains "$root/mcp.json" '"olem"'; then
        clean_json pi "$root/mcp.json" ""
      fi
      remove_section "$root/AGENTS.md"
      if contains "$root/extensions/olem.ts" 'OLEM_MANAGED_EXTENSION'; then
        remove_file "$root/extensions/olem.ts"
      fi
      ;;
    *) err "Olem CLI not found. Cannot clean ${managed_hosts:-CodeBuddy, Kimi Code, Qoder and custom clients}. Reinstall Olem and retry." ;;
  esac
  remove_file "$root/olem-install.json"
  if [ "$1" = agy ] && [ "$DRY_RUN" != 1 ]; then
    rmdir "$root/rules" "$root/assets" "$root" 2>/dev/null || true
  fi
}

validate_cache() {
  [ -d "$CACHE_DIR" ] || return 0
  cache_path="$(CDPATH='' cd -- "$CACHE_DIR" && pwd -P)"
  home_path="$(CDPATH='' cd -- "$HOME" && pwd -P)"
  case "$home_path/.config/" in
    "$cache_path/"*|"$cache_path") err "Unsafe OLEM_CACHE_DIR '$CACHE_DIR': use a dedicated cache directory." ;;
  esac
  [ "$cache_path" != / ] || err "Cannot purge the filesystem root."
}

CACHE_DIR="$(resolve_cache_dir)"
if enabled "$PURGE"; then validate_cache; fi
interactive=false
if [ -z "$HOSTS_ARG" ] && ! enabled "$YES" && can_prompt_tty; then
  interactive=true
fi
detect_installed_components

# Step 2: Resolve user selection (explicit flags vs interactive TUI vs non-interactive)
if [ -n "$HOSTS_ARG" ]; then
  apply_explicit_hosts "$HOSTS_ARG"
elif "$interactive"; then
  if can_use_raw_tui; then
    prompt_uninstall_tui
  else
    prompt_uninstall_numbered
  fi
else
  if [ "${#checked}" -eq 0 ]; then
    log "No Olem components found to uninstall."
    exit 0
  fi
  log "Selected for uninstall (non-interactive): $(build_selected_names)"
fi

if is_checked 7 && ! enabled "$PURGE"; then validate_cache; fi

# Step 3: Clean selected host integrations FIRST (while `olem` binary is still available)
for i in 1 2 3 4 5 8; do
  is_checked "$i" || continue
  if [ "$i" = 8 ] && [ -z "$managed_hosts$managed_info" ]; then continue; fi
  menu_item "$i"
  log "Cleaning host integration: $name ($item_id)..."
  uninstall_host "$item_id"
done

# Step 4: Remove the standalone binary only if selected
if is_checked 6 && ! enabled "$KEEP_BINARY"; then
  case "$BIN_KIND" in
    standalone)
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
if is_checked 7; then
  for kind in cache config; do
    case "$kind" in
      cache) path="$CACHE_DIR" ;;
      config) path="$CONFIG_DIR" ;;
    esac
    [ -d "$path" ] || continue
    if [ -f "$path/hosts.json" ]; then
      log "Keeping $path because it still contains the managed client registry (hosts.json)."
      continue
    fi
    if [ "$DRY_RUN" = 1 ]; then
      log "[dry-run] Would remove $kind directory: $path"
    else
      rm -rf -- "$path"
      log "Removed $kind directory: $path"
    fi
  done
fi

if [ "$DRY_RUN" = "1" ]; then
  log "Dry-run complete — no files were modified."
else
  log "Uninstall complete. User configurations in each AI tool were preserved."
fi
