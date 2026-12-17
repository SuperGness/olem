use anyhow::Result;
use olem_host::{DetectedConflict, DetectedHostInfo};
use std::io::{self, BufRead, IsTerminal, Write};

#[derive(Debug, Clone)]
pub struct ConflictCheckboxState {
    pub conflicts: Vec<DetectedConflict>,
    pub checked: Vec<bool>,
}

impl ConflictCheckboxState {
    pub fn new(conflicts: Vec<DetectedConflict>) -> Self {
        let len = conflicts.len();
        Self {
            conflicts,
            checked: vec![false; len],
        }
    }

    pub fn selected(&self) -> Vec<DetectedConflict> {
        self.conflicts
            .iter()
            .zip(self.checked.iter())
            .filter(|(_, on)| **on)
            .map(|(c, _)| c.clone())
            .collect()
    }
}

/// Interactive fallback prompt allowing the user to opt in to backing up and disabling detected hard conflicts.
pub fn prompt_conflict_selection(conflicts: &[DetectedConflict]) -> Result<Vec<DetectedConflict>> {
    if conflicts.is_empty() {
        return Ok(Vec::new());
    }
    let mut state = ConflictCheckboxState::new(conflicts.to_vec());
    let mut stdout = io::stdout();
    let total_tokens: usize = conflicts.iter().map(|c| c.estimated_turn1_tokens).sum();
    writeln!(
        stdout,
        "\nDetected {} overlapping hard-conflict plugin/rule entry(ies) (~{total_tokens} Turn-1 tokens):",
        conflicts.len()
    )?;
    for (i, c) in state.conflicts.iter().enumerate() {
        writeln!(
            stdout,
            "  [{}] ({}/{}) '{}' in {} — {}",
            i + 1,
            c.host,
            c.kind,
            c.plugin_id,
            c.config_path.display(),
            c.summary
        )?;
    }
    write!(
        stdout,
        "Back up (.olem.bak) and disable? Enter numbers (e.g. `1 2`), `a` for all, or Enter to keep all: "
    )?;
    stdout.flush()?;

    let mut line = String::new();
    let stdin = io::stdin();
    let _ = stdin.lock().read_line(&mut line)?;
    let trimmed = line.trim();
    if trimmed.is_empty()
        || matches!(
            trimmed.to_ascii_lowercase().as_str(),
            "n" | "no" | "q" | "skip"
        )
    {
        return Ok(Vec::new());
    }
    if matches!(
        trimmed.to_ascii_lowercase().as_str(),
        "a" | "all" | "y" | "yes"
    ) {
        for c in &mut state.checked {
            *c = true;
        }
        return Ok(state.selected());
    }
    for tok in trimmed.split([',', ' ', '\t']).filter(|s| !s.is_empty()) {
        if let Ok(num) = tok.parse::<usize>()
            && num >= 1
            && num <= state.conflicts.len()
        {
            state.checked[num - 1] = true;
        }
    }
    Ok(state.selected())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PromptOutcome {
    /// User confirmed selection (may be empty if all unchecked).
    Confirmed(Vec<&'static str>),
    /// User cancelled via Esc / q / Ctrl+C.
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAction {
    Up,
    Down,
    Toggle,
    ToggleIndex(usize),
    ToggleAll,
    SelectDetected,
    Confirm,
    Cancel,
    #[cfg_attr(windows, allow(dead_code))]
    Ignore,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PromptActionMode {
    Install,
    Uninstall,
}

#[derive(Debug, Clone)]
pub struct HostCheckboxState {
    pub hosts: Vec<DetectedHostInfo>,
    pub checked: Vec<bool>,
    pub cursor: usize,
    pub action_mode: PromptActionMode,
}

impl HostCheckboxState {
    #[cfg(test)]
    pub fn new(hosts: Vec<DetectedHostInfo>) -> Self {
        Self::with_mode(hosts, PromptActionMode::Install)
    }

    pub fn with_mode(hosts: Vec<DetectedHostInfo>, action_mode: PromptActionMode) -> Self {
        let checked: Vec<bool> = hosts
            .iter()
            .map(|h| match action_mode {
                PromptActionMode::Install => h.detected,
                PromptActionMode::Uninstall => h.configured,
            })
            .collect();
        let cursor = checked.iter().position(|&c| c).unwrap_or(0);
        Self {
            hosts,
            checked,
            cursor,
            action_mode,
        }
    }

    pub fn apply(&mut self, action: KeyAction) -> Option<PromptOutcome> {
        let len = self.hosts.len();
        if len == 0 {
            return match action {
                KeyAction::Confirm => Some(PromptOutcome::Confirmed(Vec::new())),
                KeyAction::Cancel => Some(PromptOutcome::Cancelled),
                _ => None,
            };
        }

        match action {
            KeyAction::Up => {
                self.cursor = (self.cursor + len - 1) % len;
                None
            }
            KeyAction::Down => {
                self.cursor = (self.cursor + 1) % len;
                None
            }
            KeyAction::Toggle => {
                self.checked[self.cursor] = !self.checked[self.cursor];
                None
            }
            KeyAction::ToggleIndex(idx) => {
                if idx < len {
                    self.cursor = idx;
                    self.checked[idx] = !self.checked[idx];
                }
                None
            }
            KeyAction::ToggleAll => {
                let all_checked = self.checked.iter().all(|&c| c);
                for c in &mut self.checked {
                    *c = !all_checked;
                }
                None
            }
            KeyAction::SelectDetected => {
                for (c, h) in self.checked.iter_mut().zip(self.hosts.iter()) {
                    *c = match self.action_mode {
                        PromptActionMode::Install => h.detected,
                        PromptActionMode::Uninstall => h.configured,
                    };
                }
                None
            }
            KeyAction::Confirm => Some(PromptOutcome::Confirmed(self.selected_ids())),
            KeyAction::Cancel => Some(PromptOutcome::Cancelled),
            KeyAction::Ignore => None,
        }
    }

    pub fn selected_ids(&self) -> Vec<&'static str> {
        self.hosts
            .iter()
            .zip(self.checked.iter())
            .filter_map(|(h, &c)| if c { Some(h.id) } else { None })
            .collect()
    }

    pub fn selected_display_names(&self) -> Vec<&'static str> {
        self.hosts
            .iter()
            .zip(self.checked.iter())
            .filter_map(|(h, &c)| if c { Some(h.display_name) } else { None })
            .collect()
    }

    pub fn selected_count(&self) -> usize {
        self.checked.iter().filter(|&&c| c).count()
    }

    pub fn any_detected(&self) -> bool {
        self.hosts.iter().any(|h| h.detected)
    }

    pub fn any_configured(&self) -> bool {
        self.hosts.iter().any(|h| h.configured)
    }

    pub fn render_lines(&self, version: &str, subtitle: &str, use_color: bool) -> Vec<String> {
        let (cyan, green, yellow, bold, bold_cyan, bold_green, dim, reset) = if use_color {
            (
                "\x1b[36m",
                "\x1b[32m",
                "\x1b[33m",
                "\x1b[1m",
                "\x1b[1;36m",
                "\x1b[1;32m",
                "\x1b[2m",
                "\x1b[0m",
            )
        } else {
            ("", "", "", "", "", "", "", "")
        };

        let mut lines = Vec::with_capacity(self.hosts.len() + 6);
        match self.action_mode {
            PromptActionMode::Install => {
                lines.push(format!(
                    "{cyan}◆{reset}  {bold}Olem Setup{reset} {dim}(v{version} · mode={subtitle}){reset}"
                ));
                lines.push(format!(
                    "{cyan}│{reset}  Select AI coding tools to configure globally:"
                ));
                lines.push(format!(
                    "{cyan}│{reset}  {dim}↑/↓ move · Space toggle · a all · d detected · Enter install · q cancel{reset}"
                ));
            }
            PromptActionMode::Uninstall => {
                lines.push(format!(
                    "{cyan}◆{reset}  {bold}Olem Uninstall{reset} {dim}(v{version} · {subtitle}){reset}"
                ));
                lines.push(format!(
                    "{cyan}│{reset}  Select tools to remove Olem from (user configs preserved):"
                ));
                lines.push(format!(
                    "{cyan}│{reset}  {dim}↑/↓ move · Space toggle · a all · d configured · Enter remove · q cancel{reset}"
                ));
            }
        }
        lines.push(format!("{cyan}│{reset}"));

        for (idx, (host, &is_checked)) in self.hosts.iter().zip(self.checked.iter()).enumerate() {
            let is_active = idx == self.cursor;
            let pointer = if is_active {
                format!("{bold_cyan}❯{reset}")
            } else {
                " ".to_string()
            };
            let checkbox = if is_checked {
                match self.action_mode {
                    PromptActionMode::Install => format!("{bold_green}[✓]{reset}"),
                    PromptActionMode::Uninstall => format!("{yellow}[✓]{reset}"),
                }
            } else {
                format!("{dim}[ ]{reset}")
            };
            let name = if is_active {
                format!("{bold}{:<24}{reset}", host.display_name)
            } else {
                format!("{:<24}", host.display_name)
            };

            let mut meta_parts = Vec::new();
            match self.action_mode {
                PromptActionMode::Install => {
                    if host.detected {
                        if host.signals.is_empty() {
                            meta_parts.push(format!("{green}detected{reset}"));
                        } else {
                            let top_signals: Vec<&str> =
                                host.signals.iter().take(2).map(String::as_str).collect();
                            meta_parts.push(format!(
                                "{green}detected{reset} {dim}({}){reset}",
                                top_signals.join(", ")
                            ));
                        }
                    } else {
                        meta_parts.push(format!("{dim}not detected{reset}"));
                    }
                    if host.configured {
                        if let Some(ref ver) = host.configured_version {
                            meta_parts.push(format!("{cyan}configured v{ver}{reset}"));
                        } else {
                            meta_parts.push(format!("{cyan}configured{reset}"));
                        }
                    }
                }
                PromptActionMode::Uninstall => {
                    if host.configured {
                        if let Some(ref ver) = host.configured_version {
                            meta_parts.push(format!("{cyan}configured v{ver}{reset}"));
                        } else {
                            meta_parts.push(format!("{cyan}configured{reset}"));
                        }
                        if !host.signals.is_empty() {
                            let top_signals: Vec<&str> =
                                host.signals.iter().take(2).map(String::as_str).collect();
                            meta_parts.push(format!("{dim}({}){reset}", top_signals.join(", ")));
                        }
                    } else {
                        meta_parts.push(format!("{dim}not configured{reset}"));
                    }
                }
            }

            lines.push(format!(
                "{cyan}│{reset}  {pointer} {checkbox} {name} {}",
                meta_parts.join(&format!(" {dim}·{reset} "))
            ));
        }

        lines.push(format!("{cyan}│{reset}"));
        let count = self.selected_count();
        let footer = match self.action_mode {
            PromptActionMode::Install => {
                if count > 0 {
                    format!(
                        "{cyan}└{reset}  {bold_green}{count} selected{reset} {dim}— press Enter to install{reset}"
                    )
                } else if self.any_detected() {
                    format!(
                        "{cyan}└{reset}  {dim}0 selected — Space to toggle, or Enter to skip host setup{reset}"
                    )
                } else {
                    format!(
                        "{cyan}└{reset}  {dim}No tools auto-detected — Space to check, or Enter to skip{reset}"
                    )
                }
            }
            PromptActionMode::Uninstall => {
                if count > 0 {
                    format!(
                        "{cyan}└{reset}  {yellow}{count} selected{reset} {dim}— press Enter to uninstall{reset}"
                    )
                } else if self.any_configured() {
                    format!(
                        "{cyan}└{reset}  {dim}0 selected — Space to select a tool, or Enter to cancel{reset}"
                    )
                } else {
                    format!(
                        "{cyan}└{reset}  {dim}No hosts have Olem configured — press Enter to exit{reset}"
                    )
                }
            }
        };
        lines.push(footer);
        lines
    }
}

pub fn use_ansi_color() -> bool {
    if std::env::var_os("NO_COLOR").is_some() {
        return false;
    }
    !matches!(std::env::var("TERM").ok().as_deref(), Some("dumb"))
}

fn env_is_truthy(name: &str) -> bool {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_ascii_lowercase())
        .is_some_and(|v| matches!(v.as_str(), "1" | "true" | "yes"))
}

pub fn is_interactive_setup_terminal() -> bool {
    if env_is_truthy("CI") || env_is_truthy("OLEM_NON_INTERACTIVE") {
        return false;
    }
    #[cfg(windows)]
    {
        if io::stdout().is_terminal() && io::stdin().is_terminal() {
            return true;
        }
        // Git Bash / MSYS2 mintty emulates PTYs over named pipes so `IsTerminal` returns false;
        // allow falling back to the numbered interactive prompt there.
        let is_mintty = std::env::var_os("MSYSTEM").is_some_and(|v| !v.is_empty())
            || std::env::var("TERM_PROGRAM")
                .ok()
                .is_some_and(|v| v.eq_ignore_ascii_case("mintty"));
        return is_mintty;
    }
    #[cfg(not(windows))]
    {
        if !io::stdout().is_terminal() {
            return false;
        }
        #[cfg(unix)]
        {
            io::stdin().is_terminal()
                || std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open("/dev/tty")
                    .is_ok()
        }
        #[cfg(not(unix))]
        {
            false
        }
    }
}

pub fn parse_numbered_command(input: &str, state: &mut HostCheckboxState) -> Option<PromptOutcome> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Some(PromptOutcome::Confirmed(state.selected_ids()));
    }
    let lower = trimmed.to_ascii_lowercase();
    match lower.as_str() {
        "q" | "quit" | "cancel" | "exit" => return Some(PromptOutcome::Cancelled),
        "a" | "all" => {
            state.apply(KeyAction::ToggleAll);
            return None;
        }
        "d" | "detected" => {
            state.apply(KeyAction::SelectDetected);
            return None;
        }
        _ => {}
    }

    for token in trimmed.split([',', ' ', '\t']).filter(|s| !s.is_empty()) {
        if let Ok(num) = token.parse::<usize>()
            && num >= 1
            && num <= state.hosts.len()
        {
            state.apply(KeyAction::ToggleIndex(num - 1));
        } else if let Some(idx) = state
            .hosts
            .iter()
            .position(|h| h.id.eq_ignore_ascii_case(token))
        {
            state.apply(KeyAction::ToggleIndex(idx));
        }
    }
    None
}

fn print_final_summary(
    out: &mut dyn Write,
    outcome: &PromptOutcome,
    state: &HostCheckboxState,
    use_color: bool,
) -> io::Result<()> {
    let (cyan, yellow, bold, dim, reset) = if use_color {
        ("\x1b[36m", "\x1b[33m", "\x1b[1m", "\x1b[2m", "\x1b[0m")
    } else {
        ("", "", "", "", "")
    };
    match (state.action_mode, outcome) {
        (PromptActionMode::Install, PromptOutcome::Confirmed(ids)) if ids.is_empty() => {
            writeln!(
                out,
                "{cyan}◇{reset}  No tools selected {dim}— skipping host configuration.{reset}"
            )?;
        }
        (PromptActionMode::Install, PromptOutcome::Confirmed(_)) => {
            let names = state.selected_display_names().join(", ");
            writeln!(out, "{cyan}◇{reset}  Selected tools: {bold}{names}{reset}")?;
        }
        (PromptActionMode::Install, PromptOutcome::Cancelled) => {
            writeln!(
                out,
                "{yellow}■{reset}  Setup cancelled {dim}— no host files were modified.{reset}"
            )?;
        }
        (PromptActionMode::Uninstall, PromptOutcome::Confirmed(ids)) if ids.is_empty() => {
            writeln!(
                out,
                "{cyan}◇{reset}  No tools selected {dim}— nothing uninstalled.{reset}"
            )?;
        }
        (PromptActionMode::Uninstall, PromptOutcome::Confirmed(_)) => {
            let names = state.selected_display_names().join(", ");
            writeln!(
                out,
                "{cyan}◇{reset}  Removing Olem from: {bold}{names}{reset}"
            )?;
        }
        (PromptActionMode::Uninstall, PromptOutcome::Cancelled) => {
            writeln!(
                out,
                "{yellow}■{reset}  Uninstall cancelled {dim}— no files were modified.{reset}"
            )?;
        }
    }
    out.flush()
}

fn prompt_numbered_fallback<R: BufRead, W: Write>(
    reader: &mut R,
    out: &mut W,
    state: &mut HostCheckboxState,
    version: &str,
    subtitle: &str,
) -> Result<PromptOutcome> {
    match state.action_mode {
        PromptActionMode::Install => writeln!(out, "Olem Setup (v{version}, mode={subtitle})")?,
        PromptActionMode::Uninstall => writeln!(out, "Olem Uninstall (v{version}, {subtitle})")?,
    }
    loop {
        match state.action_mode {
            PromptActionMode::Install => {
                writeln!(out, "\nSelect AI coding tools to configure globally:")?;
            }
            PromptActionMode::Uninstall => {
                writeln!(
                    out,
                    "\nSelect AI coding tools to remove Olem from (user configs preserved):"
                )?;
            }
        }
        for (idx, (host, &checked)) in state.hosts.iter().zip(state.checked.iter()).enumerate() {
            let mark = if checked { "x" } else { " " };
            let status = match state.action_mode {
                PromptActionMode::Install => {
                    if host.detected {
                        if host.signals.is_empty() {
                            "detected".to_string()
                        } else {
                            format!("detected: {}", host.signals.join(", "))
                        }
                    } else {
                        "not detected".to_string()
                    }
                }
                PromptActionMode::Uninstall => {
                    if host.configured {
                        match &host.configured_version {
                            Some(v) => format!("configured v{v}"),
                            None => "configured".to_string(),
                        }
                    } else {
                        "not configured".to_string()
                    }
                }
            };
            let cfg = if matches!(state.action_mode, PromptActionMode::Install) && host.configured {
                match &host.configured_version {
                    Some(v) => format!(", configured v{v}"),
                    None => ", configured".to_string(),
                }
            } else {
                String::new()
            };
            writeln!(
                out,
                "  {}) [{}] {:<24} ({}{})",
                idx + 1,
                mark,
                host.display_name,
                status,
                cfg
            )?;
        }
        let reset_label = match state.action_mode {
            PromptActionMode::Install => "detected",
            PromptActionMode::Uninstall => "configured",
        };
        write!(
            out,
            "Toggle numbers (e.g. 1,2), 'a' all, 'd' {reset_label}, Enter confirm, 'q' cancel: "
        )?;
        out.flush()?;

        let mut line = String::new();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            let outcome = PromptOutcome::Cancelled;
            print_final_summary(out, &outcome, state, false)?;
            return Ok(outcome);
        }
        if let Some(outcome) = parse_numbered_command(&line, state) {
            print_final_summary(out, &outcome, state, false)?;
            return Ok(outcome);
        }
    }
}

pub fn prompt_host_selection(
    hosts: &[DetectedHostInfo],
    version: &str,
    mode: &str,
) -> Result<PromptOutcome> {
    prompt_host_selection_with_mode(hosts, version, mode, PromptActionMode::Install)
}

pub fn prompt_uninstall_selection(
    hosts: &[DetectedHostInfo],
    version: &str,
    scope_label: &str,
) -> Result<PromptOutcome> {
    prompt_host_selection_with_mode(hosts, version, scope_label, PromptActionMode::Uninstall)
}

fn prompt_host_selection_with_mode(
    hosts: &[DetectedHostInfo],
    version: &str,
    subtitle: &str,
    action_mode: PromptActionMode,
) -> Result<PromptOutcome> {
    let mut state = HostCheckboxState::with_mode(hosts.to_vec(), action_mode);
    let dumb = matches!(std::env::var("TERM").ok().as_deref(), Some("dumb"));
    let use_color = use_ansi_color();

    #[cfg(unix)]
    {
        if !dumb
            && let Some(outcome) =
                unix_tty::run_interactive(&mut state, version, subtitle, use_color)?
        {
            return Ok(outcome);
        }
        if let Ok(tty) = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")
        {
            let mut reader = io::BufReader::new(tty.try_clone()?);
            let mut writer = tty;
            return prompt_numbered_fallback(
                &mut reader,
                &mut writer,
                &mut state,
                version,
                subtitle,
            );
        }
        let stdin = io::stdin();
        let mut reader = stdin.lock();
        let mut stdout = io::stdout();
        prompt_numbered_fallback(&mut reader, &mut stdout, &mut state, version, subtitle)
    }

    #[cfg(windows)]
    {
        if !dumb
            && let Some(outcome) =
                windows_tty::run_interactive(&mut state, version, subtitle, use_color)?
        {
            return Ok(outcome);
        }
        let stdin = io::stdin();
        let mut reader = stdin.lock();
        let mut stdout = io::stdout();
        prompt_numbered_fallback(&mut reader, &mut stdout, &mut state, version, subtitle)
    }

    #[cfg(not(any(unix, windows)))]
    {
        let stdin = io::stdin();
        let mut reader = stdin.lock();
        let mut stdout = io::stdout();
        prompt_numbered_fallback(&mut reader, &mut stdout, &mut state, version, subtitle)
    }
}

#[cfg(unix)]
mod unix_tty {
    use super::{HostCheckboxState, KeyAction, PromptOutcome, print_final_summary};
    use anyhow::Result;
    use std::fs::{File, OpenOptions};
    use std::io::{Read, Write};
    use std::os::fd::{AsRawFd, RawFd};

    struct RawTermGuard {
        fd: RawFd,
        orig: libc::termios,
        tty: File,
    }

    impl RawTermGuard {
        fn enter(tty: File) -> io::Result<Self> {
            let fd = tty.as_raw_fd();
            let mut orig: libc::termios = unsafe { std::mem::zeroed() };
            if unsafe { libc::tcgetattr(fd, &mut orig) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
            let mut raw = orig;
            raw.c_lflag &= !(libc::ICANON | libc::ECHO | libc::ISIG);
            raw.c_cc[libc::VMIN] = 1;
            raw.c_cc[libc::VTIME] = 0;
            if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &raw) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
            let mut guard = Self { fd, orig, tty };
            let _ = guard.tty.write_all(b"\x1b[?25l");
            let _ = guard.tty.flush();
            Ok(guard)
        }
    }

    impl Drop for RawTermGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = libc::tcsetattr(self.fd, libc::TCSANOW, &self.orig);
            }
            let _ = self.tty.write_all(b"\x1b[?25h");
            let _ = self.tty.flush();
        }
    }

    use std::io;

    fn read_byte_timeout(fd: RawFd, timeout_ms: i32) -> io::Result<Option<u8>> {
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let ready = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        if ready <= 0 {
            return Ok(None);
        }
        let mut buf = [0u8; 1];
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), 1) };
        if n == 1 { Ok(Some(buf[0])) } else { Ok(None) }
    }

    fn read_key(tty: &mut File) -> io::Result<KeyAction> {
        let mut b = [0u8; 1];
        let n = tty.read(&mut b)?;
        if n == 0 {
            return Ok(KeyAction::Cancel);
        }
        match b[0] {
            0x03 | 0x04 | b'q' | b'Q' => Ok(KeyAction::Cancel),
            b'\r' | b'\n' => Ok(KeyAction::Confirm),
            b' ' => Ok(KeyAction::Toggle),
            b'k' | b'K' => Ok(KeyAction::Up),
            b'j' | b'J' => Ok(KeyAction::Down),
            b'a' | b'A' => Ok(KeyAction::ToggleAll),
            b'd' | b'D' => Ok(KeyAction::SelectDetected),
            b'1'..=b'9' => Ok(KeyAction::ToggleIndex((b[0] - b'1') as usize)),
            0x1b => {
                let fd = tty.as_raw_fd();
                let Some(next) = read_byte_timeout(fd, 30)? else {
                    return Ok(KeyAction::Cancel);
                };
                if next == b'[' || next == b'O' {
                    let Some(code) = read_byte_timeout(fd, 30)? else {
                        return Ok(KeyAction::Ignore);
                    };
                    match code {
                        b'A' => Ok(KeyAction::Up),
                        b'B' => Ok(KeyAction::Down),
                        _ => Ok(KeyAction::Ignore),
                    }
                } else {
                    Ok(KeyAction::Ignore)
                }
            }
            _ => Ok(KeyAction::Ignore),
        }
    }

    fn draw_frame(tty: &mut File, lines: &[String], prev_lines: usize) -> io::Result<usize> {
        if prev_lines > 0 {
            write!(tty, "\x1b[{prev_lines}A\r")?;
        }
        for line in lines {
            write!(tty, "\r\x1b[2K{line}\r\n")?;
        }
        tty.flush()?;
        Ok(lines.len())
    }

    pub fn run_interactive(
        state: &mut HostCheckboxState,
        version: &str,
        mode: &str,
        use_color: bool,
    ) -> Result<Option<PromptOutcome>> {
        let Ok(tty) = OpenOptions::new().read(true).write(true).open("/dev/tty") else {
            return Ok(None);
        };
        let Ok(mut guard) = RawTermGuard::enter(tty) else {
            return Ok(None);
        };

        let mut rendered_lines = 0usize;
        let outcome = loop {
            let lines = state.render_lines(version, mode, use_color);
            rendered_lines = draw_frame(&mut guard.tty, &lines, rendered_lines)?;
            let action = read_key(&mut guard.tty)?;
            if let Some(done) = state.apply(action) {
                break done;
            }
        };

        if rendered_lines > 0 {
            write!(guard.tty, "\x1b[{rendered_lines}A\r\x1b[J")?;
            guard.tty.flush()?;
        }
        let mut out_tty = guard.tty.try_clone()?;
        drop(guard);
        print_final_summary(&mut out_tty, &outcome, state, use_color)?;
        Ok(Some(outcome))
    }
}

#[cfg(windows)]
mod windows_tty {
    use super::{HostCheckboxState, KeyAction, PromptOutcome, print_final_summary};
    use anyhow::Result;
    use std::ffi::c_void;
    use std::io::{self, Write};

    type Handle = *mut c_void;
    const STD_INPUT_HANDLE: u32 = (-10i32) as u32;
    const STD_OUTPUT_HANDLE: u32 = (-11i32) as u32;
    const INVALID_HANDLE_VALUE: Handle = (-1isize) as Handle;
    const ENABLE_PROCESSED_INPUT: u32 = 0x0001;
    const ENABLE_LINE_INPUT: u32 = 0x0002;
    const ENABLE_ECHO_INPUT: u32 = 0x0004;
    const ENABLE_VIRTUAL_TERMINAL_INPUT: u32 = 0x0200;
    const ENABLE_PROCESSED_OUTPUT: u32 = 0x0001;
    const ENABLE_VIRTUAL_TERMINAL_PROCESSING: u32 = 0x0004;
    const KEY_EVENT: u16 = 0x0001;
    const VK_RETURN: u16 = 0x0D;
    const VK_ESCAPE: u16 = 0x1B;
    const VK_SPACE: u16 = 0x20;
    const VK_UP: u16 = 0x26;
    const VK_DOWN: u16 = 0x28;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct KeyEventRecord {
        b_key_down: i32,
        w_repeat_count: u16,
        w_virtual_key_code: u16,
        w_virtual_scan_code: u16,
        u_char: u16,
        dw_control_key_state: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct WinInputRecord {
        event_type: u16,
        _pad: u16,
        key_event: KeyEventRecord,
    }

    const _: () = assert!(std::mem::size_of::<WinInputRecord>() == 20);

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetStdHandle(n_std_handle: u32) -> Handle;
        fn GetConsoleMode(h_console_handle: Handle, lp_mode: *mut u32) -> i32;
        fn SetConsoleMode(h_console_handle: Handle, dw_mode: u32) -> i32;
        fn ReadConsoleInputW(
            h_console_input: Handle,
            lp_buffer: *mut WinInputRecord,
            n_length: u32,
            lp_number_of_events_read: *mut u32,
        ) -> i32;
    }

    struct ConsoleGuard {
        in_handle: Handle,
        out_handle: Handle,
        orig_in_mode: u32,
        orig_out_mode: u32,
    }

    impl ConsoleGuard {
        fn enter() -> Option<Self> {
            unsafe {
                let in_handle = GetStdHandle(STD_INPUT_HANDLE);
                let out_handle = GetStdHandle(STD_OUTPUT_HANDLE);
                if in_handle.is_null()
                    || in_handle == INVALID_HANDLE_VALUE
                    || out_handle.is_null()
                    || out_handle == INVALID_HANDLE_VALUE
                {
                    return None;
                }
                let mut orig_in_mode = 0u32;
                let mut orig_out_mode = 0u32;
                if GetConsoleMode(in_handle, &mut orig_in_mode) == 0
                    || GetConsoleMode(out_handle, &mut orig_out_mode) == 0
                {
                    return None;
                }
                let raw_in = orig_in_mode
                    & !(ENABLE_LINE_INPUT
                        | ENABLE_ECHO_INPUT
                        | ENABLE_PROCESSED_INPUT
                        | ENABLE_VIRTUAL_TERMINAL_INPUT);
                let vt_out =
                    orig_out_mode | ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING;
                if SetConsoleMode(out_handle, vt_out) == 0 {
                    return None;
                }
                if SetConsoleMode(in_handle, raw_in) == 0 {
                    let _ = SetConsoleMode(out_handle, orig_out_mode);
                    return None;
                }
                let mut stdout = io::stdout();
                let _ = stdout.write_all(b"\x1b[?25l");
                let _ = stdout.flush();
                Some(Self {
                    in_handle,
                    out_handle,
                    orig_in_mode,
                    orig_out_mode,
                })
            }
        }
    }

    impl Drop for ConsoleGuard {
        fn drop(&mut self) {
            let mut stdout = io::stdout();
            let _ = stdout.write_all(b"\x1b[?25h");
            let _ = stdout.flush();
            unsafe {
                let _ = SetConsoleMode(self.in_handle, self.orig_in_mode);
                let _ = SetConsoleMode(self.out_handle, self.orig_out_mode);
            }
        }
    }

    fn read_key(in_handle: Handle) -> io::Result<KeyAction> {
        loop {
            let mut rec = WinInputRecord {
                event_type: 0,
                _pad: 0,
                key_event: KeyEventRecord {
                    b_key_down: 0,
                    w_repeat_count: 0,
                    w_virtual_key_code: 0,
                    w_virtual_scan_code: 0,
                    u_char: 0,
                    dw_control_key_state: 0,
                },
            };
            let mut read_count = 0u32;
            let ok = unsafe { ReadConsoleInputW(in_handle, &mut rec, 1, &mut read_count) };
            if ok == 0 || read_count == 0 {
                return Ok(KeyAction::Cancel);
            }
            if rec.event_type != KEY_EVENT || rec.key_event.b_key_down == 0 {
                continue;
            }
            let vk = rec.key_event.w_virtual_key_code;
            let ch = rec.key_event.u_char;
            match vk {
                VK_UP => return Ok(KeyAction::Up),
                VK_DOWN => return Ok(KeyAction::Down),
                VK_SPACE => return Ok(KeyAction::Toggle),
                VK_RETURN => return Ok(KeyAction::Confirm),
                VK_ESCAPE => return Ok(KeyAction::Cancel),
                _ => {}
            }
            match ch {
                0x03 | 0x04 | 0x71 | 0x51 => return Ok(KeyAction::Cancel), // Ctrl+C/D, q/Q
                0x6B | 0x4B => return Ok(KeyAction::Up),                   // k/K
                0x6A | 0x4A => return Ok(KeyAction::Down),                 // j/J
                0x61 | 0x41 => return Ok(KeyAction::ToggleAll),            // a/A
                0x64 | 0x44 => return Ok(KeyAction::SelectDetected),       // d/D
                0x31..=0x39 => return Ok(KeyAction::ToggleIndex((ch - 0x31) as usize)),
                _ => continue,
            }
        }
    }

    pub fn run_interactive(
        state: &mut HostCheckboxState,
        version: &str,
        mode: &str,
        use_color: bool,
    ) -> Result<Option<PromptOutcome>> {
        let Some(guard) = ConsoleGuard::enter() else {
            return Ok(None);
        };
        let mut stdout = io::stdout();
        let mut rendered_lines = 0usize;
        let outcome = loop {
            let lines = state.render_lines(version, mode, use_color);
            if rendered_lines > 0 {
                write!(stdout, "\x1b[{rendered_lines}A\r")?;
            }
            for line in &lines {
                write!(stdout, "\r\x1b[2K{line}\r\n")?;
            }
            stdout.flush()?;
            rendered_lines = lines.len();

            let action = read_key(guard.in_handle)?;
            if let Some(done) = state.apply(action) {
                break done;
            }
        };

        if rendered_lines > 0 {
            write!(stdout, "\x1b[{rendered_lines}A\r\x1b[J")?;
            stdout.flush()?;
        }
        // Keep VT output mode active while printing the colored summary on legacy conhost.exe.
        let _ = stdout.write_all(b"\x1b[?25h");
        let _ = stdout.flush();
        print_final_summary(&mut stdout, &outcome, state, use_color)?;
        drop(guard);
        Ok(Some(outcome))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_hosts() -> Vec<DetectedHostInfo> {
        vec![
            DetectedHostInfo {
                id: "agy",
                display_name: "Google Antigravity",
                detected: true,
                configured: true,
                configured_version: Some("0.1.5".to_string()),
                configured_mode: Some("full".to_string()),
                signals: vec!["~/.gemini".to_string(), "agy".to_string()],
            },
            DetectedHostInfo {
                id: "claude",
                display_name: "Claude Code",
                detected: true,
                configured: false,
                configured_version: None,
                configured_mode: None,
                signals: vec!["~/.claude".to_string()],
            },
            DetectedHostInfo {
                id: "codex",
                display_name: "Codex CLI",
                detected: false,
                configured: false,
                configured_version: None,
                configured_mode: None,
                signals: vec![],
            },
            DetectedHostInfo {
                id: "dsh",
                display_name: "DeepSeek Harness (dsh)",
                detected: false,
                configured: false,
                configured_version: None,
                configured_mode: None,
                signals: vec![],
            },
        ]
    }

    #[test]
    fn checkbox_state_preselects_detected_and_handles_toggles() {
        let mut st = HostCheckboxState::new(sample_hosts());
        assert_eq!(st.selected_ids(), vec!["agy", "claude"]);
        assert_eq!(st.cursor, 0);

        // Toggle off agy, move down twice to codex and check it
        assert_eq!(st.apply(KeyAction::Toggle), None);
        assert_eq!(st.apply(KeyAction::Down), None);
        assert_eq!(st.apply(KeyAction::Down), None);
        assert_eq!(st.cursor, 2);
        assert_eq!(st.apply(KeyAction::Toggle), None);
        assert_eq!(st.selected_ids(), vec!["claude", "codex"]);

        // Wrap up from 0 -> 3
        st.cursor = 0;
        st.apply(KeyAction::Up);
        assert_eq!(st.cursor, 3);

        // Toggle all on, then toggle all off
        st.apply(KeyAction::ToggleAll);
        assert_eq!(st.selected_ids(), vec!["agy", "claude", "codex", "dsh"]);
        st.apply(KeyAction::ToggleAll);
        assert!(st.selected_ids().is_empty());

        // Reset to detected
        st.apply(KeyAction::SelectDetected);
        assert_eq!(st.selected_ids(), vec!["agy", "claude"]);

        // Confirm returns selected IDs
        assert_eq!(
            st.apply(KeyAction::Confirm),
            Some(PromptOutcome::Confirmed(vec!["agy", "claude"]))
        );
    }

    #[test]
    fn numbered_fallback_parses_indices_names_all_detected_confirm_cancel() {
        let mut st = HostCheckboxState::new(sample_hosts());
        assert_eq!(parse_numbered_command("1,3", &mut st), None);
        assert_eq!(st.selected_ids(), vec!["claude", "codex"]);

        assert_eq!(parse_numbered_command("dsh", &mut st), None);
        assert_eq!(st.selected_ids(), vec!["claude", "codex", "dsh"]);

        assert_eq!(parse_numbered_command("d", &mut st), None);
        assert_eq!(st.selected_ids(), vec!["agy", "claude"]);

        assert_eq!(
            parse_numbered_command("", &mut st),
            Some(PromptOutcome::Confirmed(vec!["agy", "claude"]))
        );
        assert_eq!(
            parse_numbered_command("q", &mut st),
            Some(PromptOutcome::Cancelled)
        );
    }

    #[test]
    fn render_lines_displays_detection_signals_and_counts() {
        let st = HostCheckboxState::new(sample_hosts());
        let lines = st.render_lines("0.1.5", "full", false);
        let joined = lines.join("\n");
        assert!(joined.contains("Olem Setup (v0.1.5 · mode=full)"));
        assert!(joined.contains("[✓] Google Antigravity"));
        assert!(joined.contains("detected (~/.gemini, agy)"));
        assert!(joined.contains("configured v0.1.5"));
        assert!(joined.contains("[ ] Codex CLI"));
        assert!(joined.contains("2 selected"));
    }

    #[test]
    fn numbered_fallback_loop_toggles_and_confirms_selection() {
        let mut st = HostCheckboxState::new(sample_hosts());
        let mut input = std::io::Cursor::new(b"1,3\n\n".as_slice());
        let mut out = Vec::new();
        let outcome =
            prompt_numbered_fallback(&mut input, &mut out, &mut st, "0.1.5", "full").unwrap();
        assert_eq!(outcome, PromptOutcome::Confirmed(vec!["claude", "codex"]));
        let rendered = String::from_utf8(out).unwrap();
        assert!(rendered.contains("Selected tools: Claude Code, Codex CLI"));
    }

    #[test]
    fn numbered_fallback_loop_cancels_on_q() {
        let mut st = HostCheckboxState::new(sample_hosts());
        let mut input = std::io::Cursor::new(b"q\n".as_slice());
        let mut out = Vec::new();
        let outcome =
            prompt_numbered_fallback(&mut input, &mut out, &mut st, "0.1.5", "full").unwrap();
        assert_eq!(outcome, PromptOutcome::Cancelled);
        let rendered = String::from_utf8(out).unwrap();
        assert!(rendered.contains("Setup cancelled"));
    }

    #[test]
    fn uninstall_mode_preselects_only_configured_hosts() {
        let mut st = HostCheckboxState::with_mode(sample_hosts(), PromptActionMode::Uninstall);
        assert_eq!(st.selected_ids(), vec!["agy"]);
        assert_eq!(st.cursor, 0);

        let lines = st.render_lines("0.1.5", "scope=global", false).join("\n");
        assert!(lines.contains("Olem Uninstall (v0.1.5 · scope=global)"));
        assert!(lines.contains("1 selected"));

        // Toggle all then reset to configured via SelectDetected ('d')
        st.apply(KeyAction::ToggleAll);
        assert_eq!(st.selected_ids().len(), 4);
        st.apply(KeyAction::SelectDetected);
        assert_eq!(st.selected_ids(), vec!["agy"]);
    }
}
