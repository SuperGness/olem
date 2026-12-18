mod doctor;
mod gain;
mod setup_ui;
mod update;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use olem_graph::{build_l0_map_fast, compute_worktree_l0_stamp};
use olem_host::{
    ConflictSeverity, DaemonClient, DaemonServer, GlobalHostPaths, InstallOptions, OlemEngine,
    detect_host_statuses, detect_workspace_host_statuses, disable_hard_conflicts,
    ensure_permanent_global_binary, find_olem_in_path, install_agy, install_agy_global,
    install_claude, install_claude_global, install_codex, install_codex_global, install_dsh,
    install_dsh_global, install_dsh_with_profile, install_pi, install_pi_global,
    is_ephemeral_exec_path, run_stdio_mcp_global_with_options, run_stdio_mcp_with_options,
    scan_host_conflicts, uninstall_agy, uninstall_agy_global, uninstall_claude,
    uninstall_claude_global, uninstall_codex, uninstall_codex_global, uninstall_dsh,
    uninstall_dsh_global, uninstall_dsh_profile, uninstall_pi, uninstall_pi_global,
};
use olem_host::{InstallPolicy, RulePolicy, installer};
use olem_proto::{
    ApplyRequest, DaemonRequest, DaemonResponse, DecodedFile, ExploreQuery, ExploreRequest,
    GrammarId, HostKind, OlemMode, VerifyRequest, VerifyScope, audit_cargo_metadata, discover_repo,
    discover_repo_fast, render_third_party_notices,
};
use serde_json::{Value, json};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Parser, Debug)]
#[command(
    name = "olem",
    version,
    about = "Olem cross-host AI coding acceleration & deterministic verification engine"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
enum CliHost {
    Claude,
    Codex,
    Agy,
    Dsh,
    Pi,
}

#[derive(Copy, Clone, Debug, ValueEnum)]
enum CliMcpHost {
    Auto,
    Claude,
    Codex,
    Agy,
    Dsh,
    Pi,
}

impl From<CliMcpHost> for HostKind {
    fn from(h: CliMcpHost) -> Self {
        match h {
            CliMcpHost::Auto => HostKind::Auto,
            CliMcpHost::Claude => HostKind::Claude,
            CliMcpHost::Codex => HostKind::Codex,
            CliMcpHost::Agy => HostKind::Agy,
            CliMcpHost::Dsh => HostKind::Dsh,
            CliMcpHost::Pi => HostKind::Pi,
        }
    }
}

#[derive(Copy, Clone, Debug, ValueEnum)]
enum CliMode {
    Lite,
    Full,
    Ultra,
}

impl From<CliMode> for OlemMode {
    fn from(m: CliMode) -> Self {
        match m {
            CliMode::Lite => OlemMode::Lite,
            CliMode::Full => OlemMode::Full,
            CliMode::Ultra => OlemMode::Ultra,
        }
    }
}

#[derive(Copy, Clone, Debug, ValueEnum)]
enum CliScope {
    Affected,
    Full,
}

impl From<CliScope> for VerifyScope {
    fn from(s: CliScope) -> Self {
        match s {
            CliScope::Affected => VerifyScope::Affected,
            CliScope::Full => VerifyScope::Full,
        }
    }
}

#[derive(clap::Args, Debug, Default, Clone)]
struct PolicyArgs {
    /// Workflow guidance. New installs prefer Olem while allowing independent checks.
    #[arg(long, value_parser = ["strict","prefer","off"], conflicts_with="no_rules")]
    rules: Option<String>,
    /// Disable workflow guidance, equivalent to --rules off.
    #[arg(long)]
    no_rules: bool,
    /// Wrap supported standalone Bash commands on Pi and Claude.
    #[arg(long, conflicts_with = "no_rewrite")]
    rewrite: bool,
    /// Keep original shell output (including any sensitive values) and execution semantics.
    #[arg(long)]
    no_rewrite: bool,
}

impl CliHost {
    fn id(self) -> &'static str {
        match self {
            Self::Agy => "agy",
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Dsh => "dsh",
            Self::Pi => "pi",
        }
    }
}

impl PolicyArgs {
    fn resolve(
        &self,
        host: CliHost,
        dir: &Path,
        mode: Option<CliMode>,
        statuses: &[olem_host::DetectedHostInfo],
    ) -> Result<(OlemMode, InstallPolicy)> {
        let previous = statuses.iter().find(|h| h.id == host.id() && h.configured);
        let (saved, previous) = match installer::installation(dir) {
            Ok(saved) => (saved, previous),
            Err(err) if err.is::<serde_json::Error>() => {
                eprintln!(
                    "olem: {err:#}. Rebuilding preferences from defaults and explicit options."
                );
                // Damaged preferences do not imply a legacy strict/rewrite install.
                (None, None)
            }
            Err(err) => return Err(err),
        };
        let legacy_mode = previous
            .and_then(|h| h.configured_mode.as_deref())
            .map(|m| match m {
                "lite" => OlemMode::Lite,
                "ultra" => OlemMode::Ultra,
                _ => OlemMode::Full,
            });
        let mode = mode
            .map(OlemMode::from)
            .or_else(|| saved.as_ref().map(|s| s.mode))
            .or(legacy_mode)
            .unwrap_or_default();
        let mut policy = if let Some(saved) = saved {
            saved.policy
        } else if let Some(previous) = previous {
            // A standalone Pi MCP entry never installed a Bash handler.
            let static_pi = matches!(host, CliHost::Pi)
                && !installer::is_managed_pi_extension(&dir.join("extensions/olem.ts"));
            InstallPolicy {
                rules: if static_pi && previous.configured_version.is_none() {
                    RulePolicy::Prefer
                } else {
                    RulePolicy::Strict
                },
                rewrite: !static_pi && matches!(host, CliHost::Claude | CliHost::Pi),
            }
        } else {
            InstallPolicy::default()
        };
        if self.no_rules {
            policy.rules = RulePolicy::Off;
        }
        if let Some(value) = self.rules.as_deref() {
            policy.rules = match value {
                "strict" => RulePolicy::Strict,
                "prefer" => RulePolicy::Prefer,
                "off" => RulePolicy::Off,
                _ => unreachable!(),
            };
        }
        if self.no_rewrite || self.rewrite {
            policy.rewrite = self.rewrite;
        }
        if !matches!(host, CliHost::Claude | CliHost::Pi) {
            policy.rewrite = false;
        }
        Ok((mode, policy))
    }
}

fn install_global(
    host: CliHost,
    paths: &GlobalHostPaths,
    bin: &Path,
    mode: OlemMode,
    policy: InstallPolicy,
    profile: Option<&str>,
    dry_run: bool,
) -> Result<olem_host::InstallReport> {
    match host {
        CliHost::Claude => install_claude_global(paths, bin, mode, policy, dry_run),
        CliHost::Codex => install_codex_global(paths, bin, mode, policy, dry_run),
        CliHost::Agy => install_agy_global(paths, bin, mode, policy, dry_run),
        CliHost::Pi => install_pi_global(paths, bin, mode, policy, dry_run),
        CliHost::Dsh => install_dsh_global(paths, bin, mode, policy, profile, dry_run),
    }
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Start the repository-scoped Unix Domain Socket daemon backed by SQLite WAL.
    Daemon {
        #[arg(long, default_value = ".")]
        root: PathBuf,
        #[arg(long)]
        socket: Option<PathBuf>,
    },
    /// Run the stdio MCP server (3 tools in lite mode, 5 tools in full/ultra mode).
    Mcp {
        #[arg(long)]
        root: Option<PathBuf>,
        /// Run in multi-repository global router mode (`olem mcp --global`) for user-wide installs.
        #[arg(long, default_value_t = false)]
        global: bool,
        /// Execute in-process without auto-spawning a background daemon.
        #[arg(long, default_value_t = false)]
        direct: bool,
        #[arg(long, value_enum, default_value_t = CliMode::Full)]
        mode: CliMode,
        #[arg(long, value_enum, default_value_t = CliMcpHost::Auto)]
        host: CliMcpHost,
    },
    /// Query status of the repository daemon (or a committed apply operation via `--op`).
    Status {
        #[arg(long, default_value = ".")]
        root: PathBuf,
        #[arg(long)]
        socket: Option<PathBuf>,
        #[arg(long)]
        op: Option<String>,
        /// Print 3-AM P0 diagnostic snapshot (semaphores, TxLock, active scans, flight log tail).
        #[arg(long, default_value_t = false, conflicts_with = "op")]
        diagnose: bool,
    },
    /// Gracefully stop the repository daemon if running.
    Stop {
        #[arg(long, default_value = ".")]
        root: PathBuf,
        #[arg(long)]
        socket: Option<PathBuf>,
    },
    /// Ultra-fast (<12ms) synchronous lifecycle hook handler (SessionStart L0 map & PreCompact dedup reset).
    Hook {
        event: String,
        #[arg(long, default_value = "auto")]
        host: String,
        #[arg(long)]
        root: Option<PathBuf>,
    },
    /// Background index & L0 cache prewarmer spawned asynchronously on cold repositories.
    Prewarm {
        #[arg(long, default_value = ".")]
        root: PathBuf,
    },
    /// Run batched lexical/regex/AST exploration or file outlines from CLI.
    Explore {
        #[arg(long, default_value = ".")]
        root: PathBuf,
        #[arg(long)]
        lexical: Vec<String>,
        #[arg(long)]
        regex: Vec<String>,
        #[arg(long)]
        ast: Vec<String>,
        #[arg(long)]
        lang: Option<String>,
        #[arg(long)]
        outline: Vec<String>,
        #[arg(long)]
        spill_id: Option<String>,
        #[arg(long)]
        spill_query: Option<String>,
    },
    /// Apply a JSON ApplyRequest file with AST syntax gate and optional inline verification.
    Apply {
        #[arg(long, default_value = ".")]
        root: PathBuf,
        #[arg(long)]
        request_json: PathBuf,
    },
    /// Run isolated snapshot verification on a repository.
    Verify {
        #[arg(long, default_value = ".")]
        root: PathBuf,
        #[arg(long, value_enum, default_value_t = CliScope::Affected)]
        scope: CliScope,
        #[arg(long)]
        changed: Vec<String>,
        #[arg(long)]
        cmd: Vec<String>,
        #[arg(long, default_value_t = false)]
        allow_network: bool,
    },
    /// Execute a test/check command through Olem's firewall distiller with raw failure teeing.
    Exec {
        /// Run the command in this directory, independent of the repository metadata root.
        #[arg(long)]
        cwd: Option<PathBuf>,
        #[arg(long, default_value = ".")]
        root: PathBuf,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, required = true)]
        command: Vec<String>,
    },
    /// Compute an intra-procedural backward program slice from CLI (Codex non-MCP fallback).
    ExecSlice {
        #[arg(long, default_value = ".")]
        root: PathBuf,
        #[arg(long)]
        path: String,
        #[arg(long)]
        line: usize,
        #[arg(long)]
        var: Option<String>,
    },
    /// Global onboarding: detects installed AI coding tools and lets you interactively select which hosts to configure.
    Setup {
        /// Specific hosts to configure globally (comma-separated: agy,claude,codex,dsh,pi). Skips interactive prompt.
        #[arg(long, value_enum, value_delimiter = ',')]
        host: Vec<CliHost>,
        /// Configure all supported hosts (agy,claude,codex,dsh,pi) without prompting.
        #[arg(long, default_value_t = false)]
        all: bool,
        /// Non-interactive mode: auto-configure all detected hosts without prompting.
        #[arg(short = 'y', long, default_value_t = false)]
        yes: bool,
        #[arg(long, value_enum)]
        mode: Option<CliMode>,
        #[command(flatten)]
        policy: PolicyArgs,
        #[arg(long)]
        binary: Option<PathBuf>,
        #[arg(long)]
        dsh_profile: Option<String>,
        #[arg(long)]
        dsh_home: Option<PathBuf>,
        /// Back up and disable detected hard-conflict plugins/rules on configured hosts without prompting.
        #[arg(long, default_value_t = false)]
        disable_conflicts: bool,
        #[arg(long, default_value_t = false)]
        dry_run: bool,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Diagnose Olem binary PATH, MCP schema budget, host integrations, and repository daemon health.
    Doctor {
        #[arg(long, default_value = ".")]
        root: PathBuf,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Install Olem MCP config & managed rules into a host directory or globally (`--global`).
    Install {
        #[arg(long, value_enum, default_value_t = CliHost::Claude)]
        host: CliHost,
        /// Target repository directory for workspace-scoped install (defaults to `.` when `--global` is omitted).
        #[arg(long)]
        target_dir: Option<PathBuf>,
        /// Install globally into the user's home configuration for the selected host.
        #[arg(long, default_value_t = false)]
        global: bool,
        #[arg(long)]
        repo_root: Option<PathBuf>,
        #[arg(long)]
        binary: Option<PathBuf>,
        #[arg(long, value_enum)]
        mode: Option<CliMode>,
        #[command(flatten)]
        policy: PolicyArgs,
        /// Optional DeepSeek Harness profile name (e.g. `web`, `desktop`, `headless`) to patch in `$DSH_HOME/profiles/<name>/cordis.patch.yml`.
        #[arg(long)]
        dsh_profile: Option<String>,
        /// Optional `$DSH_HOME` directory override when `--dsh-profile` is set (defaults to `$DSH_HOME` or `~/.dsh`).
        #[arg(long)]
        dsh_home: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        dry_run: bool,
    },
    /// Uninstall Olem managed entries from hosts (interactive selector when `--host` is omitted) while preserving user customizations.
    Uninstall {
        /// Specific host(s) to uninstall (comma-separated: agy,claude,codex,dsh,pi). Opens interactive selector when omitted in a terminal.
        #[arg(long, value_enum, value_delimiter = ',')]
        host: Vec<CliHost>,
        /// Uninstall from all supported hosts without prompting.
        #[arg(long, default_value_t = false)]
        all: bool,
        /// Non-interactive mode: uninstall from all configured hosts without prompting.
        #[arg(short = 'y', long, default_value_t = false)]
        yes: bool,
        /// Target repository directory for workspace-scoped uninstall.
        #[arg(long)]
        target_dir: Option<PathBuf>,
        /// Remove global user-level Olem configuration (default when `--target-dir` is omitted).
        #[arg(long, default_value_t = false)]
        global: bool,
        /// Optional DeepSeek Harness profile name to clean in `$DSH_HOME/profiles/<name>/cordis.patch.yml`.
        #[arg(long)]
        dsh_profile: Option<String>,
        /// Optional `$DSH_HOME` directory override when `--dsh-profile` is set (defaults to `$DSH_HOME` or `~/.dsh`).
        #[arg(long)]
        dsh_home: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        dry_run: bool,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Check for updates or self-update the `olem` binary and refresh already-configured hosts.
    #[command(visible_alias = "upgrade")]
    Update {
        /// Target release version (e.g. `v0.1.6` or `latest`).
        #[arg(long, default_value = "latest")]
        version: String,
        /// GitHub repository slug (default: SuperGness/olem).
        #[arg(long, default_value = update::DEFAULT_REPO)]
        repo: String,
        /// Check for updates without downloading or modifying any files.
        #[arg(long, default_value_t = false)]
        check: bool,
        /// Force reinstall even if already on the same or a newer version.
        #[arg(long, default_value_t = false)]
        force: bool,
        /// Update binary only; skip refreshing managed rules in configured hosts.
        #[arg(long, default_value_t = false)]
        no_refresh: bool,
        /// Optional mode override when refreshing configured hosts (defaults to each host's current mode).
        #[arg(long, value_enum)]
        mode: Option<CliMode>,
        /// Explicit target binary path to replace (defaults to current executable).
        #[arg(long)]
        binary: Option<PathBuf>,
        /// Install update from a local `.tar.gz` or `.zip` release archive (offline / CI).
        #[arg(long)]
        from_archive: Option<PathBuf>,
        /// Optional `.sha256` checksum file paired with `--from-archive`.
        #[arg(long)]
        sha256_file: Option<PathBuf>,
        /// Preview the update plan without modifying any files.
        #[arg(long, default_value_t = false)]
        dry_run: bool,
        /// Output machine-readable JSON status report.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Audit locked Cargo dependencies against Olem's SPDX + Cargo '/' license policy.
    AuditLicenses {
        #[arg(long, default_value = ".")]
        workspace_root: PathBuf,
        #[arg(long)]
        write_notices: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Show local Olem telemetry savings and measured/estimated/missing host token & cache analytics.
    Gain {
        #[arg(long, default_value = ".")]
        root: PathBuf,
        #[arg(long)]
        claude_dir: Option<PathBuf>,
        #[arg(long)]
        codex_dir: Option<PathBuf>,
        #[arg(long)]
        agy_dir: Option<PathBuf>,
        #[arg(long)]
        dsh_dir: Option<PathBuf>,
        #[arg(long)]
        pi_dir: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Reclaim disk space from Olem's verification build caches and SQLite WAL/FTS store.
    Gc {
        #[arg(long, default_value = ".")]
        root: PathBuf,
        /// Maximum verify cache size to retain in MiB (defaults to 6144 MiB = 6 GiB).
        #[arg(long)]
        max_cache_mb: Option<u64>,
        /// Evict all cached verify build artifacts and vacuum SQLite database.
        #[arg(long, default_value_t = false)]
        all: bool,
    },
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn needs_malloc_reexec(first_arg: Option<&str>, env_value: Option<&std::ffi::OsStr>) -> bool {
    matches!(first_arg, Some("daemon" | "mcp")) && env_value.is_none()
}

#[cfg(target_os = "macos")]
fn reexec_with_malloc_large_cache_disabled() {
    use std::os::unix::process::CommandExt;
    let first = std::env::args_os().nth(1);
    if !needs_malloc_reexec(
        first.as_deref().and_then(|s| s.to_str()),
        std::env::var_os("MallocLargeCache").as_deref(),
    ) {
        return;
    }
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let _ = std::process::Command::new(exe)
        .args(std::env::args_os().skip(1))
        .env("MallocLargeCache", "0")
        .exec();
}

fn main() -> Result<()> {
    #[cfg(target_os = "macos")]
    reexec_with_malloc_large_cache_disabled();
    // Zero-Clap, zero-Tokio fast path for isolated Code Mode worker, mock DAP adapter & lifecycle hooks
    let raw_args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    if raw_args.get(1).and_then(|s| s.to_str()) == Some("__code-mode-worker") {
        if raw_args.get(2).and_then(|s| s.to_str()) == Some("--warmup") {
            return Ok(());
        }
        return olem_sandbox::run_worker_stdio();
    }
    olem_sandbox::mark_current_exe_as_worker_host();
    if raw_args.get(1).and_then(|s| s.to_str()) == Some("hook") {
        let event = raw_args.get(2).and_then(|s| s.to_str()).unwrap_or("");
        let mut host = "auto";
        let mut root: Option<PathBuf> = None;
        let mut i = 3;
        while i < raw_args.len() {
            match raw_args[i].to_str() {
                Some("--host") if i + 1 < raw_args.len() => {
                    if let Some(h) = raw_args[i + 1].to_str() {
                        host = h;
                    }
                    i += 2;
                }
                Some("--root") if i + 1 < raw_args.len() => {
                    root = Some(PathBuf::from(&raw_args[i + 1]));
                    i += 2;
                }
                _ => {
                    i += 1;
                }
            }
        }
        return run_sync_hook(event, host, root.as_deref());
    }

    let cli = Cli::parse();
    let command = if is_sync_command(&cli.command) {
        let _ = run_sync_command_or_return(cli.command)?;
        return Ok(());
    } else {
        cli.command
    };
    let mut builder = if uses_current_thread_runtime(&command) {
        tokio::runtime::Builder::new_current_thread()
    } else {
        tokio::runtime::Builder::new_multi_thread()
    };
    let rt = builder
        .enable_all()
        .build()
        .context("failed to initialize tokio runtime")?;
    rt.block_on(async_main(command))
}

fn is_sync_command(command: &Commands) -> bool {
    matches!(
        command,
        Commands::Hook { .. }
            | Commands::ExecSlice { .. }
            | Commands::Setup { .. }
            | Commands::Install { .. }
            | Commands::Uninstall { .. }
            | Commands::Update { .. }
            | Commands::AuditLicenses { .. }
    )
}

fn uses_current_thread_runtime(command: &Commands) -> bool {
    matches!(
        command,
        Commands::Status { .. }
            | Commands::Stop { .. }
            | Commands::Doctor { .. }
            | Commands::Setup { .. }
            | Commands::Install { .. }
            | Commands::Uninstall { .. }
            | Commands::Update { .. }
            | Commands::AuditLicenses { .. }
            | Commands::ExecSlice { .. }
    )
}

fn run_sync_command_or_return(command: Commands) -> Result<Option<Commands>> {
    match command {
        Commands::Hook { event, host, root } => {
            run_sync_hook(&event, &host, root.as_deref())?;
            Ok(None)
        }
        Commands::ExecSlice {
            root,
            path,
            line,
            var,
        } => {
            let repo = discover_repo(&root);
            let abs = repo.worktree_root.join(&path);
            let bytes = olem_proto::read_regular_file(&abs)
                .with_context(|| format!("failed to read {}", abs.display()))?;
            let text = DecodedFile::decode_text(&bytes);
            let grammar = GrammarId::from_path(&abs);
            let slice = olem_graph::backward_slice(&path, grammar, &text, line, var.as_deref())?;
            println!("{}", serde_json::to_string_pretty(&slice)?);
            Ok(None)
        }
        Commands::Setup {
            host,
            all,
            yes,
            mode,
            policy,
            binary,
            dsh_profile,
            dsh_home,
            disable_conflicts,
            dry_run,
            json: as_json,
        } => {
            let bin = match binary {
                Some(b) => b,
                None => std::env::current_exe().context("cannot determine current olem binary")?,
            };
            let mut gpaths = GlobalHostPaths::from_env()?;
            if let Some(dh) = dsh_home {
                gpaths.dsh_dir = dh;
            }
            let olem_mode: OlemMode = mode.map(OlemMode::from).unwrap_or_default();
            let host_statuses = detect_host_statuses(&gpaths);

            let map_host_id = |name: &str| match name {
                "agy" => Some(CliHost::Agy),
                "claude" => Some(CliHost::Claude),
                "codex" => Some(CliHost::Codex),
                "dsh" => Some(CliHost::Dsh),
                "pi" => Some(CliHost::Pi),
                _ => None,
            };

            let selected_hosts: Vec<CliHost> = if !host.is_empty() {
                let mut dedup = Vec::with_capacity(host.len());
                for h in host {
                    if !dedup.contains(&h) {
                        dedup.push(h);
                    }
                }
                dedup
            } else if all {
                vec![
                    CliHost::Agy,
                    CliHost::Claude,
                    CliHost::Codex,
                    CliHost::Dsh,
                    CliHost::Pi,
                ]
            } else if !yes && !as_json && setup_ui::is_interactive_setup_terminal() {
                match setup_ui::prompt_host_selection(
                    &host_statuses,
                    env!("CARGO_PKG_VERSION"),
                    olem_mode.as_str(),
                )? {
                    setup_ui::PromptOutcome::Cancelled => return Ok(None),
                    setup_ui::PromptOutcome::Confirmed(ids) => {
                        if ids.is_empty() {
                            if is_ephemeral_exec_path(&bin) || find_olem_in_path().is_none() {
                                let (resolved, act, warnings) =
                                    ensure_permanent_global_binary(&bin, &gpaths, dry_run)?;
                                if act.is_some() {
                                    println!(
                                        "Staged Olem v{} binary at {}",
                                        env!("CARGO_PKG_VERSION"),
                                        resolved.display()
                                    );
                                }
                                for w in warnings {
                                    eprintln!("  [note] {w}");
                                }
                            }
                            if find_olem_in_path().is_some() {
                                println!("Run `olem setup` anytime to configure AI coding hosts.");
                            } else {
                                #[cfg(windows)]
                                {
                                    println!(
                                        "Open a new terminal (CMD / PowerShell), then run `olem setup` anytime to configure AI coding hosts."
                                    );
                                }
                                #[cfg(not(windows))]
                                {
                                    println!(
                                        "Run `olem setup` anytime to configure AI coding hosts."
                                    );
                                }
                            }
                            return Ok(None);
                        }
                        ids.into_iter().filter_map(map_host_id).collect()
                    }
                }
            } else {
                let detected: Vec<CliHost> = host_statuses
                    .iter()
                    .filter(|h| h.detected)
                    .filter_map(|h| map_host_id(h.id))
                    .collect();
                if detected.is_empty() {
                    if as_json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&json!({
                                "version": env!("CARGO_PKG_VERSION"),
                                "scope": "global",
                                "mode": olem_mode,
                                "dry_run": dry_run,
                                "detected_hosts": [],
                                "reports": [],
                                "skipped": true,
                                "message": "No supported AI coding hosts detected. Pass --host agy,claude,codex,dsh,pi or --all to configure explicitly.",
                            }))?
                        );
                    } else {
                        println!(
                            "No supported AI coding tools were detected on this machine (checked: agy, claude, codex, dsh, pi)."
                        );
                        println!(
                            "Run `olem setup` in an interactive terminal to select tools, or pass `--host agy,claude,codex,dsh,pi` / `--all`."
                        );
                    }
                    return Ok(None);
                }
                detected
            };

            let mut reports = Vec::new();
            let mut selected_host_ids: Vec<&'static str> = Vec::new();
            for h in selected_hosts {
                selected_host_ids.push(h.id());
                let (actual_mode, policy) =
                    policy.resolve(h, &gpaths.config_dir(h.id()), mode, &host_statuses)?;
                let rep = install_global(
                    h,
                    &gpaths,
                    &bin,
                    actual_mode,
                    policy,
                    dsh_profile.as_deref(),
                    dry_run,
                )?;
                reports.push(rep);
            }
            let modes_consistent = reports.iter().all(|r| r.mode == reports[0].mode);
            let mode_label = if modes_consistent {
                reports
                    .first()
                    .map_or(olem_mode.as_str(), |r| r.mode.as_str())
            } else {
                "mixed"
            };

            let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
            let detected_hard_conflicts: Vec<_> = scan_host_conflicts(&gpaths, &cwd)
                .into_iter()
                .filter(|c| {
                    c.severity == ConflictSeverity::HardConflict
                        && selected_host_ids.contains(&c.host)
                })
                .collect();
            let conflict_actions = if disable_conflicts {
                disable_hard_conflicts(&detected_hard_conflicts, dry_run)?
            } else if !yes
                && !as_json
                && !detected_hard_conflicts.is_empty()
                && setup_ui::is_interactive_setup_terminal()
            {
                let chosen = setup_ui::prompt_conflict_selection(&detected_hard_conflicts)?;
                disable_hard_conflicts(&chosen, dry_run)?
            } else {
                Vec::new()
            };

            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "version": env!("CARGO_PKG_VERSION"),
                        "scope": "global",
                        "mode": mode_label,
                        "dry_run": dry_run,
                        "reports": reports,
                        "detected_hard_conflicts": detected_hard_conflicts,
                        "conflict_actions": conflict_actions,
                    }))?
                );
            } else {
                println!(
                    "Olem v{} global setup complete (mode={}, dry_run={}):",
                    env!("CARGO_PKG_VERSION"),
                    mode_label,
                    dry_run
                );
                let mut printed_warnings = std::collections::HashSet::new();
                for rep in &reports {
                    println!("  [OK] {} ({} file action(s))", rep.host, rep.actions.len());
                    for act in &rep.actions {
                        println!("       - {}", act.path.display());
                    }
                    for w in &rep.warnings {
                        if printed_warnings.insert(w.clone()) {
                            eprintln!("  [note] {w}");
                        }
                    }
                }
                if !conflict_actions.is_empty() {
                    println!(
                        "\nDisabled overlapping hard-conflict entries (backups saved as .olem.bak):"
                    );
                    for act in &conflict_actions {
                        println!(
                            "  [OK] {}/{}: {} ({})",
                            act.host,
                            act.plugin_id,
                            act.action,
                            act.config_path.display()
                        );
                    }
                } else if !detected_hard_conflicts.is_empty() {
                    let tokens: usize = detected_hard_conflicts
                        .iter()
                        .map(|c| c.estimated_turn1_tokens)
                        .sum();
                    println!(
                        "\n[note] Detected {} overlapping hard-conflict plugin/rule entry(ies) (~{tokens} Turn-1 tokens). Run `olem doctor` to inspect or `olem setup --disable-conflicts` to back up and disable them.",
                        detected_hard_conflicts.len()
                    );
                }
                if find_olem_in_path().is_some() {
                    println!(
                        "\nRun `olem doctor` anytime to verify host connections and daemon health."
                    );
                } else {
                    #[cfg(windows)]
                    {
                        if olem_host::is_dir_in_windows_user_path(&gpaths.bin_install_dir) {
                            println!(
                                "\nOpen a new terminal (CMD / PowerShell), then run `olem doctor` anytime to verify host connections and daemon health."
                            );
                        } else {
                            println!(
                                "\nAfter adding '{}' to your Windows User PATH and opening a new terminal, run `olem doctor` anytime to verify host connections and daemon health.",
                                gpaths.bin_install_dir.display()
                            );
                        }
                    }
                    #[cfg(not(windows))]
                    {
                        println!(
                            "\nAfter adding '{}' to your shell PATH, run `olem doctor` anytime to verify host connections and daemon health.",
                            gpaths.bin_install_dir.display()
                        );
                    }
                }
            }
            Ok(None)
        }
        Commands::Install {
            host,
            target_dir,
            global,
            repo_root,
            binary,
            mode,
            policy,
            dsh_profile,
            dsh_home,
            dry_run,
        } => {
            let bin = match binary {
                Some(b) => b,
                None => std::env::current_exe().context("cannot determine current olem binary")?,
            };
            if global {
                let mut gpaths = GlobalHostPaths::from_env()?;
                if let Some(dh) = dsh_home {
                    gpaths.dsh_dir = dh;
                }
                let (mode, policy) = policy.resolve(
                    host,
                    &gpaths.config_dir(host.id()),
                    mode,
                    &detect_host_statuses(&gpaths),
                )?;
                let report = install_global(
                    host,
                    &gpaths,
                    &bin,
                    mode,
                    policy,
                    dsh_profile.as_deref(),
                    dry_run,
                )?;
                for warn in &report.warnings {
                    eprintln!("[olem install warning] {warn}");
                }
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                let resolved_target = target_dir.unwrap_or_else(|| PathBuf::from("."));
                let repo = repo_root.unwrap_or_else(|| resolved_target.clone());
                let (mode, policy) = policy.resolve(
                    host,
                    &installer::workspace_config_dir(&resolved_target, host.id()),
                    mode,
                    &detect_workspace_host_statuses(&resolved_target),
                )?;
                let opts = InstallOptions {
                    target_dir: resolved_target,
                    olem_binary: bin,
                    repo_root: repo,
                    mode,
                    policy,
                    dry_run,
                };
                let repo_for_warm = opts.repo_root.clone();
                let report = match host {
                    CliHost::Claude => install_claude(&opts)?,
                    CliHost::Codex => install_codex(&opts)?,
                    CliHost::Agy => install_agy(&opts)?,
                    CliHost::Dsh => match dsh_profile.as_deref() {
                        Some(profile) => install_dsh_with_profile(
                            &opts,
                            &resolve_dsh_home_path(dsh_home)?,
                            profile,
                        )?,
                        None => install_dsh(&opts)?,
                    },
                    CliHost::Pi => install_pi(&opts)?,
                };
                if !dry_run {
                    let repo_id = discover_repo_fast(&repo_for_warm);
                    if repo_id.is_git_repo {
                        ensure_git_info_excludes(&repo_id.git_dir);
                        let _ = read_or_build_l0_with_async_prewarm(&repo_for_warm);
                    }
                }
                for warn in &report.warnings {
                    eprintln!("[olem install warning] {warn}");
                }
                println!("{}", serde_json::to_string_pretty(&report)?);
            }
            Ok(None)
        }
        Commands::Uninstall {
            host,
            all,
            yes,
            target_dir,
            global,
            dsh_profile,
            dsh_home,
            dry_run,
            json: as_json,
        } => {
            let is_global = global || target_dir.is_none();
            let map_host_id = |name: &str| match name {
                "agy" => Some(CliHost::Agy),
                "claude" => Some(CliHost::Claude),
                "codex" => Some(CliHost::Codex),
                "dsh" => Some(CliHost::Dsh),
                "pi" => Some(CliHost::Pi),
                _ => None,
            };

            let (gpaths_opt, ws_opt, host_statuses, scope_label) = if is_global {
                let mut gpaths = GlobalHostPaths::from_env()?;
                if let Some(dh) = dsh_home.clone() {
                    gpaths.dsh_dir = dh;
                }
                let statuses = detect_host_statuses(&gpaths);
                (Some(gpaths), None, statuses, "scope=global")
            } else {
                let ws = target_dir.unwrap_or_else(|| PathBuf::from("."));
                let statuses = detect_workspace_host_statuses(&ws);
                (None, Some(ws), statuses, "scope=workspace")
            };

            let selected_hosts: Vec<CliHost> = if !host.is_empty() {
                let mut dedup = Vec::with_capacity(host.len());
                for h in host {
                    if !dedup.contains(&h) {
                        dedup.push(h);
                    }
                }
                dedup
            } else if all {
                vec![
                    CliHost::Agy,
                    CliHost::Claude,
                    CliHost::Codex,
                    CliHost::Dsh,
                    CliHost::Pi,
                ]
            } else if !yes && !as_json && setup_ui::is_interactive_setup_terminal() {
                match setup_ui::prompt_uninstall_selection(
                    &host_statuses,
                    env!("CARGO_PKG_VERSION"),
                    scope_label,
                )? {
                    setup_ui::PromptOutcome::Cancelled => return Ok(None),
                    setup_ui::PromptOutcome::Confirmed(ids) => {
                        if ids.is_empty() {
                            return Ok(None);
                        }
                        ids.into_iter().filter_map(map_host_id).collect()
                    }
                }
            } else {
                let configured: Vec<CliHost> = host_statuses
                    .iter()
                    .filter(|h| h.configured)
                    .filter_map(|h| map_host_id(h.id))
                    .collect();
                if configured.is_empty() {
                    if as_json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&json!({
                                "version": env!("CARGO_PKG_VERSION"),
                                "scope": if is_global { "global" } else { "workspace" },
                                "dry_run": dry_run,
                                "reports": [],
                                "skipped": true,
                                "message": "No hosts have Olem configured.",
                            }))?
                        );
                    } else {
                        println!(
                            "No hosts have Olem configured ({}). Nothing to uninstall.",
                            if is_global { "global" } else { "workspace" }
                        );
                    }
                    return Ok(None);
                }
                configured
            };

            let mut reports = Vec::new();
            if let Some(ref gpaths) = gpaths_opt {
                for h in selected_hosts {
                    let rep = match h {
                        CliHost::Claude => uninstall_claude_global(gpaths, dry_run)?,
                        CliHost::Codex => uninstall_codex_global(gpaths, dry_run)?,
                        CliHost::Agy => uninstall_agy_global(gpaths, dry_run)?,
                        CliHost::Dsh => {
                            uninstall_dsh_global(gpaths, dsh_profile.as_deref(), dry_run)?
                        }
                        CliHost::Pi => uninstall_pi_global(gpaths, dry_run)?,
                    };
                    reports.push(rep);
                }
            } else if let Some(ref resolved_target) = ws_opt {
                for h in selected_hosts {
                    let rep = match h {
                        CliHost::Claude => uninstall_claude(resolved_target, dry_run)?,
                        CliHost::Codex => uninstall_codex(resolved_target, dry_run)?,
                        CliHost::Agy => uninstall_agy(resolved_target, dry_run)?,
                        CliHost::Dsh => {
                            let mut rep = uninstall_dsh(resolved_target, dry_run)?;
                            if let Some(ref prof) = dsh_profile {
                                let resolved_home = resolve_dsh_home_path(dsh_home.clone())?;
                                if let Some(act) =
                                    uninstall_dsh_profile(&resolved_home, prof, dry_run)?
                                {
                                    rep.actions.push(act);
                                }
                            }
                            rep
                        }
                        CliHost::Pi => uninstall_pi(resolved_target, dry_run)?,
                    };
                    reports.push(rep);
                }
            }

            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "version": env!("CARGO_PKG_VERSION"),
                        "scope": if is_global { "global" } else { "workspace" },
                        "dry_run": dry_run,
                        "reports": reports,
                    }))?
                );
            } else {
                println!(
                    "Olem v{} {} uninstall complete (dry_run={}):",
                    env!("CARGO_PKG_VERSION"),
                    if is_global { "global" } else { "workspace" },
                    dry_run
                );
                for rep in &reports {
                    if rep.actions.is_empty() {
                        println!("  [--] {} (no Olem entries found)", rep.host);
                    } else {
                        println!(
                            "  [OK] {} ({} cleanup action(s))",
                            rep.host,
                            rep.actions.len()
                        );
                        for act in &rep.actions {
                            println!("       - {} ({})", act.path.display(), act.action);
                        }
                    }
                }
                if is_global {
                    println!(
                        "\nUser configurations in each host were preserved. To also remove the `olem` binary & cache, run `uninstall.sh` / `uninstall.ps1`."
                    );
                }
            }
            Ok(None)
        }
        Commands::Update {
            version,
            repo,
            check,
            force,
            no_refresh,
            mode,
            binary,
            from_archive,
            sha256_file,
            dry_run,
            json: as_json,
        } => {
            let opts = update::UpdateOptions {
                repo,
                version,
                binary,
                from_archive,
                sha256_file,
                check_only: check,
                force,
                no_refresh,
                mode_override: mode.map(|m| OlemMode::from(m).as_str().to_string()),
                dry_run,
                json: as_json,
            };
            let report = update::run_update(&opts)?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print!("{}", update::render_update_terminal(&report));
            }
            if report.status == "managed_externally" && !check && !as_json {
                std::process::exit(1);
            }
            Ok(None)
        }
        Commands::AuditLicenses {
            workspace_root,
            write_notices,
            json,
        } => {
            run_license_audit(&workspace_root, write_notices.as_deref(), json)?;
            Ok(None)
        }
        other => Ok(Some(other)),
    }
}

const EXEC_STREAM_HEAD_BYTES: usize = 128 * 1024;
const EXEC_STREAM_TAIL_BYTES: usize = 896 * 1024;
const MAX_EXEC_TEE_BYTES: usize = 16 * 1024 * 1024;
const EXEC_TEE_TRUNC_NOTICE: &[u8] = b"\n[olem exec: raw failure tee truncated at 16 MiB limit]\n";
const EXEC_READ_BYTES: usize = 16 * 1024;
const EXEC_PARTIAL_LINE_BYTES: usize = 64 * 1024;
static NEXT_EXEC_TEE_TMP: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

struct ExecTee {
    path: std::path::PathBuf,
    raw: Vec<u8>,
    max_bytes: usize,
    truncated: bool,
    dirty: bool,
    last_flushed_len: usize,
}

impl ExecTee {
    fn open(path: &Path, max_bytes: usize) -> Option<Self> {
        std::fs::create_dir_all(path.parent()?).ok()?;
        let mut options = std::fs::OpenOptions::new();
        options.create(true).write(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options.open(path).ok()?;
        Some(Self {
            path: path.to_path_buf(),
            raw: Vec::new(),
            max_bytes,
            truncated: false,
            dirty: false,
            last_flushed_len: 0,
        })
    }

    fn write_bytes(&mut self, bytes: &[u8]) {
        if bytes.is_empty() || self.truncated || self.raw.len() >= self.max_bytes {
            return;
        }
        let notice = if self.max_bytes >= EXEC_TEE_TRUNC_NOTICE.len() {
            EXEC_TEE_TRUNC_NOTICE
        } else {
            &[]
        };
        let data_cap = self.max_bytes.saturating_sub(notice.len());
        if self.raw.len().saturating_add(bytes.len()) <= data_cap {
            self.raw.extend_from_slice(bytes);
            self.dirty = true;
            return;
        }
        let avail = data_cap.saturating_sub(self.raw.len());
        if avail > 0 {
            self.raw.extend_from_slice(&bytes[..avail]);
            self.dirty = true;
        }
        if !notice.is_empty() {
            self.raw.extend_from_slice(notice);
            self.dirty = true;
        }
        self.truncated = true;
    }

    fn flush_if_due(&mut self) {
        const LARGE_TEE_BYTES: usize = 512 * 1024;
        const LARGE_TEE_FLUSH_STEP: usize = 512 * 1024;
        if self.raw.len() >= LARGE_TEE_BYTES
            && self.raw.len().saturating_sub(self.last_flushed_len) < LARGE_TEE_FLUSH_STEP
            && !self.truncated
        {
            return;
        }
        self.flush();
    }

    fn flush(&mut self) {
        if !std::mem::take(&mut self.dirty) {
            return;
        }
        // Keep the on-disk tee sanitized even while the child process is still running.
        // Raw bytes remain in memory only, so a crash or an external reader cannot recover
        // credentials from `.git/olem/tee/last-fail.log`.
        let raw = String::from_utf8_lossy(&self.raw);
        let normalized = olem_firewall::normalize_ansi_and_cr(&raw);
        let (safe, _) = olem_firewall::redact_secrets_keep_lines(&normalized);
        use std::io::Write as _;
        let Some(parent) = self.path.parent() else {
            return;
        };
        let name = self
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("last-fail.log");
        let nonce = NEXT_EXEC_TEE_TMP.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let temp_path = parent.join(format!(".{name}.tmp-{}-{nonce}", std::process::id()));
        let mut options = std::fs::OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let write_ok = options
            .open(&temp_path)
            .and_then(|mut file| {
                file.write_all(safe.as_bytes())?;
                file.flush()
            })
            .is_ok();
        let committed = if write_ok {
            if olem_proto::rename_with_windows_retry(&temp_path, &self.path).is_err() {
                let _ = olem_proto::remove_file_with_windows_retry(&temp_path);
                false
            } else {
                true
            }
        } else {
            let _ = olem_proto::remove_file_with_windows_retry(&temp_path);
            false
        };
        if committed {
            self.last_flushed_len = self.raw.len();
        } else {
            self.dirty = true;
        }
    }
}

/// Tracks multi-line secret redaction state across evicted middle lines of an exec stream so
/// secrets split across the head/tail truncation boundary are still redacted without leaking
/// synthetic context lines (`Bearer`, `password: |`, `@@ -1 +1 @@`, PEM headers) into output.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct LogTailContext {
    diff_mode: bool,
    in_pem: bool,
    yaml_block: Option<(usize, bool)>,
    trailing_bearer: bool,
}

impl LogTailContext {
    fn is_empty(&self) -> bool {
        !self.diff_mode && !self.in_pem && self.yaml_block.is_none() && !self.trailing_bearer
    }

    fn observe_evicted_line(&mut self, raw_line: &str) {
        let full_body = raw_line.trim_end_matches(['\r', '\n']);
        if full_body.starts_with("@@ -")
            && full_body[4..].contains(" +")
            && full_body.contains(" @@")
        {
            self.diff_mode = true;
        }

        // Track PEM private key blocks.
        if full_body.contains("-----BEGIN") && full_body.contains("PRIVATE KEY-----") {
            self.in_pem = !full_body.contains("-----END");
            self.yaml_block = None;
            self.trailing_bearer = false;
            return;
        }
        if self.in_pem {
            let trimmed = full_body.trim();
            if trimmed.contains("-----END") || !is_pem_continuation_line(trimmed) {
                self.in_pem = false;
            }
        }

        // Track trailing `Bearer` header whose token may appear on the next non-blank line.
        let trimmed_end = full_body.trim_end_matches([' ', '\t']);
        if trimmed_end.is_empty() {
            // Preserve `trailing_bearer` across blank lines because `Bearer\s+` matches newlines.
        } else {
            self.trailing_bearer = ends_with_bearer_word(trimmed_end);
        }

        // Track multi-line YAML secret block state matching `olem-firewall`'s `YamlBlock`.
        let body = if self.diff_mode && full_body.starts_with(['+', '-', ' ']) {
            &full_body[1..]
        } else {
            full_body
        };
        let trimmed = body.trim_start();
        if let Some((key_indent, has_indicator)) = self.yaml_block {
            if trimmed.is_empty() && has_indicator {
                return;
            }
            let indent = body[..body.len() - trimmed.len()].chars().count();
            let is_item = trimmed == "-" || trimmed.starts_with("- ");
            let payload = if is_item {
                trimmed[1..].trim_start()
            } else {
                trimmed
            };
            let in_block =
                indent > key_indent || (!has_indicator && is_item && indent >= key_indent);
            if !trimmed.is_empty()
                && in_block
                && (has_indicator
                    || !(payload.contains(": ") || payload.ends_with([':', ',', ';', '(', '{'])))
            {
                return;
            }
            self.yaml_block = None;
        }
        if let Some((indent, has_indicator)) = parse_yaml_secret_key_line(body) {
            self.yaml_block = Some((indent, has_indicator));
        }
    }
}

fn is_pem_continuation_line(trimmed: &str) -> bool {
    if trimmed.is_empty() {
        return true;
    }
    if trimmed.starts_with("Proc-Type:") || trimmed.starts_with("DEK-Info:") {
        return true;
    }
    trimmed.len() >= 2
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
}

fn ends_with_bearer_word(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() < 6 {
        return false;
    }
    let start = bytes.len() - 6;
    if !bytes[start..].eq_ignore_ascii_case(b"bearer") {
        return false;
    }
    start == 0 || !(bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_')
}

fn parse_yaml_secret_key_line(body: &str) -> Option<(usize, bool)> {
    let trimmed = body.trim_start_matches([' ', '\t']);
    let indent = body[..body.len() - trimmed.len()].chars().count();
    let rest = if let Some(after_dash) = trimmed.strip_prefix('-') {
        let after_ws = after_dash.trim_start_matches([' ', '\t']);
        if after_ws.len() == after_dash.len() {
            trimmed
        } else {
            after_ws
        }
    } else {
        trimmed
    };
    let colon = rest.find(':')?;
    let raw_key = rest[..colon].trim_matches(['"', '\'']);
    if raw_key.is_empty()
        || !raw_key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        return None;
    }
    let after_colon = rest[colon + 1..].trim_start_matches([' ', '\t']);
    let before_comment = match after_colon.find('#') {
        Some(idx) => after_colon[..idx].trim_end_matches([' ', '\t']),
        None => after_colon.trim_end_matches([' ', '\t']),
    };
    let has_indicator = if before_comment.is_empty() {
        false
    } else if before_comment.starts_with(['|', '>'])
        && before_comment[1..]
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'+' | b'-'))
    {
        true
    } else {
        return None;
    };
    if is_yaml_secret_key_candidate(raw_key) {
        Some((indent, has_indicator))
    } else {
        None
    }
}

fn is_yaml_secret_key_candidate(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    const SECRET_SUBSTRINGS: &[&str] = &[
        "api_key",
        "api-key",
        "apikey",
        "secret",
        "access_key",
        "access-key",
        "accesskey",
        "token",
        "password",
        "passwd",
        "pwd",
        "salt",
        "database_url",
        "connection_string",
        "connection-string",
        "conn_str",
        "conn-str",
        "private_key",
        "private-key",
        "passphrase",
        "credential",
    ];
    SECRET_SUBSTRINGS.iter().any(|w| lower.contains(w))
}

fn strip_first_line(s: &str) -> Option<&str> {
    s.find('\n').map(|idx| &s[idx + 1..])
}

/// Redacts a truncated stream tail using synthetic `LogTailContext` lines, then strips every
/// synthetic prefix line so `Bearer`, `password: |`, `@@ -1 +1 @@`, or PEM headers never leak.
fn redact_tail_with_context(ctx: &LogTailContext, tail: &str) -> String {
    if tail.is_empty() {
        return String::new();
    }
    if ctx.is_empty() {
        return olem_firewall::redact_secrets(tail).0;
    }

    let has_diff = ctx.diff_mode;
    let yaml = if ctx.in_pem { None } else { ctx.yaml_block };
    let has_pem = ctx.in_pem;
    let has_bearer = ctx.trailing_bearer;

    let mut prefix = String::new();
    if has_diff {
        prefix.push_str("@@ -1 +1 @@\n");
    }
    if let Some((indent, has_indicator)) = yaml {
        if has_diff {
            prefix.push(' ');
        }
        for _ in 0..indent {
            prefix.push(' ');
        }
        prefix.push_str("password:");
        if has_indicator {
            prefix.push_str(" |");
        }
        prefix.push('\n');
    }
    if has_pem {
        prefix.push_str("-----BEGIN PRIVATE KEY-----\n");
    }
    if has_bearer {
        prefix.push_str("Bearer\n");
    }

    let mut combined = String::with_capacity(prefix.len() + tail.len());
    combined.push_str(&prefix);
    combined.push_str(tail);

    let (redacted, _) = olem_firewall::redact_secrets_keep_lines(&combined);
    let mut rest: &str = &redacted;
    if has_diff && let Some(after) = strip_first_line(rest) {
        rest = after;
    }
    if yaml.is_some()
        && let Some(after) = strip_first_line(rest)
    {
        rest = after;
    }
    if has_pem {
        if let Some(after) = strip_first_line(rest) {
            rest = after;
        }
        let orig_first_nonempty = tail
            .split('\n')
            .next()
            .is_some_and(|l| !l.trim().is_empty());
        let rest_first_empty = rest.split('\n').next().is_some_and(|l| l.is_empty());
        if orig_first_nonempty && rest_first_empty {
            let mut fixed =
                String::with_capacity(olem_firewall::REDACTED_MARKER.len() + rest.len());
            fixed.push_str(olem_firewall::REDACTED_MARKER);
            fixed.push_str(rest);
            if has_bearer {
                if let Some(after) = fixed.strip_prefix("Bearer\n") {
                    return after.to_string();
                }
                if fixed == "Bearer" {
                    return String::new();
                }
            }
            return fixed;
        }
    }
    if has_bearer {
        if let Some(after) = rest.strip_prefix("Bearer\n") {
            rest = after;
        } else if rest == "Bearer" {
            rest = "";
        }
    }
    rest.to_string()
}

struct StreamCapture {
    head_cap: usize,
    tail_cap: usize,
    head: Vec<(u64, Vec<u8>)>,
    head_bytes: usize,
    head_full: bool,
    tail: std::collections::VecDeque<(u64, Vec<u8>)>,
    tail_bytes: usize,
    dropped_bytes: usize,
    dropped_lines: usize,
    tail_ctx: LogTailContext,
}

impl StreamCapture {
    fn new(head_cap: usize, tail_cap: usize) -> Self {
        Self {
            head_cap,
            tail_cap,
            head: Vec::new(),
            head_bytes: 0,
            head_full: head_cap == 0,
            tail: std::collections::VecDeque::new(),
            tail_bytes: 0,
            dropped_bytes: 0,
            dropped_lines: 0,
            tail_ctx: LogTailContext::default(),
        }
    }

    fn push_line(&mut self, seq: u64, mut line: Vec<u8>) {
        if line.is_empty() {
            return;
        }
        if !self.head_full {
            if self.head_bytes + line.len() <= self.head_cap {
                self.tail_ctx
                    .observe_evicted_line(&String::from_utf8_lossy(&line));
                self.head_bytes += line.len();
                self.head.push((seq, line));
                return;
            }
            if self.head.is_empty() && self.head_cap > 0 {
                let tail_part = line.split_off(self.head_cap);
                self.tail_ctx
                    .observe_evicted_line(&String::from_utf8_lossy(&line));
                self.head_bytes = line.len();
                self.head.push((seq, line));
                self.head_full = true;
                self.push_tail(seq, tail_part);
                return;
            }
            self.head_full = true;
        }
        self.push_tail(seq, line);
    }

    fn push_tail(&mut self, seq: u64, line: Vec<u8>) {
        if self.tail_cap == 0 {
            self.dropped_bytes += line.len();
            self.dropped_lines += 1;
            self.tail_ctx
                .observe_evicted_line(&String::from_utf8_lossy(&line));
            return;
        }
        if line.len() > self.tail_cap {
            while let Some((_, old)) = self.tail.pop_front() {
                self.tail_bytes -= old.len();
                self.dropped_bytes += old.len();
                self.dropped_lines += 1;
                self.tail_ctx
                    .observe_evicted_line(&String::from_utf8_lossy(&old));
            }
            let drop_n = line.len() - self.tail_cap;
            self.dropped_bytes += drop_n;
            self.dropped_lines += 1;
            self.tail_ctx
                .observe_evicted_line(&String::from_utf8_lossy(&line[..drop_n]));
            let kept = line[drop_n..].to_vec();
            self.tail_bytes = kept.len();
            self.tail.push_back((seq, kept));
            return;
        }
        while self.tail_bytes + line.len() > self.tail_cap {
            let Some((_, old)) = self.tail.pop_front() else {
                break;
            };
            self.tail_bytes -= old.len();
            self.dropped_bytes += old.len();
            self.dropped_lines += 1;
            self.tail_ctx
                .observe_evicted_line(&String::from_utf8_lossy(&old));
        }
        self.tail_bytes += line.len();
        self.tail.push_back((seq, line));
    }

    fn is_empty(&self) -> bool {
        self.head.is_empty() && self.tail.is_empty()
    }

    fn render_stream(&self, label: &str) -> String {
        let mut head_raw = Vec::with_capacity(self.head_bytes);
        for (_, chunk) in &self.head {
            head_raw.extend_from_slice(chunk);
        }
        let mut out = String::from_utf8_lossy(&head_raw).into_owned();
        if self.dropped_bytes > 0 {
            if !out.is_empty() && !out.ends_with('\n') {
                out.push('\n');
            }
            out.push_str(&format!(
                "[olem exec: omitted {} bytes ({} lines) from {} middle; kept head + tail]\n",
                self.dropped_bytes, self.dropped_lines, label
            ));
            let mut tail_raw = Vec::with_capacity(self.tail_bytes);
            for (_, chunk) in &self.tail {
                tail_raw.extend_from_slice(chunk);
            }
            let tail_str = String::from_utf8_lossy(&tail_raw);
            out.push_str(&redact_tail_with_context(&self.tail_ctx, &tail_str));
        } else if !self.tail.is_empty() {
            let mut tail_raw = Vec::with_capacity(self.tail_bytes);
            for (_, chunk) in &self.tail {
                tail_raw.extend_from_slice(chunk);
            }
            out.push_str(&String::from_utf8_lossy(&tail_raw));
        }
        out
    }
}

// Only whole lines leave `partial`, so chunked stdout and stderr interleave by line, never mid-line.
struct ExecSink {
    partial: [Vec<u8>; 2],
    streams: [StreamCapture; 2],
    notices: Vec<u8>,
    next_seq: u64,
    tee: Option<ExecTee>,
}

impl ExecSink {
    fn new(tee_path: &Path) -> Self {
        Self::new_with_limits(
            tee_path,
            EXEC_STREAM_HEAD_BYTES,
            EXEC_STREAM_TAIL_BYTES,
            MAX_EXEC_TEE_BYTES,
        )
    }

    fn new_with_limits(
        tee_path: &Path,
        head_cap: usize,
        tail_cap: usize,
        max_tee_bytes: usize,
    ) -> Self {
        Self {
            partial: [Vec::new(), Vec::new()],
            streams: [
                StreamCapture::new(head_cap, tail_cap),
                StreamCapture::new(head_cap, tail_cap),
            ],
            notices: Vec::new(),
            next_seq: 0,
            tee: ExecTee::open(tee_path, max_tee_bytes),
        }
    }

    fn push(&mut self, stream: usize, bytes: &[u8]) {
        let complete = bytes.iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1);
        if complete == 0 && self.partial[stream].len() + bytes.len() <= EXEC_PARTIAL_LINE_BYTES {
            self.partial[stream].extend_from_slice(bytes);
            return;
        }
        let end = if complete > 0 { complete } else { bytes.len() };
        let head = std::mem::take(&mut self.partial[stream]);
        self.emit(stream, &head, &bytes[..end]);
        let mut rest = head;
        rest.clear();
        rest.extend_from_slice(&bytes[end..]);
        self.partial[stream] = rest;
    }

    fn end_stream(&mut self, stream: usize) {
        let head = std::mem::take(&mut self.partial[stream]);
        if !head.is_empty() {
            self.emit(stream, &head, b"\n");
        }
    }

    // `head` plus `body` is one run of lines; tee writes up to `max_tee_bytes` while each stream
    // independently retains a 128 KiB head window + 896 KiB tail ring buffer (1 MiB/stream cap).
    fn emit(&mut self, stream: usize, head: &[u8], body: &[u8]) {
        if let Some(tee) = &mut self.tee {
            tee.write_bytes(head);
            tee.write_bytes(body);
        }
        let mut head = head;
        let mut rest = body;
        while !head.is_empty() || !rest.is_empty() {
            let line_end = rest
                .iter()
                .position(|&b| b == b'\n')
                .map_or(rest.len(), |i| i + 1);
            let mut line = Vec::with_capacity(head.len() + line_end);
            line.extend_from_slice(std::mem::take(&mut head));
            line.extend_from_slice(&rest[..line_end]);
            rest = &rest[line_end..];
            let seq = self.next_seq;
            self.next_seq += 1;
            self.streams[stream].push_line(seq, line);
        }
    }

    fn push_notice(&mut self, notice: &str) {
        self.notices.extend_from_slice(notice.as_bytes());
        if let Some(tee) = &mut self.tee {
            tee.write_bytes(notice.as_bytes());
        }
        self.flush_tee();
    }

    fn flush_tee(&mut self) {
        if let Some(tee) = &mut self.tee {
            tee.flush();
        }
    }

    fn flush_tee_if_due(&mut self) {
        if let Some(tee) = &mut self.tee {
            tee.flush_if_due();
        }
    }

    fn finish(mut self) -> (String, bool) {
        self.end_stream(0);
        self.end_stream(1);
        self.flush_tee();

        let tee_written = self.tee.is_some();
        let any_dropped = self.streams.iter().any(|s| s.dropped_bytes > 0);
        let mut combined = if !any_dropped {
            let mut merged: Vec<(u64, &[u8])> = Vec::with_capacity(
                self.streams[0].head.len()
                    + self.streams[0].tail.len()
                    + self.streams[1].head.len()
                    + self.streams[1].tail.len(),
            );
            for s in &self.streams {
                for (seq, bytes) in &s.head {
                    merged.push((*seq, bytes.as_slice()));
                }
                for (seq, bytes) in &s.tail {
                    merged.push((*seq, bytes.as_slice()));
                }
            }
            merged.sort_by_key(|(seq, _)| *seq);
            let total_len: usize = merged.iter().map(|(_, b)| b.len()).sum();
            let mut raw = Vec::with_capacity(total_len + self.notices.len());
            for (_, bytes) in merged {
                raw.extend_from_slice(bytes);
            }
            raw.extend_from_slice(&self.notices);
            String::from_utf8_lossy(&raw).into_owned()
        } else {
            let mut out = String::new();
            for (label, stream) in [("stdout", &self.streams[0]), ("stderr", &self.streams[1])] {
                if stream.is_empty() {
                    continue;
                }
                if !out.is_empty() && !out.ends_with('\n') {
                    out.push('\n');
                }
                out.push_str(&stream.render_stream(label));
            }
            if !self.notices.is_empty() {
                out.push_str(&String::from_utf8_lossy(&self.notices));
            }
            out
        };

        // Ensure notices are always attached even if both streams were empty.
        if combined.is_empty() && !self.notices.is_empty() {
            combined = String::from_utf8_lossy(&self.notices).into_owned();
        }
        (combined, tee_written)
    }
}

async fn capture_exec_pipes(
    mut stdout: impl tokio::io::AsyncRead + Unpin,
    mut stderr: impl tokio::io::AsyncRead + Unpin,
    stream_live: bool,
    mut sink: ExecSink,
) -> ExecSink {
    use std::io::Write as _;
    use tokio::io::AsyncReadExt;
    let mut out_buf = vec![0u8; EXEC_READ_BYTES];
    let mut err_buf = vec![0u8; EXEC_READ_BYTES];
    let mut out_open = true;
    let mut err_open = true;
    let mut tee_tick = tokio::time::interval(std::time::Duration::from_millis(100));
    tee_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    while out_open || err_open {
        tokio::select! {
            result = stdout.read(&mut out_buf), if out_open => {
                match result {
                    Ok(0) | Err(_) => {
                        out_open = false;
                        sink.end_stream(0);
                    }
                    Ok(n) => {
                        if stream_live {
                            let mut out = std::io::stdout().lock();
                            let _ = out.write_all(&out_buf[..n]);
                            let _ = out.flush();
                        }
                        sink.push(0, &out_buf[..n]);
                    }
                }
            }
            result = stderr.read(&mut err_buf), if err_open => {
                match result {
                    Ok(0) | Err(_) => {
                        err_open = false;
                        sink.end_stream(1);
                    }
                    Ok(n) => {
                        if stream_live {
                            let mut err = std::io::stderr().lock();
                            let _ = err.write_all(&err_buf[..n]);
                            let _ = err.flush();
                        }
                        sink.push(1, &err_buf[..n]);
                    }
                }
            }
            _ = tee_tick.tick() => sink.flush_tee_if_due(),
        }
    }
    sink.flush_tee();
    sink
}

async fn async_main(command: Commands) -> Result<()> {
    match command {
        Commands::Daemon { root, socket } => {
            // Resolve writable state directory and acquire exclusive LeaderLock BEFORE opening
            // SQLite or rotating logs so concurrent cold-start daemon spawns never race WAL
            // migrations, clobber logs, or fail on read-only cache roots before temp fallback.
            let mut repo = discover_repo_fast(&root);
            repo.ensure_olem_data_dir_in_place()?;
            let Some(leader_lock) = olem_proto::LeaderLock::try_acquire(repo.lock_path())? else {
                return Ok(());
            };
            let engine = OlemEngine::open_for_repo(repo)?;
            let sock = socket.unwrap_or_else(|| engine.repo.default_ipc_endpoint());
            let server = DaemonServer::new(engine, sock);
            server.serve_with_leader_lock(leader_lock).await?;
        }
        Commands::Mcp {
            root,
            global,
            direct,
            mode,
            host,
        } => {
            let exe = std::env::current_exe().ok();
            if global {
                let (default_dir, explicit_default_root) = match root {
                    Some(explicit_root) => (explicit_root, true),
                    None => (
                        std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
                        false,
                    ),
                };
                run_stdio_mcp_global_with_options(
                    &default_dir,
                    explicit_default_root,
                    direct,
                    exe.as_deref(),
                    mode.into(),
                    host.into(),
                )
                .await?;
            } else {
                let root = root.unwrap_or_else(|| PathBuf::from("."));
                run_stdio_mcp_with_options(&root, direct, exe.as_deref(), mode.into(), host.into())
                    .await?;
            }
        }
        Commands::Status {
            root,
            socket,
            op,
            diagnose,
        } => {
            let repo = discover_repo(&root);
            let sock = socket.unwrap_or_else(|| repo.socket_path());
            if diagnose {
                let lock_probe = olem_proto::TxLock::is_held(repo.tx_lock_path());
                let flight_log_path = repo.olem_data_dir().join("daemon.jsonl");
                let log = std::fs::read_to_string(&flight_log_path);
                let mut log_tail = Vec::new();
                if let Ok(raw) = &log {
                    log_tail.extend(raw.lines().rev().take(15));
                    log_tail.reverse();
                }
                let daemon_log_path = repo.daemon_log_path();
                let daemon_log = std::fs::read_to_string(&daemon_log_path);
                let mut daemon_log_tail = Vec::new();
                if let Ok(raw) = &daemon_log {
                    daemon_log_tail.extend(raw.lines().rev().take(15));
                    daemon_log_tail.reverse();
                }
                let live_status = DaemonClient::send(&sock, &DaemonRequest::Status).await;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "repo_id": repo.repo_id,
                        "worktree_root": repo.worktree_root,
                        "socket_path": sock,
                        "daemon_online": live_status.is_ok(),
                        "daemon_error": live_status.as_ref().err().map(|e| format!("{e:#}")),
                        "tx_lock_held": lock_probe.as_ref().ok(),
                        "tx_lock_error": lock_probe.as_ref().err().map(ToString::to_string),
                        "status": live_status.as_ref().ok(),
                        "flight_log_path": flight_log_path,
                        "flight_log_error": log.as_ref().err().map(ToString::to_string),
                        "flight_log_tail": log_tail,
                        "daemon_log_path": daemon_log_path,
                        "daemon_log_error": daemon_log.as_ref().err().map(ToString::to_string),
                        "daemon_log_tail": daemon_log_tail,
                    }))?
                );
            } else {
                let resp = match op {
                    Some(op_id) => {
                        let req = DaemonRequest::GetOperation {
                            op_id: op_id.clone(),
                        };
                        match DaemonClient::send(&sock, &req).await {
                            Ok(resp) => resp,
                            Err(_) => {
                                let engine = OlemEngine::open(&root)?;
                                let op_res = engine.get_operation(&op_id).await;
                                engine.shutdown().await;
                                match op_res {
                                    Ok(Some((in_progress, response))) => {
                                        DaemonResponse::Operation {
                                            op_id,
                                            found: true,
                                            in_progress,
                                            response: Some(response),
                                        }
                                    }
                                    Ok(None) => DaemonResponse::Operation {
                                        op_id,
                                        found: false,
                                        in_progress: false,
                                        response: None,
                                    },
                                    Err(err) => DaemonResponse::Error {
                                        message: err.to_string(),
                                    },
                                }
                            }
                        }
                    }
                    None => DaemonClient::send(&sock, &DaemonRequest::Status).await?,
                };
                println!("{}", serde_json::to_string_pretty(&resp)?);
            }
        }
        Commands::Stop { root, socket } => {
            let repo = discover_repo(&root);
            DaemonClient::shutdown_for_repo(&repo, socket.as_deref()).await;
            println!("{{\"stopped\":true}}");
        }
        Commands::Gc {
            root,
            max_cache_mb,
            all,
        } => {
            let repo = discover_repo(&root);
            let max_bytes = max_cache_mb
                .map(|mb| mb.saturating_mul(1024 * 1024))
                .unwrap_or(olem_verify::DEFAULT_VERIFY_CACHE_MAX_BYTES);
            let verify_gc = olem_verify::gc_verify_cache(max_bytes, all)?;
            let store_gc = if repo.db_path().exists() {
                let store = olem_store::StoreHandle::open(repo.db_path())?;
                let stats = store
                    .maintain_retention(olem_store::RetentionPolicy::default(), all)
                    .await?;
                store.shutdown().await;
                Some(stats)
            } else {
                None
            };
            let mut report = json!({ "verify_cache": verify_gc, "store": store_gc });
            match tokio::task::spawn_blocking(move || olem_host::session::gc(&repo)).await? {
                Ok(removed) => report["sessions_removed"] = json!(removed),
                Err(err) => report["sessions_error"] = json!(format!("{err:#}")),
            }
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Commands::Hook { .. }
        | Commands::ExecSlice { .. }
        | Commands::Setup { .. }
        | Commands::Install { .. }
        | Commands::Uninstall { .. }
        | Commands::Update { .. }
        | Commands::AuditLicenses { .. } => {
            unreachable!("purely synchronous commands execute before Tokio runtime startup")
        }
        Commands::Prewarm { root } => {
            let mut repo = discover_repo(&root);
            repo.ensure_olem_data_dir_in_place().with_context(|| {
                format!(
                    "failed to prepare olem data dir for {}",
                    repo.worktree_root.display()
                )
            })?;
            let legacy_lock = repo.olem_data_dir().join("prewarm.lock");
            let wt_lock = repo
                .olem_data_dir()
                .join(format!("prewarm-{}.lock", &repo.worktree_id[..8]));
            let inherited_token = std::env::var(PREWARM_LOCK_TOKEN_ENV).ok();
            let Some(lock) =
                PrewarmLock::try_acquire_for_run(&wt_lock, inherited_token.as_deref())?
            else {
                return Ok(());
            };
            let sock = repo.socket_path();
            let result: Result<()> = if DaemonClient::send(&sock, &DaemonRequest::Ping)
                .await
                .is_ok()
            {
                match DaemonClient::send(
                    &sock,
                    &DaemonRequest::IndexWorktree {
                        worktree_root: repo.worktree_root.clone(),
                    },
                )
                .await
                {
                    Ok(DaemonResponse::WorktreeIndexed(_)) => Ok(()),
                    Ok(DaemonResponse::Error { message }) => Err(anyhow::anyhow!("{message}")),
                    Ok(other) => Err(anyhow::anyhow!("unexpected daemon response: {other:?}")),
                    Err(err) => Err(err),
                }
            } else {
                match OlemEngine::open(&root) {
                    Ok(engine) => {
                        let res = engine.index_worktree(&repo.worktree_root).await;
                        engine.shutdown().await;
                        res.map(|_| ())
                    }
                    Err(err) => Err(err),
                }
            };
            match result {
                Ok(()) => {
                    lock.finish_success(&legacy_lock);
                }
                Err(err) => {
                    lock.finish_failure(&format!("{err:#}"));
                    return Err(err);
                }
            }
        }
        Commands::Explore {
            root,
            lexical,
            regex,
            ast,
            lang,
            outline,
            spill_id,
            spill_query,
        } => {
            let mut queries = Vec::new();
            for p in lexical {
                queries.push(ExploreQuery::Lexical {
                    pattern: p,
                    path: None,
                    glob: None,
                    case_sensitive: Some(true),
                    word: None,
                    output_mode: None,
                    max_results: None,
                });
            }
            for p in regex {
                queries.push(ExploreQuery::Regex {
                    pattern: p,
                    path: None,
                    glob: None,
                    case_sensitive: Some(true),
                    word: None,
                    output_mode: None,
                    max_results: None,
                });
            }
            for p in ast {
                queries.push(ExploreQuery::Ast {
                    pattern: p,
                    lang: lang.clone(),
                    path: None,
                    glob: None,
                    max_results: None,
                });
            }
            if let Some(id) = spill_id {
                queries.push(ExploreQuery::Spill {
                    spill_id: id,
                    query: spill_query,
                    offset: Some(0),
                    limit: Some(5),
                });
            }

            let repo = discover_repo(&root);
            let req = ExploreRequest {
                worktree_root: Some(repo.worktree_root.clone()),
                queries,
                outline_paths: outline,
                read_slices: vec![],
                read_files: vec![],
                max_inline_bytes: None,
                ..Default::default()
            };
            let sock = repo.socket_path();
            let resp = if DaemonClient::send(&sock, &DaemonRequest::Ping)
                .await
                .is_ok()
            {
                match DaemonClient::send(&sock, &DaemonRequest::Explore(req)).await? {
                    DaemonResponse::Explore(r) => r,
                    DaemonResponse::Error { message } => anyhow::bail!("{message}"),
                    other => anyhow::bail!("unexpected daemon response: {other:?}"),
                }
            } else {
                let engine = OlemEngine::open(&root)?;
                let r = engine.explore(req).await;
                engine.shutdown().await;
                r?
            };
            println!("{}", serde_json::to_string_pretty(&resp)?);
        }
        Commands::Apply { root, request_json } => {
            let raw = std::fs::read_to_string(&request_json)
                .with_context(|| format!("failed to read {}", request_json.display()))?;
            let mut req: ApplyRequest = serde_json::from_str(&raw)?;
            let repo = discover_repo(&root);
            if req.worktree_root.is_none() {
                req.worktree_root = Some(repo.worktree_root.clone());
            }
            let sock = repo.socket_path();
            let resp = if DaemonClient::send(&sock, &DaemonRequest::Ping)
                .await
                .is_ok()
            {
                DaemonClient::apply_two_phase(&sock, &repo.worktree_root, req).await?
            } else {
                let engine = OlemEngine::open(&root)?;
                let r = engine.apply(req).await;
                engine.shutdown().await;
                r?
            };
            println!("{}", serde_json::to_string_pretty(&resp)?);
        }
        Commands::Verify {
            root,
            scope,
            changed,
            cmd,
            allow_network,
        } => {
            let repo = discover_repo(&root);
            let req = VerifyRequest {
                worktree_root: Some(repo.worktree_root.clone()),
                scope: scope.into(),
                changed_files: changed,
                commands: cmd,
                expected_post_apply_hashes: Default::default(),
                client_env: olem_proto::capture_client_toolchain_env(),
                allow_network,
                ..Default::default()
            };
            let sock = repo.socket_path();
            let resp = if DaemonClient::send(&sock, &DaemonRequest::Ping)
                .await
                .is_ok()
            {
                match DaemonClient::send(&sock, &DaemonRequest::Verify(req)).await? {
                    DaemonResponse::Verify(r) => r,
                    DaemonResponse::Error { message } => anyhow::bail!("{message}"),
                    other => anyhow::bail!("unexpected daemon response: {other:?}"),
                }
            } else {
                let engine = OlemEngine::open(&root)?;
                let r = engine.verify(req).await;
                engine.shutdown().await;
                r?
            };
            println!("{}", serde_json::to_string_pretty(&resp)?);
            if !resp.passed {
                std::process::exit(cli_failure_exit_code(resp.exit_code));
            }
        }
        Commands::Exec { root, cwd, command } => {
            use std::io::IsTerminal;

            let repo = discover_repo(&root);
            let cwd = cwd.as_deref().unwrap_or(&repo.worktree_root);
            let stream_live = std::io::stdout().is_terminal()
                || std::env::var("OLEM_EXEC_STREAM")
                    .ok()
                    .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
            let timeout_secs = std::env::var("OLEM_EXEC_TIMEOUT_SECS")
                .ok()
                .and_then(|s| s.parse::<u64>().ok())
                .filter(|&n| n >= 1)
                .unwrap_or(110);

            #[cfg(windows)]
            let resolved_prog = olem_proto::resolve_windows_command_program(&command[0], cwd)
                .unwrap_or_else(|| PathBuf::from(&command[0]));
            #[cfg(not(windows))]
            let resolved_prog = PathBuf::from(&command[0]);
            let mut proc_cmd = tokio::process::Command::new(&resolved_prog);
            proc_cmd
                .args(&command[1..])
                .current_dir(cwd)
                .env("CARGO_TERM_COLOR", "never")
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .kill_on_drop(true);
            #[cfg(unix)]
            proc_cmd.process_group(0);
            olem_proto::configure_no_window_tokio(&mut proc_cmd, true);

            let mut child = proc_cmd
                .spawn()
                .with_context(|| format!("failed to execute `{}`", command.join(" ")))?;
            let tree_guard = olem_proto::ProcessTreeGuard::attach_tokio_child(
                &child,
                olem_proto::JobQuotaLimits::default(),
            );

            let live_tee_path = repo.tee_dir().join("last-fail.log");
            let output_task = tokio::spawn(capture_exec_pipes(
                child.stdout.take().context("missing child stdout")?,
                child.stderr.take().context("missing child stderr")?,
                stream_live,
                ExecSink::new(&live_tee_path),
            ));

            let mut timed_out = false;
            let exit_code = match tokio::time::timeout(
                std::time::Duration::from_secs(timeout_secs),
                child.wait(),
            )
            .await
            {
                Ok(wait_res) => {
                    let st = wait_res?;
                    st.code().unwrap_or(if st.success() { 0 } else { 1 })
                }
                Err(_) => {
                    timed_out = true;
                    tree_guard.kill_tree();
                    let _ = child.kill().await;
                    124
                }
            };
            let mut sink = output_task.await.context("exec output reader failed")?;
            if timed_out {
                sink.push_notice(&format!(
                    "\n[olem exec] command timed out after {timeout_secs}s and process group was terminated.\n"
                ));
            }
            let (combined, tee_written) = sink.finish();
            let succeeded = exit_code == 0 && !timed_out;
            let tee_path_saved = if succeeded {
                let _ = std::fs::remove_file(&live_tee_path);
                None
            } else {
                tee_written.then_some(live_tee_path)
            };

            let store_opt = if repo.db_path().exists() {
                olem_store::StoreHandle::open(repo.db_path()).ok()
            } else {
                None
            };
            let processed = olem_firewall::process_output(
                store_opt.as_ref(),
                "olem_exec",
                &combined,
                Some("error FAILED panicked assertion timeout"),
            )
            .await?;

            if let Some(store) = store_opt {
                if processed.raw_bytes > 0 {
                    let _ = store
                        .record_telemetry(
                            &repo.worktree_id,
                            "olem_exec",
                            0,
                            processed.raw_bytes as u64,
                            processed.folded_bytes as u64,
                            processed.redaction_count as u64,
                            command.first().map(String::as_str).unwrap_or("exec"),
                        )
                        .await;
                }
                store.shutdown().await;
            }

            if !stream_live && !processed.text.is_empty() {
                println!("{}", processed.text);
            }
            if let Some(ref sid) = processed.spill_id {
                eprintln!("[olem exec] full output spilled: spill_id={sid}");
            }
            if let Some(tp) = tee_path_saved
                && (timed_out || combined.len() > processed.text.len())
            {
                eprintln!("[olem exec] raw failure log saved: {}", tp.display());
            }
            if !succeeded {
                std::process::exit(exit_code);
            }
        }
        Commands::Doctor {
            root,
            json: as_json,
        } => {
            let report = doctor::run_doctor(&root, None).await?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print!("{}", doctor::render_doctor_terminal(&report));
            }
        }
        Commands::Gain {
            root,
            claude_dir,
            codex_dir,
            agy_dir,
            dsh_dir,
            pi_dir,
            json,
        } => {
            let opts = gain::GainOptions {
                root,
                claude_dir,
                codex_dir,
                agy_dir,
                dsh_dir,
                pi_dir,
                json,
            };
            let report = gain::run_gain(&opts).await?;
            if opts.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print!("{}", gain::render_gain_terminal(&report));
            }
        }
    }

    Ok(())
}

fn run_license_audit(
    workspace_root: &Path,
    write_notices: Option<&Path>,
    as_json: bool,
) -> Result<()> {
    let mut cmd = Command::new("cargo");
    cmd.args(["metadata", "--format-version", "1", "--locked"])
        .current_dir(workspace_root);
    olem_proto::configure_no_window_std(&mut cmd, false);
    let output = cmd
        .output()
        .context("failed to execute `cargo metadata --format-version 1 --locked`")?;
    if !output.status.success() {
        anyhow::bail!(
            "cargo metadata failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    let meta_str = String::from_utf8(output.stdout)?;
    let report = audit_cargo_metadata(&meta_str)?;

    if let Some(path) = write_notices {
        let notices = render_third_party_notices(&report);
        std::fs::write(path, notices)
            .with_context(|| format!("failed to write {}", path.display()))?;
    }

    if as_json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "Olem License Audit: {} external crates | {} legacy '/' crates | {} dual-license filtered | uluru_present={} | violations={}",
            report.total_external_crates,
            report.legacy_slash_crates,
            report.dual_license_filtered_crates,
            report.uluru_present,
            report.violations.len()
        );
        for emb in &report.embedded_components {
            println!(
                "  Embedded: {} ({}) -> {}",
                emb.component, emb.host_crate, emb.selected_license
            );
        }
        for v in &report.violations {
            eprintln!("  VIOLATION: {v}");
        }
    }

    if !report.is_clean() {
        std::process::exit(1);
    }
    Ok(())
}

fn cli_failure_exit_code(exit_code: i32) -> i32 {
    if cfg!(windows) {
        if exit_code > 0 { exit_code } else { 1 }
    } else if exit_code > 0 && (exit_code & 0xff) != 0 {
        exit_code & 0xff
    } else {
        1
    }
}

fn is_already_olem_command(cmd: &str) -> bool {
    let lower = cmd.to_ascii_lowercase();
    lower.starts_with("olem ")
        || lower.starts_with("olem.exe ")
        || lower.contains(" olem ")
        || lower.contains(" olem.exe ")
        || lower.contains("/olem ")
        || lower.contains("/olem.exe ")
        || lower.contains("\\olem ")
        || lower.contains("\\olem.exe ")
        || lower.contains("/olem\" ")
        || lower.contains("/olem.exe\" ")
        || lower.contains("\\olem\" ")
        || lower.contains("\\olem.exe\" ")
}

fn format_bash_path_arg(p: &Path) -> String {
    let raw = p.to_string_lossy();
    let stripped = olem_proto::strip_windows_verbatim_prefix_str(&raw);
    let s = stripped.as_deref().unwrap_or(raw.as_ref());
    let normalized = if cfg!(windows)
        || (s.len() >= 3
            && s.as_bytes()[0].is_ascii_alphabetic()
            && s.as_bytes()[1] == b':'
            && s.as_bytes()[2] == b'\\')
        || s.starts_with(r"\\")
    {
        s.replace('\\', "/")
    } else {
        s.to_string()
    };
    let mut escaped = String::with_capacity(normalized.len() + 2);
    escaped.push('"');
    for ch in normalized.chars() {
        if matches!(ch, '"' | '\\' | '$' | '`') {
            escaped.push('\\');
        }
        escaped.push(ch);
    }
    escaped.push('"');
    escaped
}

pub(crate) fn rewrite_bash_for_olem(
    exe: &Path,
    root: &Path,
    tool_input: &serde_json::Map<String, Value>,
) -> Option<Value> {
    let raw_cmd = tool_input.get("command").and_then(Value::as_str)?;
    let cmd = raw_cmd.trim();
    if cmd.is_empty() || is_already_olem_command(cmd) {
        return None;
    }

    // Shell redirections and pipelines have their own output and exit status.
    if cmd.contains('|')
        || cmd.contains('>')
        || cmd.contains('<')
        || cmd.contains('&')
        || cmd.contains(';')
        || cmd.contains('\n')
        || cmd.contains('\r')
        || cmd.contains('`')
        || cmd.contains("$(")
    {
        return None;
    }

    const ALLOWED_PREFIXES: &[&str] = &[
        "cargo test",
        "cargo nextest",
        "cargo check",
        "cargo clippy",
        "pytest",
        "python -m pytest",
        "python3 -m pytest",
        "npm test",
        "pnpm test",
        "yarn test",
        "npx vitest",
        "npx jest",
        "go test",
        "mvn test",
        "./mvnw test",
        "mvnw.cmd test",
        "./mvnw.cmd test",
        r".\mvnw.cmd test",
        "gradle test",
        "./gradlew test",
        "gradlew.bat test",
        "./gradlew.bat test",
        r".\gradlew.bat test",
        "ctest",
    ];

    let matches_allowed = ALLOWED_PREFIXES.iter().any(|prefix| {
        cmd == *prefix
            || cmd
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with(char::is_whitespace))
    });
    let is_dotenv_read_probe = {
        const PROBE_BINS: &[&str] = &["cat", "head", "tail", "grep", "rg", "awk", "sed"];
        let mut toks = cmd.split_whitespace();
        let first = toks.next().unwrap_or("");
        PROBE_BINS.contains(&first)
            && toks.any(|arg| {
                let unquoted = arg.trim_matches(['"', '\'']);
                let fname = unquoted.rsplit(['/', '\\']).next().unwrap_or(unquoted);
                let lower = fname.to_ascii_lowercase();
                lower == ".env" || lower.starts_with(".env.")
            })
    };
    if !matches_allowed && !is_dotenv_read_probe {
        return None;
    }

    let rewritten = format!(
        "{} exec --root {} --cwd . -- {}",
        format_bash_path_arg(exe),
        format_bash_path_arg(root),
        cmd
    );
    let mut updated = tool_input.clone();
    updated.insert("command".to_string(), Value::String(rewritten));
    Some(json!({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "updatedInput": Value::Object(updated)
        }
    }))
}

fn resolve_effective_hook_host(host: &str, payload: Option<&Value>) -> &'static str {
    match host {
        "agy" | "antigravity" => "agy",
        "claude" => "claude",
        "codex" => "codex",
        "pi" => "pi",
        _ => {
            if payload.is_some_and(|p| {
                p.get("workspacePaths").is_some()
                    || p.get("lastUserInput").is_some()
                    || p.get("invocationNum").is_some()
            }) {
                "agy"
            } else {
                "claude"
            }
        }
    }
}

fn env_workspace_root_hint() -> Option<PathBuf> {
    for key in [
        "ANTIGRAVITY_WORKSPACE_ROOT",
        "CLAUDE_PROJECT_DIR",
        "CODEX_WORKSPACE_ROOT",
    ] {
        if let Ok(val) = std::env::var(key)
            && let Some(p) = olem_proto::parse_file_uri_or_path(&val)
            && p.exists()
        {
            return Some(p);
        }
    }
    None
}

fn extract_hook_payload_root(p: &Value) -> Option<PathBuf> {
    for arr_key in ["workspacePaths", "workspaceUris", "workspace_uris"] {
        if let Some(raw) = p
            .get(arr_key)
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
            .and_then(Value::as_str)
            && let Some(path) = olem_proto::parse_file_uri_or_path(raw)
        {
            return Some(path);
        }
    }
    if let Some(raw_cwd) = p.get("cwd").and_then(Value::as_str)
        && let Some(cwd_path) = olem_proto::parse_file_uri_or_path(raw_cwd)
    {
        let probe = discover_repo_fast(&cwd_path);
        if !probe.is_git_repo
            && olem_proto::is_user_home_dir(&probe.worktree_root)
            && let Some(env_root) = env_workspace_root_hint()
        {
            return Some(env_root);
        }
        return Some(cwd_path);
    }
    None
}

// Session metadata is optional. Keep stdout a valid host response even when
// the store is read-only or another process holds the progress lock.
fn hook_session_result<T>(event: &str, result: Result<T>) -> Option<T> {
    match result {
        Ok(value) => Some(value),
        Err(err) => {
            eprintln!("[olem] session storage failed during {event}: {err:#}");
            None
        }
    }
}

fn run_sync_hook(event: &str, host: &str, explicit_root: Option<&Path>) -> Result<()> {
    let mut stdin_buf = String::new();
    if !atty_stdin() {
        let _ = std::io::stdin()
            .take(64 * 1024)
            .read_to_string(&mut stdin_buf);
    }
    let payload: Option<Value> = serde_json::from_str(stdin_buf.trim()).ok();

    let target_root = if let Some(r) = explicit_root {
        r.to_path_buf()
    } else if let Some(ref p) = payload {
        extract_hook_payload_root(p)
            .or_else(env_workspace_root_hint)
            .unwrap_or_else(|| PathBuf::from("."))
    } else {
        env_workspace_root_hint().unwrap_or_else(|| PathBuf::from("."))
    };

    // Handle PreToolUse: intercept noisy standalone Bash test/check invocations (< 2 ms)
    if event.eq_ignore_ascii_case("pre-tool-use") || event.eq_ignore_ascii_case("PreToolUse") {
        if host == "claude" {
            let root = discover_repo_fast(&target_root).worktree_root;
            let rewrite = match installer::effective_installation(&root, "claude") {
                Ok(Some((settings, _))) => settings.policy.rewrite,
                Ok(None) => true, // A legacy Bash hook opted into rewriting on installation.
                Err(err) => {
                    eprintln!("[olem] leaving Bash command unchanged: {err:#}");
                    false
                }
            };
            if !rewrite {
                println!("{{}}");
                return Ok(());
            }
        }
        if let Some(ref p) = payload
            && p.get("tool_name")
                .and_then(Value::as_str)
                .is_some_and(|n| n.eq_ignore_ascii_case("bash"))
            && let Some(tool_input) = p.get("tool_input").and_then(Value::as_object)
            && let Ok(exe) = std::env::current_exe()
            && let Some(out) = rewrite_bash_for_olem(&exe, &target_root, tool_input)
        {
            println!("{}", serde_json::to_string(&out)?);
            return Ok(());
        }
        println!("{{}}");
        return Ok(());
    }

    // Handle PostToolUse (Claude Code fast acknowledgement < 2 ms)
    if event.eq_ignore_ascii_case("post-tool-use") || event.eq_ignore_ascii_case("PostToolUse") {
        println!("{{}}");
        return Ok(());
    }

    let effective_host = resolve_effective_hook_host(host, payload.as_ref());
    let session_id = payload
        .as_ref()
        .and_then(|p| {
            // Codex reports the parent session ID and the child thread's
            // agent_id together when compacting a spawned agent.
            if effective_host == "codex"
                && let Some(id) = p["agent_id"].as_str().filter(|v| !v.trim().is_empty())
            {
                return Some(id);
            }
            [
                "session_id",
                "sessionId",
                "conversationId",
                "conversation_id",
            ]
            .into_iter()
            .find_map(|k| p.get(k)?.as_str().filter(|v| !v.trim().is_empty()))
        })
        .map(str::to_owned)
        .or_else(|| {
            olem_host::session::host_session_id(match effective_host {
                "agy" => HostKind::Agy,
                "codex" => HostKind::Codex,
                "pi" => HostKind::Pi,
                _ => HostKind::Claude,
            })
        });
    let session_for = |repo: &olem_proto::RepoIdentity| {
        session_id
            .as_deref()
            .map(|id| olem_host::session::Session::new(repo, effective_host, id))
    };
    let reset_anonymous = |repo: &olem_proto::RepoIdentity| {
        if effective_host != "pi" {
            hook_session_result(
                event,
                olem_host::session::reset_anonymous(repo, effective_host),
            );
        }
    };

    if event.eq_ignore_ascii_case("session-end") || event.eq_ignore_ascii_case("SessionEnd") {
        if effective_host == "claude"
            && payload.as_ref().is_some_and(|p| p["reason"] == "clear")
            && let Some(session) = session_for(&discover_repo_fast(&target_root))
        {
            hook_session_result(event, session.retire());
        }
        println!("{{}}");
        return Ok(());
    }

    // Handle Antigravity PreInvocation:
    // - Skip empty-input subagent invocations cleanly without touching compact markers!
    // - Match `/^\/compact(?:\s|$)/i` -> clear SessionReadState & arm post-compact marker
    // - On next non-empty user turn -> consume marker & tail-inject continuity digest
    if event.eq_ignore_ascii_case("pre-invocation") || event.eq_ignore_ascii_case("PreInvocation") {
        let prompt_text = payload
            .as_ref()
            .and_then(|p| {
                p.get("lastUserInput")
                    .or_else(|| p.get("prompt"))
                    .or_else(|| p.get("userMessage"))
                    .or_else(|| p.get("input"))
                    .or_else(|| p.get("query"))
                    .or_else(|| p.get("message"))
                    .and_then(Value::as_str)
            })
            .unwrap_or("")
            .trim();

        // Empty prompt = background/subagent invocation -> skip completely!
        if prompt_text.is_empty() {
            println!("{{}}");
            return Ok(());
        }

        let repo = discover_repo_fast(&target_root);
        let is_compact_cmd = {
            let lower = prompt_text.to_ascii_lowercase();
            lower == "/compact"
                || lower
                    .strip_prefix("/compact")
                    .is_some_and(|rest| rest.starts_with(char::is_whitespace))
        };

        if is_compact_cmd {
            reset_anonymous(&repo);
            if let Some(session) = session_for(&repo) {
                hook_session_result(event, session.before_compact(true));
            }
        } else if let Some(session) = session_for(&repo)
            && let Some(digest) = hook_session_result(event, session.take_pending())
            && !digest.is_empty()
        {
            let msg = format!("[olem continuity digest]\n{digest}");
            let out = if effective_host == "agy" {
                json!({"injectSteps":[{"systemMessage":{"systemMessage":msg}}]})
            } else {
                json!({"hookSpecificOutput":{"hookEventName":"PreInvocation","additionalContext":msg}})
            };
            println!("{out}");
            return Ok(());
        }
        println!("{{}}");
        return Ok(());
    }

    if event.eq_ignore_ascii_case("clear-reads") || event.eq_ignore_ascii_case("ClearReads") {
        let repo = discover_repo_fast(&target_root);
        reset_anonymous(&repo);
        if let Some(session) = session_for(&repo) {
            hook_session_result(event, session.switch_branch());
        }
        println!("{{}}");
        return Ok(());
    }
    if event.eq_ignore_ascii_case("pre-compact") || event.eq_ignore_ascii_case("PreCompact") {
        // Pi has a success event. Older installed extensions can still call pre-compact.
        if effective_host != "pi" {
            let repo = discover_repo_fast(&target_root);
            reset_anonymous(&repo);
            if let Some(session) = session_for(&repo) {
                hook_session_result(event, session.before_compact(false));
            }
        }
        println!("{{}}");
        return Ok(());
    }

    if !event.eq_ignore_ascii_case("session-start") && !event.eq_ignore_ascii_case("SessionStart") {
        println!("{{}}");
        return Ok(());
    }

    if explicit_root.is_none() {
        let probe = discover_repo_fast(&target_root);
        if !probe.is_git_repo && olem_proto::is_user_home_dir(&probe.worktree_root) {
            println!("{{}}");
            return Ok(());
        }
    }

    // Fast warm-cache path: if pre-computed L0 cache exists for this worktree, read in ~1-2 ms!
    // Otherwise run < 6 ms fast scan, flush JSON to stdout, and spawn detached `olem prewarm`.
    let (mut rendered, repo_fast, pending_prewarm) =
        read_or_build_l0_with_deferred_prewarm(&target_root);
    if matches!(effective_host, "codex" | "claude") {
        match installer::effective_installation(&repo_fast.worktree_root, effective_host) {
            Ok(Some((settings, global))) => {
                let rules = installer::workflow(
                    effective_host,
                    settings.mode,
                    settings.policy.rules,
                    global,
                );
                if !rules.is_empty() {
                    rendered.push('\n');
                    rendered.push_str(&rules);
                }
            }
            Ok(None) => {}
            Err(err) => eprintln!("[olem] skipping workflow rules: {err:#}"),
        }
    }
    let source = payload
        .as_ref()
        .and_then(|p| p["source"].as_str())
        .unwrap_or("");
    use olem_host::session::StartKind;
    let kind = if source.eq_ignore_ascii_case("compact") || source.eq_ignore_ascii_case("resume") {
        StartKind::Restore
    } else if source.eq_ignore_ascii_case("clear") || source.eq_ignore_ascii_case("tree") {
        StartKind::Clear
    } else {
        StartKind::Initial
    };
    if kind != StartKind::Initial {
        reset_anonymous(&repo_fast);
    }
    let mut restart_mcp = false;
    if let Some(session) = session_for(&repo_fast) {
        let result = session.start(kind);
        restart_mcp = result
            .as_ref()
            .is_err_and(|err| err.is::<olem_host::session::ResetFailed>());
        if let Some(digest) = hook_session_result(event, result).filter(|s| !s.is_empty()) {
            rendered.push_str("\n[olem continuity digest]\n");
            rendered.push_str(&digest);
        }
    }

    if effective_host == "agy" {
        let out = json!({
            "injectSteps": [
                {
                    "systemMessage": {
                        "systemMessage": rendered
                    }
                }
            ]
        });
        println!("{}", serde_json::to_string(&out)?);
    } else {
        let mut out = json!({
            "hookSpecificOutput": {
                "hookEventName": "SessionStart",
                "additionalContext": rendered
            }
        });
        if effective_host == "pi" && restart_mcp {
            out["hookSpecificOutput"]["restartMcp"] = json!(true);
        }
        println!("{}", serde_json::to_string(&out)?);
    }
    let _ = std::io::Write::flush(&mut std::io::stdout());
    if let Some((canon, lpath)) = pending_prewarm {
        spawn_prewarm_if_unlocked(&canon, &lpath);
    }
    Ok(())
}

fn read_or_build_l0_with_async_prewarm(target_root: &Path) -> String {
    let (rendered, _repo, pending_prewarm) = read_or_build_l0_with_deferred_prewarm(target_root);
    if let Some((canon, lpath)) = pending_prewarm {
        spawn_prewarm_if_unlocked(&canon, &lpath);
    }
    rendered
}

fn read_or_build_l0_with_deferred_prewarm(
    target_root: &Path,
) -> (String, olem_proto::RepoIdentity, Option<(PathBuf, PathBuf)>) {
    let mut repo = discover_repo_fast(target_root);
    let canon = repo.worktree_root.clone();
    let allow_external_cache =
        repo.is_git_repo || (!olem_proto::is_user_home_dir(&canon) && canon.parent().is_some());

    let (cache_path, stamp_path, lock_path) = if allow_external_cache {
        let lock = repo
            .olem_data_dir()
            .join(format!("prewarm-{}.lock", &repo.worktree_id[..8]));
        (
            Some(repo.l0_cache_path()),
            Some(repo.l0_stamp_path()),
            Some(lock),
        )
    } else {
        (None, None, None)
    };

    // Only compute the worktree L0 stamp when an existing cache file actually needs validation;
    // on a true cold miss this eliminates a redundant full-repo walk (~5-6 ms saved!).
    let mut computed_stamp: Option<Option<String>> = None;

    if let Some(ref cpath) = cache_path
        && let Ok(cached) = std::fs::read_to_string(cpath)
        && !cached.trim().is_empty()
        && !cached.starts_with("[olem L0 map] root=")
    {
        let current_stamp = compute_worktree_l0_stamp(&canon, &repo.git_dir);
        let stamp_valid = match (&current_stamp, &stamp_path) {
            (Some(cur_s), Some(spath)) => std::fs::read_to_string(spath)
                .ok()
                .is_some_and(|saved| saved.trim() == cur_s),
            // Very large repos (>350 files) fall back to comparing cache mtime against `.git/index` & `HEAD`
            (None, _) => repo.is_git_repo && is_cache_newer_than_git_state(cpath, &repo.git_dir),
            _ => false,
        };
        if stamp_valid {
            // For >2500-file repos using a `"partial:"` directory-mtime stamp, schedule a
            // non-blocking background `olem prewarm` when cache is older than 5s so in-place
            // leaf edits revalidate asynchronously without hurting `<12ms` SessionStart SLA.
            // Also retry when a preserved `prewarm-<wt8>.lock` remains on disk from a prior
            // failed/crashed prewarm (subject to `spawn_prewarm_if_unlocked` backoff/locking).
            let is_partial = current_stamp
                .as_deref()
                .is_some_and(|s| s.starts_with("partial:"));
            let needs_partial_refresh = is_partial
                && std::fs::metadata(cpath)
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| t.elapsed().ok())
                    .is_some_and(|d| d.as_secs() >= 5);
            let has_pending_lock = lock_path.as_ref().is_some_and(|lp| lp.exists());
            let deferred = if needs_partial_refresh || has_pending_lock {
                lock_path.map(|lpath| (canon, lpath))
            } else {
                None
            };
            return (cached, repo, deferred);
        }
        computed_stamp = Some(current_stamp);
    }

    // Cold or invalidated repo: build bounded < 6 ms skeleton (sharing `.gitignore` rules,
    // zero `git config` subprocesses) without blocking on L2 indexing, write updated cache,
    // and defer spawning detached `olem prewarm` until after stdout JSON flush.
    let map = build_l0_map_fast(&canon, olem_graph::map::DEFAULT_L0_MAX_BYTES, 6);
    let mut deferred_prewarm = None;
    if allow_external_cache && repo.ensure_olem_data_dir_in_place().is_ok() {
        let cpath = repo.l0_cache_path();
        let spath = repo.l0_stamp_path();
        let lpath = repo
            .olem_data_dir()
            .join(format!("prewarm-{}.lock", &repo.worktree_id[..8]));
        if !(map.truncated && map.total_files == 0) {
            let _ = std::fs::write(&cpath, &map.rendered);
            if !map.walk_timed_out
                && let Some(Some(ref cur_s)) = computed_stamp
            {
                let _ = std::fs::write(&spath, cur_s);
            } else {
                let _ = std::fs::remove_file(&spath);
            }
        }
        deferred_prewarm = Some((canon, lpath));
    }
    (map.rendered, repo, deferred_prewarm)
}

fn resolve_dsh_home_path(explicit: Option<PathBuf>) -> Result<PathBuf> {
    if let Some(p) = explicit {
        return Ok(p);
    }
    if let Some(env_p) = std::env::var_os("DSH_HOME")
        && !env_p.is_empty()
    {
        return Ok(PathBuf::from(env_p));
    }
    let home = olem_proto::user_home_dir().ok_or_else(|| {
        anyhow::anyhow!("cannot determine HOME for --dsh-profile; pass --dsh-home")
    })?;
    Ok(home.join(".dsh"))
}

fn ensure_git_info_excludes(git_dir: &Path) {
    let info_dir = git_dir.join("info");
    if std::fs::create_dir_all(&info_dir).is_err() {
        return;
    }
    let exclude_path = info_dir.join("exclude");
    let existing = std::fs::read_to_string(&exclude_path).unwrap_or_default();
    let mut lines: Vec<String> = existing.lines().map(str::to_string).collect();
    let mut changed = false;
    for pat in [".mcp.json", "CLAUDE.md", ".claude/", ".agents/", ".dsh/"] {
        if !lines.iter().any(|l| l.trim() == pat) {
            lines.push(pat.to_string());
            changed = true;
        }
    }
    if changed {
        let mut out = lines.join("\n");
        out.push('\n');
        let _ = std::fs::write(&exclude_path, out);
    }
}

const PREWARM_LOCK_TOKEN_ENV: &str = "OLEM_PREWARM_LOCK_TOKEN";
const PREWARM_SPAWN_HANDOFF_TTL: std::time::Duration = std::time::Duration::from_secs(15);
const PREWARM_FAIL_BACKOFF_BASE: std::time::Duration = std::time::Duration::from_secs(10);
const PREWARM_FAIL_BACKOFF_MAX: std::time::Duration = std::time::Duration::from_secs(60);
const PREWARM_LEGACY_STALE_TTL: std::time::Duration = std::time::Duration::from_secs(60);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PrewarmLockTtls {
    spawn_handoff: std::time::Duration,
    fail_backoff_base: std::time::Duration,
    fail_backoff_max: std::time::Duration,
    legacy_stale: std::time::Duration,
}

impl Default for PrewarmLockTtls {
    fn default() -> Self {
        Self {
            spawn_handoff: PREWARM_SPAWN_HANDOFF_TTL,
            fail_backoff_base: PREWARM_FAIL_BACKOFF_BASE,
            fail_backoff_max: PREWARM_FAIL_BACKOFF_MAX,
            legacy_stale: PREWARM_LEGACY_STALE_TTL,
        }
    }
}

impl PrewarmLockTtls {
    /// Bounded exponential backoff: 10s -> 30s -> 60s (capped at `fail_backoff_max`).
    fn fail_backoff_for(self, attempts: u32) -> std::time::Duration {
        let scaled = match attempts {
            0 | 1 => self.fail_backoff_base,
            2 => self.fail_backoff_base.saturating_mul(3),
            _ => self.fail_backoff_base.saturating_mul(6),
        };
        scaled.min(self.fail_backoff_max)
    }
}

#[derive(Debug, PartialEq, Eq)]
enum PrewarmLockState<'a> {
    Spawning { token: &'a str, prev_attempts: u32 },
    Running { prev_attempts: u32 },
    Failed { attempts: u32 },
    LegacyOrEmpty,
}

fn parse_attempts_field(trimmed: &str, default: u32) -> u32 {
    trimmed
        .split_whitespace()
        .find_map(|part| part.strip_prefix("attempts="))
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(default)
}

fn parse_prewarm_lock_state(raw: &str) -> PrewarmLockState<'_> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("spawning token=") {
        let token = rest.split_whitespace().next().unwrap_or("");
        if !token.is_empty() {
            let prev_attempts = parse_attempts_field(trimmed, 0);
            return PrewarmLockState::Spawning {
                token,
                prev_attempts,
            };
        }
    }
    if trimmed == "running" || trimmed.starts_with("running ") {
        let prev_attempts = parse_attempts_field(trimmed, 0);
        return PrewarmLockState::Running { prev_attempts };
    }
    if trimmed == "failed" || trimmed.starts_with("failed ") {
        let attempts = parse_attempts_field(trimmed, 1).max(1);
        return PrewarmLockState::Failed { attempts };
    }
    PrewarmLockState::LegacyOrEmpty
}

fn format_prewarm_running_banner(prev_attempts: u32) -> String {
    if prev_attempts == 0 {
        format!("running pid={}\n", std::process::id())
    } else {
        format!(
            "running pid={} attempts={prev_attempts}\n",
            std::process::id()
        )
    }
}

fn format_prewarm_spawning_banner(token: &str, prev_attempts: u32) -> String {
    if prev_attempts == 0 {
        format!("spawning token={token}\n")
    } else {
        format!("spawning token={token} attempts={prev_attempts}\n")
    }
}

fn next_prewarm_lock_token() -> String {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{}-{nanos}-{seq}", std::process::id())
}

fn rewrite_locked_file(file: &mut std::fs::File, content: &str) -> std::io::Result<()> {
    use std::io::{Seek, SeekFrom, Write};
    file.set_len(0)?;
    file.seek(SeekFrom::Start(0))?;
    file.write_all(content.as_bytes())?;
    file.flush()
}

fn read_locked_file_state(file: &mut std::fs::File) -> (String, Option<std::time::Duration>) {
    use std::io::{Seek, SeekFrom};
    let age = file
        .metadata()
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.elapsed().ok());
    let mut raw = String::new();
    let _ = file.seek(SeekFrom::Start(0));
    let _ = file.read_to_string(&mut raw);
    (raw, age)
}

#[cfg(unix)]
fn is_same_file_path(file: &std::fs::File, path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(f_meta) = file.metadata() else {
        return false;
    };
    let Ok(p_meta) = std::fs::metadata(path) else {
        return false;
    };
    f_meta.dev() == p_meta.dev() && f_meta.ino() == p_meta.ino()
}

#[cfg(not(unix))]
fn is_same_file_path(_file: &std::fs::File, path: &Path) -> bool {
    path.exists()
}

struct PrewarmLock {
    file: std::fs::File,
    path: PathBuf,
    prev_attempts: u32,
}

impl PrewarmLock {
    fn try_acquire_for_run(path: &Path, inherited_token: Option<&str>) -> Result<Option<Self>> {
        Self::try_acquire_for_run_with_ttls(path, inherited_token, PrewarmLockTtls::default())
    }

    fn try_acquire_for_run_with_ttls(
        path: &Path,
        inherited_token: Option<&str>,
        ttls: PrewarmLockTtls,
    ) -> Result<Option<Self>> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).with_context(|| {
                format!("failed to create prewarm lock dir {}", parent.display())
            })?;
        }
        for _ in 0..4 {
            match std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(path)
            {
                Ok(mut file) => {
                    let mut locked = false;
                    for _ in 0..4 {
                        match file.try_lock() {
                            Ok(()) => {
                                locked = true;
                                break;
                            }
                            Err(std::fs::TryLockError::WouldBlock) => {
                                std::thread::sleep(std::time::Duration::from_millis(1));
                            }
                            Err(std::fs::TryLockError::Error(err)) => {
                                return Err(err).with_context(|| {
                                    format!("failed to lock prewarm lock {}", path.display())
                                });
                            }
                        }
                    }
                    if !locked {
                        return Ok(None);
                    }
                    if !is_same_file_path(&file, path) {
                        continue;
                    }
                    let running_banner = format_prewarm_running_banner(0);
                    rewrite_locked_file(&mut file, &running_banner).with_context(|| {
                        format!("failed to write prewarm lock {}", path.display())
                    })?;
                    return Ok(Some(Self {
                        file,
                        path: path.to_path_buf(),
                        prev_attempts: 0,
                    }));
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                    let mut file = match std::fs::OpenOptions::new()
                        .read(true)
                        .write(true)
                        .open(path)
                    {
                        Ok(f) => f,
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                        Err(e) => {
                            return Err(e).with_context(|| {
                                format!("failed to open prewarm lock {}", path.display())
                            });
                        }
                    };
                    match file.try_lock() {
                        Ok(()) => {}
                        Err(std::fs::TryLockError::WouldBlock) => return Ok(None),
                        Err(std::fs::TryLockError::Error(e)) => {
                            return Err(e).with_context(|| {
                                format!("failed to lock prewarm lock {}", path.display())
                            });
                        }
                    }
                    if !is_same_file_path(&file, path) {
                        continue;
                    }
                    let (raw, age) = read_locked_file_state(&mut file);
                    let claimed_prev_attempts = match parse_prewarm_lock_state(&raw) {
                        PrewarmLockState::Spawning {
                            token,
                            prev_attempts,
                        } => {
                            if inherited_token == Some(token)
                                || age.is_some_and(|d| d >= ttls.spawn_handoff)
                            {
                                Some(prev_attempts)
                            } else {
                                None
                            }
                        }
                        PrewarmLockState::Running { prev_attempts } => {
                            // Exclusive OS lock succeeded, so the prior holder is no longer alive.
                            Some(prev_attempts)
                        }
                        PrewarmLockState::Failed { attempts } => {
                            // Manual `olem prewarm` retries immediately after a previous failure;
                            // hook-spawned retries honor the bounded exponential backoff.
                            if inherited_token.is_none()
                                || age.is_some_and(|d| d >= ttls.fail_backoff_for(attempts))
                            {
                                Some(attempts)
                            } else {
                                None
                            }
                        }
                        PrewarmLockState::LegacyOrEmpty => {
                            age.is_some_and(|d| d >= ttls.legacy_stale).then_some(0)
                        }
                    };
                    let Some(prev_attempts) = claimed_prev_attempts else {
                        return Ok(None);
                    };
                    let running_banner = format_prewarm_running_banner(prev_attempts);
                    rewrite_locked_file(&mut file, &running_banner).with_context(|| {
                        format!("failed to update prewarm lock {}", path.display())
                    })?;
                    return Ok(Some(Self {
                        file,
                        path: path.to_path_buf(),
                        prev_attempts,
                    }));
                }
                Err(err) => {
                    return Err(err).with_context(|| {
                        format!("failed to create prewarm lock {}", path.display())
                    });
                }
            }
        }
        Ok(None)
    }

    fn finish_success(self, legacy_lock: &Path) {
        let _ = std::fs::remove_file(legacy_lock);
        #[cfg(unix)]
        {
            let _ = std::fs::remove_file(&self.path);
            drop(self.file);
        }
        #[cfg(not(unix))]
        {
            let PrewarmLock { file, path, .. } = self;
            let _ = file.unlock();
            drop(file);
            let _ = std::fs::remove_file(&path);
        }
    }

    fn finish_failure(mut self, err_msg: &str) {
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let (redacted, _) = olem_firewall::redact_secrets(err_msg);
        let summary: String = redacted
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .chars()
            .take(200)
            .collect();
        let next_attempts = self.prev_attempts.saturating_add(1);
        let body = format!("failed attempts={next_attempts} ts={now_secs} err={summary}\n");
        let _ = rewrite_locked_file(&mut self.file, &body);
        let _ = self.file.unlock();
        // Keep `self.path` (and any `legacy_lock`) on disk so SessionStart hooks wait for the
        // bounded failure backoff (10s -> 30s -> 60s) before retrying, while releasing the OS
        // lock so manual `olem prewarm` can retry immediately.
    }
}

fn try_reserve_prewarm_spawn(lpath: &Path, token: &str) -> bool {
    try_reserve_prewarm_spawn_with_ttls(lpath, token, PrewarmLockTtls::default())
}

fn try_reserve_prewarm_spawn_with_ttls(lpath: &Path, token: &str, ttls: PrewarmLockTtls) -> bool {
    for _ in 0..4 {
        match std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(lpath)
        {
            Ok(mut file) => {
                let mut locked = false;
                for _ in 0..4 {
                    match file.try_lock() {
                        Ok(()) => {
                            locked = true;
                            break;
                        }
                        Err(std::fs::TryLockError::WouldBlock) => {
                            std::thread::sleep(std::time::Duration::from_millis(1));
                        }
                        Err(std::fs::TryLockError::Error(_)) => return false,
                    }
                }
                if !locked {
                    return false;
                }
                if !is_same_file_path(&file, lpath) {
                    continue;
                }
                let spawning_banner = format_prewarm_spawning_banner(token, 0);
                if rewrite_locked_file(&mut file, &spawning_banner).is_err() {
                    let _ = std::fs::remove_file(lpath);
                    return false;
                }
                let _ = file.unlock();
                return true;
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                let mut file = match std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(lpath)
                {
                    Ok(f) => f,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(_) => return false,
                };
                if file.try_lock().is_err() {
                    return false;
                }
                if !is_same_file_path(&file, lpath) {
                    continue;
                }
                let (raw, age) = read_locked_file_state(&mut file);
                let reclaimed_attempts = match parse_prewarm_lock_state(&raw) {
                    PrewarmLockState::Spawning { prev_attempts, .. } => age
                        .is_some_and(|d| d >= ttls.spawn_handoff)
                        .then_some(prev_attempts),
                    PrewarmLockState::Running { prev_attempts } => {
                        // Exclusive OS lock succeeded, so the prior runner exited/crashed.
                        Some(prev_attempts)
                    }
                    PrewarmLockState::Failed { attempts } => age
                        .is_some_and(|d| d >= ttls.fail_backoff_for(attempts))
                        .then_some(attempts),
                    PrewarmLockState::LegacyOrEmpty => {
                        age.is_some_and(|d| d >= ttls.legacy_stale).then_some(0)
                    }
                };
                let Some(prev_attempts) = reclaimed_attempts else {
                    return false;
                };
                let spawning_banner = format_prewarm_spawning_banner(token, prev_attempts);
                if rewrite_locked_file(&mut file, &spawning_banner).is_err() {
                    return false;
                }
                let _ = file.unlock();
                return true;
            }
            Err(_) => return false,
        }
    }
    false
}

fn release_spawn_reservation_if_matching(lpath: &Path, token: &str) {
    let Ok(mut file) = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(lpath)
    else {
        return;
    };
    if file.try_lock().is_err() || !is_same_file_path(&file, lpath) {
        return;
    }
    let (raw, _) = read_locked_file_state(&mut file);
    if matches!(
        parse_prewarm_lock_state(&raw),
        PrewarmLockState::Spawning { token: cur, .. } if cur == token
    ) {
        #[cfg(unix)]
        {
            let _ = std::fs::remove_file(lpath);
            drop(file);
        }
        #[cfg(not(unix))]
        {
            let _ = file.unlock();
            drop(file);
            let _ = std::fs::remove_file(lpath);
        }
    }
}

fn spawn_prewarm_if_unlocked(canon: &Path, lpath: &Path) {
    if cfg!(test) {
        return;
    }
    let token = next_prewarm_lock_token();
    if !try_reserve_prewarm_spawn(lpath, &token) {
        return;
    }
    if let Ok(exe) = std::env::current_exe() {
        let mut cmd = Command::new(exe);
        cmd.arg("prewarm")
            .arg("--root")
            .arg(canon)
            .env(PREWARM_LOCK_TOKEN_ENV, &token)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        olem_proto::configure_no_window_std(&mut cmd, true);
        if cmd.spawn().is_err() {
            release_spawn_reservation_if_matching(lpath, &token);
        }
    } else {
        release_spawn_reservation_if_matching(lpath, &token);
    }
}

fn is_cache_newer_than_git_state(cache_path: &Path, git_dir: &Path) -> bool {
    let Ok(cache_mtime) = std::fs::metadata(cache_path).and_then(|m| m.modified()) else {
        return false;
    };
    for p in [git_dir.join("index"), git_dir.join("HEAD")] {
        if let Ok(m) = std::fs::metadata(&p).and_then(|x| x.modified())
            && m > cache_mtime
        {
            return false;
        }
    }
    true
}

fn atty_stdin() -> bool {
    use std::io::IsTerminal;
    std::io::stdin().is_terminal()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn exec_sink_interleaves_whole_lines_and_keeps_head_plus_tail_within_stream_cap() {
        assert_eq!(EXEC_STREAM_HEAD_BYTES, 128 * 1024);
        assert_eq!(EXEC_STREAM_TAIL_BYTES, 896 * 1024);
        assert_eq!(EXEC_STREAM_HEAD_BYTES + EXEC_STREAM_TAIL_BYTES, 1024 * 1024);
        assert_eq!(MAX_EXEC_TEE_BYTES, 16 * 1024 * 1024);

        let dir = tempdir().unwrap();
        let tee_path = dir.path().join("tee").join("last-fail.log");
        let mut sink = ExecSink::new(&tee_path);
        sink.push(0, b"out one\nout par");
        sink.push(1, b"err one\nerr par");
        sink.push(0, b"tial\n");
        sink.end_stream(1);
        sink.end_stream(0);
        let (small_combined, small_tee) = sink.finish();
        assert!(small_tee);
        assert_eq!(small_combined, "out one\nerr one\nout partial\nerr par\n");

        // Flood stdout past 1 MiB: early root-cause error in 128 KiB head AND late error in 896 KiB tail survive!
        let tee_path2 = dir.path().join("tee").join("flood.log");
        let mut flood_sink = ExecSink::new(&tee_path2);
        let early_err = "error[E0308]: early root cause in src/core.rs:12\n";
        flood_sink.push(0, early_err.as_bytes());
        let filler = format!("{}\n", "x".repeat(1023));
        for _ in 0..1400 {
            flood_sink.push(0, filler.as_bytes());
        }
        let late_err = "test final::summary ... FAILED\n";
        flood_sink.push(0, late_err.as_bytes());
        flood_sink.push_notice("[notice]\n");
        let (combined, tee_written) = flood_sink.finish();

        assert!(tee_written);
        assert!(
            combined.starts_with(early_err),
            "head root-cause must survive"
        );
        assert!(
            combined.contains("[olem exec: omitted "),
            "middle omission marker expected"
        );
        assert!(
            combined.ends_with(&format!("{late_err}[notice]\n")),
            "tail failure + notice must survive"
        );
        assert!(
            combined.len() <= EXEC_STREAM_HEAD_BYTES + EXEC_STREAM_TAIL_BYTES + 256,
            "stream capture exceeded 1 MiB cap: {}",
            combined.len()
        );
    }

    #[test]
    fn exec_tee_caps_disk_writes_at_max_limit() {
        let dir = tempdir().unwrap();
        let tee_path = dir.path().join("tee").join("capped.log");
        let cap = 2048;
        let mut sink = ExecSink::new_with_limits(&tee_path, 256, 512, cap);
        let line = format!("{}\n", "a".repeat(127));
        for _ in 0..64 {
            sink.push(0, line.as_bytes());
        }
        sink.push_notice("[timeout]\n");
        let (_combined, tee_written) = sink.finish();
        assert!(tee_written);
        let bytes = std::fs::read(&tee_path).unwrap();
        assert!(
            bytes.len() <= cap,
            "ExecTee wrote {} bytes, exceeding cap {cap}",
            bytes.len()
        );
        let text = String::from_utf8_lossy(&bytes);
        assert!(
            text.contains("raw failure tee truncated at 16 MiB limit"),
            "expected truncation notice in capped tee: {text:?}"
        );
    }

    #[test]
    fn exec_tee_redacts_secrets_before_persisting_failure_log() {
        let dir = tempfile::tempdir().unwrap();
        let tee_path = dir.path().join("tee").join("secret.log");
        let mut sink = ExecSink::new_with_limits(&tee_path, 4096, 4096, 4096);
        sink.push(0, b"API_KEY=sk-test-secret-123\npassword: plain-secret\n");
        sink.push_notice("\n[olem exec] command failed\n");
        let _ = sink.finish();
        let text = std::fs::read_to_string(&tee_path).unwrap();
        assert!(
            !text.contains("sk-test-secret-123"),
            "tee leaked API key: {text:?}"
        );
        assert!(
            !text.contains("plain-secret"),
            "tee leaked password: {text:?}"
        );
        assert!(
            text.contains(olem_firewall::REDACTED_MARKER),
            "tee was not redacted: {text:?}"
        );
    }

    #[test]
    fn log_tail_context_strips_synthetic_prefixes_and_redacts_split_secrets() {
        // 1. Bearer context with benign tail -> synthetic `Bearer` MUST NOT leak!
        let mut ctx_bearer = LogTailContext::default();
        ctx_bearer.observe_evicted_line("Authorization: Bearer\n");
        let out_benign = redact_tail_with_context(&ctx_bearer, "normal output line\n");
        assert_eq!(out_benign, "normal output line\n");
        assert!(!out_benign.contains("Bearer"));

        // 2. Bearer context with continuation token -> token redacted AND synthetic `Bearer` stripped!
        let out_token = redact_tail_with_context(
            &ctx_bearer,
            "  eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9_secret\nok\n",
        );
        assert!(!out_token.contains("Bearer"), "{out_token:?}");
        assert!(!out_token.contains("eyJhbGci"), "{out_token:?}");
        assert!(
            out_token.contains(olem_firewall::REDACTED_MARKER),
            "{out_token:?}"
        );
        assert!(out_token.ends_with("ok\n"), "{out_token:?}");

        // 3. Diff + YAML block scalar context -> continuation secret redacted AND synthetic `@@ -1 +1 @@` + `password: |` stripped!
        let mut ctx_yaml = LogTailContext::default();
        ctx_yaml.observe_evicted_line("@@ -1,4 +1,6 @@\n");
        ctx_yaml.observe_evicted_line("+  password: |\n");
        ctx_yaml.observe_evicted_line("+    evicted_line_one\n");
        let out_yaml = redact_tail_with_context(
            &ctx_yaml,
            "+    super_secret_continuation_value\n+  port: 5432\n",
        );
        assert!(!out_yaml.contains("@@ -1 +1 @@"), "{out_yaml:?}");
        assert!(!out_yaml.contains("password: |"), "{out_yaml:?}");
        assert!(
            !out_yaml.contains("super_secret_continuation_value"),
            "{out_yaml:?}"
        );
        assert!(
            out_yaml.contains(&format!("+    {}", olem_firewall::REDACTED_MARKER)),
            "{out_yaml:?}"
        );
        assert!(out_yaml.contains("+  port: 5432\n"), "{out_yaml:?}");

        // 4. Diff-only context with normal tail -> synthetic `@@ -1 +1 @@` MUST NOT leak!
        let mut ctx_diff = LogTailContext::default();
        ctx_diff.observe_evicted_line("@@ -10,2 +10,3 @@\n");
        ctx_diff.observe_evicted_line("+plain line\n");
        let out_diff = redact_tail_with_context(&ctx_diff, "+still plain\n");
        assert_eq!(out_diff, "+still plain\n");
        assert!(!out_diff.contains("@@ -1 +1 @@"));

        // 5a. End-to-end ExecSink truncation when YAML secret header lives in `head` and middle is omitted:
        // tail continuation secret is still redacted AND synthetic `@@ -1 +1 @@` never leaks!
        let dir = tempdir().unwrap();
        let mut sink = ExecSink::new_with_limits(&dir.path().join("t1.log"), 64, 128, 4096);
        sink.push(0, b"early error marker\n");
        sink.push(0, b"@@ -1,4 +1,6 @@\n");
        sink.push(0, b"+  password: |\n");
        sink.push(
            0,
            b"+    evicted_secret_1_padding_padding_padding_padding_padding\n",
        );
        sink.push(
            0,
            b"+    evicted_secret_2_padding_padding_padding_padding_padding\n",
        );
        sink.push(0, b"+    surviving_tail_secret_value\n");
        sink.push(0, b"+  port: 8080\n");
        let (combined, _) = sink.finish();
        assert!(combined.contains("early error marker"));
        assert!(
            !combined.contains("surviving_tail_secret_value"),
            "{combined}"
        );
        assert!(!combined.contains("@@ -1 +1 @@"), "{combined}");
        assert!(
            combined.contains(olem_firewall::REDACTED_MARKER),
            "{combined}"
        );

        // 5b. End-to-end ExecSink truncation when `@@ -1,4 +1,6 @@` and `+  password: |` were evicted in middle:
        // tail continuation secret is redacted AND neither `@@ -1 +1 @@` nor `password: |` leaks!
        let mut sink2 = ExecSink::new_with_limits(&dir.path().join("t2.log"), 32, 96, 4096);
        sink2.push(0, b"early error marker line 1\n");
        sink2.push(0, b"@@ -1,4 +1,6 @@\n");
        sink2.push(0, b"+  password: |\n");
        sink2.push(
            0,
            b"+    evicted_middle_secret_padding_padding_padding_padding\n",
        );
        sink2.push(0, b"+    surviving_tail_secret_value_two\n");
        sink2.push(0, b"+  port: 9090\n");
        let (combined2, _) = sink2.finish();
        assert!(combined2.contains("early error marker line 1"));
        assert!(
            !combined2.contains("surviving_tail_secret_value_two"),
            "{combined2}"
        );
        assert!(!combined2.contains("@@ -1 +1 @@"), "{combined2}");
        assert!(!combined2.contains("password: |"), "{combined2}");
        assert!(
            combined2.contains(olem_firewall::REDACTED_MARKER),
            "{combined2}"
        );
    }

    #[test]
    fn sync_commands_bypass_tokio_and_status_stop_use_current_thread_runtime() {
        let sync_cases = [
            Commands::ExecSlice {
                root: PathBuf::from("."),
                path: "a.rs".into(),
                line: 1,
                var: None,
            },
            Commands::Setup {
                host: vec![],
                all: false,
                yes: false,
                mode: Some(CliMode::Full),
                policy: Default::default(),
                binary: None,
                dsh_profile: None,
                dsh_home: None,
                disable_conflicts: false,
                dry_run: true,
                json: true,
            },
            Commands::Install {
                host: CliHost::Claude,
                target_dir: None,
                global: false,
                repo_root: None,
                binary: None,
                mode: Some(CliMode::Full),
                policy: Default::default(),
                dsh_profile: None,
                dsh_home: None,
                dry_run: true,
            },
            Commands::Uninstall {
                host: vec![CliHost::Claude],
                all: false,
                yes: false,
                target_dir: None,
                global: false,
                dsh_profile: None,
                dsh_home: None,
                dry_run: true,
                json: true,
            },
            Commands::Update {
                version: "latest".to_string(),
                repo: update::DEFAULT_REPO.to_string(),
                check: true,
                force: false,
                no_refresh: false,
                mode: None,
                binary: None,
                from_archive: None,
                sha256_file: None,
                dry_run: true,
                json: true,
            },
            Commands::AuditLicenses {
                workspace_root: PathBuf::from("."),
                write_notices: None,
                json: true,
            },
        ];
        for cmd in &sync_cases {
            assert!(is_sync_command(cmd), "expected sync dispatch for {cmd:?}");
        }

        let status_cmd = Commands::Status {
            root: PathBuf::from("."),
            socket: None,
            op: None,
            diagnose: false,
        };
        let stop_cmd = Commands::Stop {
            root: PathBuf::from("."),
            socket: None,
        };
        assert!(!is_sync_command(&status_cmd));
        assert!(!is_sync_command(&stop_cmd));
        assert!(uses_current_thread_runtime(&status_cmd));
        assert!(uses_current_thread_runtime(&stop_cmd));
    }

    #[tokio::test]
    async fn session_start_l0_cache_serves_linked_worktree_and_invalidates_on_editor_save() {
        let dir = tempdir().unwrap();
        let main_ws = dir.path().join("main");
        let linked_ws = dir.path().join("linked-wt");
        std::fs::create_dir_all(main_ws.join("src")).unwrap();

        Command::new("git")
            .args(["init", "-q"])
            .current_dir(&main_ws)
            .status()
            .unwrap();
        Command::new("git")
            .args(["config", "user.name", "T"])
            .current_dir(&main_ws)
            .status()
            .unwrap();
        Command::new("git")
            .args(["config", "user.email", "t@t"])
            .current_dir(&main_ws)
            .status()
            .unwrap();
        std::fs::write(
            main_ws.join("src/lib.rs"),
            "pub fn original_symbol_alpha() -> i32 { 1 }\n",
        )
        .unwrap();
        Command::new("git")
            .args(["add", "."])
            .current_dir(&main_ws)
            .status()
            .unwrap();
        Command::new("git")
            .args(["commit", "-q", "-m", "init"])
            .current_dir(&main_ws)
            .status()
            .unwrap();
        Command::new("git")
            .args([
                "worktree",
                "add",
                "-q",
                "-b",
                "wt-b",
                linked_ws.to_str().unwrap(),
            ])
            .current_dir(&main_ws)
            .status()
            .unwrap();

        assert!(linked_ws.join(".git").is_file());

        // Prewarm both main and linked worktrees via OlemEngine
        let engine = OlemEngine::open(&main_ws).unwrap();
        engine.index_worktree(&main_ws).await.unwrap();
        engine.index_worktree(&linked_ws).await.unwrap();
        engine.shutdown().await;

        // 1. Linked worktree (`.git` file) hits its prewarmed L0 cache cleanly!
        let wt_id = discover_repo_fast(&linked_ws);
        assert!(wt_id.l0_cache_path().exists());
        let warm_linked = read_or_build_l0_with_async_prewarm(&linked_ws);
        assert!(warm_linked.contains("original_symbol_alpha"));

        // 2. Simulate external IDE/editor saving a renamed function in main worktree (without git add or olem_apply)!
        std::fs::write(
            main_ws.join("src/lib.rs"),
            "pub fn renamed_by_editor_beta(x: i32) -> i32 { x + 99 }\n",
        )
        .unwrap();

        let refreshed_main = read_or_build_l0_with_async_prewarm(&main_ws);
        assert!(
            refreshed_main.contains("renamed_by_editor_beta"),
            "SessionStart must detect external editor save and refresh L0 symbols; got:\n{refreshed_main}"
        );
        assert!(!refreshed_main.contains("original_symbol_alpha"));
    }

    #[test]
    fn session_start_ignores_legacy_root_header_l0_cache() {
        let dir = tempdir().unwrap();
        let ws = dir.path().join("ws");
        std::fs::create_dir_all(ws.join("src")).unwrap();
        Command::new("git")
            .args(["init", "-q"])
            .current_dir(&ws)
            .status()
            .unwrap();
        std::fs::write(
            ws.join("src/lib.rs"),
            "pub fn legacy_probe() -> i32 { 1 }\n",
        )
        .unwrap();
        let repo = discover_repo_fast(&ws);
        let cache = repo.l0_cache_path();
        std::fs::create_dir_all(cache.parent().unwrap()).unwrap();
        std::fs::write(&cache, "[olem L0 map] root=/x toolchain=cargo files=1\n").unwrap();
        let (rendered, _, _) = read_or_build_l0_with_deferred_prewarm(&ws);
        assert!(!rendered.contains("root="), "{rendered}");
        assert!(
            rendered.starts_with("[olem L0 map] toolchain="),
            "{rendered}"
        );
    }

    #[test]
    fn pre_tool_use_bash_rewrite_preserves_extra_fields_and_skips_compound_commands() {
        let exe = Path::new("/usr/local/bin/olem");
        let root = Path::new("/tmp/repo");

        let mut input = serde_json::Map::new();
        input.insert(
            "command".into(),
            Value::String("cargo test --all-targets".into()),
        );
        input.insert(
            "description".into(),
            Value::String("Run full test suite".into()),
        );
        input.insert("timeout".into(), Value::from(120000));

        let out = rewrite_bash_for_olem(exe, root, &input).expect("should rewrite cargo test");
        let updated = &out["hookSpecificOutput"]["updatedInput"];
        assert_eq!(
            updated["command"].as_str().unwrap(),
            "\"/usr/local/bin/olem\" exec --root \"/tmp/repo\" --cwd . -- cargo test --all-targets"
        );
        assert_eq!(
            updated["description"].as_str().unwrap(),
            "Run full test suite"
        );
        assert_eq!(updated["timeout"].as_u64().unwrap(), 120000);
        assert!(
            out["hookSpecificOutput"]
                .get("permissionDecision")
                .is_none(),
            "PreToolUse must NOT force permissionDecision=allow"
        );

        // Maven / Gradle / CTest commands must also rewrite cleanly to `olem exec`
        for extra_cmd in [
            "mvn test -Dtest=OrderServiceTest",
            "./mvnw test -B",
            "gradle test --tests '*OrderTest'",
            "./gradlew test --no-daemon",
            "ctest --test-dir build --output-on-failure",
        ] {
            let mut m = serde_json::Map::new();
            m.insert("command".into(), Value::String(extra_cmd.into()));
            let out = rewrite_bash_for_olem(exe, root, &m)
                .unwrap_or_else(|| panic!("should rewrite '{extra_cmd}'"));
            let rewritten_cmd = out["hookSpecificOutput"]["updatedInput"]["command"]
                .as_str()
                .unwrap();
            assert_eq!(
                rewritten_cmd,
                format!("\"/usr/local/bin/olem\" exec --root \"/tmp/repo\" --cwd . -- {extra_cmd}")
            );
        }

        // Compound, different-dir cd, filtering/side-effect pipes, or arbitrary commands must NOT be rewritten
        for skipped in [
            "cargo test && echo done",
            "cd \"/tmp/repo\" && cargo test --workspace 2>&1",
            "cargo test 2>&1",
            "cargo test | head -n 20",
            "cargo test 2>&1 | tail -80",
            "cargo test --workspace 2>&1 | tail -n 60",
            "cargo test | grep FAILED",
            "cargo test | tee test.log",
            "cargo test | tail -f test.log",
            "cargo test | head -n 20 extra_file.txt",
            "cd /other/repo && cargo test",
            "git status --short",
            "ls -la",
            "olem exec -- cargo test",
            "pytest $(whoami)",
        ] {
            let mut m = serde_json::Map::new();
            m.insert("command".into(), Value::String(skipped.into()));
            assert!(
                rewrite_bash_for_olem(exe, root, &m).is_none(),
                "command '{skipped}' must not be rewritten"
            );
        }
    }

    #[tokio::test]
    async fn cli_edits_without_an_owner_do_not_seed_an_agent_digest() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        std::fs::write(root.join("demo.rs"), "pub fn v() -> i32 { 1 }\n").unwrap();
        let engine = OlemEngine::open(root).unwrap();
        let resp = engine.apply(serde_json::from_value(json!({"edits":[{"path":"demo.rs","target":"pub fn v() -> i32 { 1 }","replacement":"pub fn v() -> i32 { 2 }"}]})).unwrap()).await.unwrap();
        assert_eq!(resp.edit_status, olem_proto::EditStatus::Committed);
        engine.shutdown().await;
        let session = olem_host::session::Session::new(&discover_repo_fast(root), "pi", "A");
        assert_eq!(
            session
                .start(olem_host::session::StartKind::Restore)
                .unwrap(),
            ""
        );
    }

    #[tokio::test]
    async fn session_start_l0_refreshes_365_to_366_files_immediately() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        Command::new("git")
            .args(["init", "-q"])
            .current_dir(root)
            .status()
            .unwrap();
        for i in 0..365 {
            std::fs::write(
                root.join(format!("src/mod_{i:03}.rs")),
                format!("pub fn m{i}() -> i32 {{ {i} }}\n"),
            )
            .unwrap();
        }
        let engine = OlemEngine::open(root).unwrap();
        engine.index_worktree(root).await.unwrap();
        engine.shutdown().await;

        let first = read_or_build_l0_with_async_prewarm(root);
        assert!(
            first.contains("files=365"),
            "expected files=365, got:\n{first}"
        );

        std::fs::write(
            root.join("src/mod_365_added.rs"),
            "pub fn m365() -> i32 { 365 }\n",
        )
        .unwrap();
        let second = read_or_build_l0_with_async_prewarm(root);
        assert!(
            second.contains("files=366"),
            "adding 366th file must invalidate L0 cache immediately, got:\n{second}"
        );
    }

    #[test]
    fn prewarm_lock_enforces_mutual_exclusion_and_success_cleanup() {
        let dir = tempdir().unwrap();
        let wt_lock = dir.path().join("prewarm-12345678.lock");
        let legacy_lock = dir.path().join("prewarm.lock");
        std::fs::write(&legacy_lock, "").unwrap();

        let mut lock = PrewarmLock::try_acquire_for_run(&wt_lock, None)
            .unwrap()
            .expect("first manual prewarm must acquire lock");
        let (content, _) = read_locked_file_state(&mut lock.file);
        assert!(content.starts_with("running pid="), "unexpected: {content}");

        // Concurrent manual run and hook spawn reservation must both skip without deleting the lock.
        assert!(
            PrewarmLock::try_acquire_for_run(&wt_lock, None)
                .unwrap()
                .is_none()
        );
        assert!(!try_reserve_prewarm_spawn(&wt_lock, "tok-busy"));
        assert!(wt_lock.exists());
        assert!(legacy_lock.exists());

        lock.finish_success(&legacy_lock);
        assert!(!wt_lock.exists(), "success must delete wt_lock");
        assert!(!legacy_lock.exists(), "success must delete legacy_lock");
    }

    #[test]
    fn prewarm_lock_failure_preserves_lock_and_applies_hook_backoff_while_allowing_manual_retry() {
        let dir = tempdir().unwrap();
        let wt_lock = dir.path().join("prewarm-abcdef01.lock");
        let legacy_lock = dir.path().join("prewarm.lock");
        std::fs::write(&legacy_lock, "").unwrap();

        let lock = PrewarmLock::try_acquire_for_run(&wt_lock, None)
            .unwrap()
            .expect("acquire initial lock");
        lock.finish_failure("database is locked");

        // Failure must keep both lock files and record the failure state.
        assert!(wt_lock.exists(), "failure must keep wt_lock");
        assert!(legacy_lock.exists(), "failure must keep legacy_lock");
        let failed_body = std::fs::read_to_string(&wt_lock).unwrap();
        assert!(
            failed_body.starts_with("failed attempts=1 ts=")
                && failed_body.contains("database is locked"),
            "unexpected failure lock body: {failed_body}"
        );

        let backdate = |secs: u64| {
            let f = std::fs::OpenOptions::new()
                .write(true)
                .open(&wt_lock)
                .unwrap();
            f.set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(secs))
                .unwrap();
        };

        // Bounded backoff schedule: 10s -> 30s -> 60s (cap).
        let ttls = PrewarmLockTtls::default();
        assert_eq!(ttls.fail_backoff_for(1), std::time::Duration::from_secs(10));
        assert_eq!(ttls.fail_backoff_for(2), std::time::Duration::from_secs(30));
        assert_eq!(ttls.fail_backoff_for(3), std::time::Duration::from_secs(60));
        assert_eq!(ttls.fail_backoff_for(9), std::time::Duration::from_secs(60));

        // Attempt 1 -> blocked before 10s, allowed after 10s.
        assert!(!try_reserve_prewarm_spawn_with_ttls(
            &wt_lock,
            "tok-too-soon",
            ttls
        ));
        backdate(12);
        assert!(try_reserve_prewarm_spawn_with_ttls(
            &wt_lock,
            "tok-retry-1",
            ttls
        ));
        // Another manual run sees the fresh spawning handoff and skips.
        assert!(
            PrewarmLock::try_acquire_for_run_with_ttls(&wt_lock, None, ttls)
                .unwrap()
                .is_none()
        );
        // The spawned child with matching token claims ownership and escalates to attempts=2 on failure.
        let child_lock =
            PrewarmLock::try_acquire_for_run_with_ttls(&wt_lock, Some("tok-retry-1"), ttls)
                .unwrap()
                .expect("spawned child with matching token must claim lock");
        child_lock.finish_failure("attempt to write a readonly database");
        let body2 = std::fs::read_to_string(&wt_lock).unwrap();
        assert!(
            body2.starts_with("failed attempts=2 ts="),
            "expected escalated attempts=2, got: {body2}"
        );

        // Attempt 2 -> 30s backoff: blocked at 15s, allowed at 35s.
        backdate(15);
        assert!(!try_reserve_prewarm_spawn_with_ttls(
            &wt_lock,
            "tok-2-early",
            ttls
        ));
        backdate(35);
        assert!(try_reserve_prewarm_spawn_with_ttls(
            &wt_lock,
            "tok-retry-2",
            ttls
        ));
        let child_lock2 =
            PrewarmLock::try_acquire_for_run_with_ttls(&wt_lock, Some("tok-retry-2"), ttls)
                .unwrap()
                .expect("second spawned retry must claim lock");
        child_lock2.finish_failure("attempt to write a readonly database");
        let body3 = std::fs::read_to_string(&wt_lock).unwrap();
        assert!(
            body3.starts_with("failed attempts=3 ts="),
            "expected escalated attempts=3, got: {body3}"
        );

        // Attempt 3+ -> capped at 60s: blocked at 45s, allowed at 65s.
        backdate(45);
        assert!(!try_reserve_prewarm_spawn_with_ttls(
            &wt_lock,
            "tok-3-early",
            ttls
        ));
        backdate(65);
        assert!(try_reserve_prewarm_spawn_with_ttls(
            &wt_lock,
            "tok-retry-3",
            ttls
        ));
        let child_lock3 =
            PrewarmLock::try_acquire_for_run_with_ttls(&wt_lock, Some("tok-retry-3"), ttls)
                .unwrap()
                .expect("third spawned retry must claim lock");
        child_lock3.finish_failure("still readonly");

        // Manual retry immediately after failure must NOT wait for hook backoff, and success resets lock.
        let manual_retry = PrewarmLock::try_acquire_for_run_with_ttls(&wt_lock, None, ttls)
            .unwrap()
            .expect("manual prewarm must retry immediately after failure");
        manual_retry.finish_success(&legacy_lock);
        assert!(!wt_lock.exists());
        assert!(!legacy_lock.exists());
    }

    #[test]
    fn prewarm_lock_respects_fresh_legacy_lock_and_reclaims_stale_or_crashed_running() {
        let dir = tempdir().unwrap();
        let wt_lock = dir.path().join("prewarm-deadbeef.lock");

        // Fresh empty lock (e.g. `touch` or legacy hook) must be respected without deletion.
        std::fs::write(&wt_lock, "").unwrap();
        assert!(
            PrewarmLock::try_acquire_for_run(&wt_lock, None)
                .unwrap()
                .is_none()
        );
        assert!(!try_reserve_prewarm_spawn(&wt_lock, "tok-legacy-fresh"));
        assert!(wt_lock.exists());

        // Stale (>60s) empty lock is reclaimed.
        let f = std::fs::OpenOptions::new()
            .write(true)
            .open(&wt_lock)
            .unwrap();
        f.set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(120))
            .unwrap();
        drop(f);
        let reclaimed = PrewarmLock::try_acquire_for_run(&wt_lock, None)
            .unwrap()
            .expect("stale legacy lock must be reclaimed");
        // Drop without finish_success/finish_failure to simulate SIGKILL crash (leaves `running` unlocked).
        drop(reclaimed);
        assert!(wt_lock.exists());

        // Crashed `running` lock (OS lock released) is reclaimed immediately by both hook and manual runs.
        assert!(try_reserve_prewarm_spawn(&wt_lock, "tok-after-crash"));
        release_spawn_reservation_if_matching(&wt_lock, "tok-after-crash");
        assert!(!wt_lock.exists());
    }

    #[tokio::test]
    async fn session_start_l0_warm_hit_schedules_retry_when_failed_prewarm_lock_remains() {
        let dir = tempdir().unwrap();
        let root = dir.path().join("warm-retry-repo");
        std::fs::create_dir_all(root.join("src")).unwrap();
        Command::new("git")
            .args(["init", "-q"])
            .current_dir(&root)
            .status()
            .unwrap();
        std::fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"warm_retry\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(root.join("src/lib.rs"), "pub fn ok() -> u64 { 1 }\n").unwrap();

        let engine = OlemEngine::open(&root).unwrap();
        engine.index_worktree(&root).await.unwrap();
        engine.shutdown().await;

        let (_, repo, pending_clean) = read_or_build_l0_with_deferred_prewarm(&root);
        assert!(
            pending_clean.is_none(),
            "clean warm cache without lock should not schedule prewarm"
        );

        let wt_lock = repo
            .olem_data_dir()
            .join(format!("prewarm-{}.lock", &repo.worktree_id[..8]));
        std::fs::write(&wt_lock, "failed ts=1 err=database is locked\n").unwrap();

        let (_, _, pending_with_failed_lock) = read_or_build_l0_with_deferred_prewarm(&root);
        assert_eq!(
            pending_with_failed_lock.as_ref().map(|(_, p)| p.as_path()),
            Some(wt_lock.as_path()),
            "warm cache with preserved failed prewarm lock must keep scheduling deferred retry"
        );
    }
}

#[cfg(test)]
mod malloc_reexec_tests {
    use super::needs_malloc_reexec;
    use std::ffi::OsStr;

    #[test]
    fn reexec_only_for_daemon_and_mcp_when_env_unset() {
        assert!(needs_malloc_reexec(Some("daemon"), None));
        assert!(needs_malloc_reexec(Some("mcp"), None));
        assert!(!needs_malloc_reexec(Some("daemon"), Some(OsStr::new("0"))));
        assert!(!needs_malloc_reexec(Some("mcp"), Some(OsStr::new("1"))));
        assert!(!needs_malloc_reexec(Some("verify"), None));
        assert!(!needs_malloc_reexec(Some("__code-mode-worker"), None));
        assert!(!needs_malloc_reexec(None, None));
    }

    #[test]
    fn cli_failure_exit_code_preserves_nonzero_and_never_wraps_to_zero() {
        assert_eq!(super::cli_failure_exit_code(7), 7);
        assert_eq!(super::cli_failure_exit_code(101), 101);
        assert_eq!(super::cli_failure_exit_code(0), 1);
        assert_eq!(super::cli_failure_exit_code(-1), 1);
        if !cfg!(windows) {
            assert_eq!(super::cli_failure_exit_code(256), 1);
        }
    }
}
