mod gain;
mod integrations;
use olem_cli::{doctor, migration, projects, statistics::standalone_bash_command, update};
mod setup_ui;
#[cfg(test)]
#[path = "../../test-support/cache.rs"]
mod test_cache;
#[cfg(test)]
#[path = "../../test-support/git.rs"]
mod test_git;

use anyhow::{Context, Result};
use clap::{
    ArgGroup, Parser, Subcommand,
    builder::{NonEmptyStringValueParser, PossibleValuesParser, TypedValueParser},
};
use olem_firewall::{LogTailContext, redact_tail_with_context};
use olem_graph::{build_l0_map_fast, compute_worktree_l0_stamp};
use olem_host::{
    ConflictSeverity, DaemonClient, DaemonServer, GlobalHostPaths, InstallOptions, OlemEngine,
    detect_host_statuses, detect_workspace_host_statuses, disable_hard_conflicts,
    find_olem_in_path, install_agy, install_claude, install_codex, install_dsh,
    install_dsh_with_profile, install_pi, run_stdio_mcp_with_options, scan_host_conflicts,
    uninstall_agy, uninstall_agy_global, uninstall_claude, uninstall_claude_global,
    uninstall_codex, uninstall_codex_global, uninstall_dsh_global, uninstall_pi,
    uninstall_pi_global,
};
use olem_host::{InstallPolicy, RulePolicy, installer};
use olem_proto::{
    ApplyRequest, DaemonRequest, DaemonResponse, DecodedFile, ExploreQuery, ExploreRequest,
    GrammarId, HostKind, OlemMode, VerifyRequest, VerifyScope, audit_cargo_metadata, discover_repo,
    discover_repo_fast, render_third_party_notices,
};
use serde::de::{
    DeserializeOwned,
    value::{Error as ChoiceError, StrDeserializer},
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

const HOSTS: [&str; 5] = ["claude", "codex", "agy", "dsh", "pi"];
const MODES: [&str; 2] = ["lite", "full"];

fn parse_choice<T: DeserializeOwned>(value: &str) -> Result<T, ChoiceError> {
    T::deserialize(StrDeserializer::new(value))
}

// Reuse the protocol enum names while retaining clap's help and suggestions.
fn choices<T: DeserializeOwned + Clone + Send + Sync + 'static>(
    names: impl IntoIterator<Item = &'static str>,
) -> impl TypedValueParser<Value = T> {
    PossibleValuesParser::new(names).try_map(|value| parse_choice(&value))
}

// Older hosts launch `mcp` and older updaters refresh hosts via `setup` with the saved name.
fn installed_mode_choices() -> impl TypedValueParser<Value = OlemMode> {
    let [lite, full] = MODES.map(clap::builder::PossibleValue::new);
    PossibleValuesParser::new([lite, full.alias("ultra")]).try_map(|value| parse_choice(&value))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum HookEvent {
    #[value(alias = "sessionstart")]
    SessionStart,
    #[value(alias = "sessionend")]
    SessionEnd,
    #[value(alias = "pretooluse")]
    PreToolUse,
    #[value(alias = "posttooluse")]
    PostToolUse,
    #[value(alias = "preinvocation")]
    PreInvocation,
    #[value(alias = "clearreads")]
    ClearReads,
    #[value(alias = "precompact")]
    PreCompact,
}

fn mcp_host_choices() -> impl TypedValueParser<Value = HostKind> {
    choices(
        ["auto"]
            .into_iter()
            .chain(HOSTS)
            .chain(["codebuddy", "kimi", "qoder", "custom"]),
    )
}

fn hook_host(name: &str) -> Result<HostKind, ChoiceError> {
    match name {
        "antigravity" => Ok(HostKind::Agy),
        "custom" => Err(serde::de::Error::custom("custom supports MCP only")),
        _ => parse_choice(name),
    }
}

#[derive(clap::Args, Debug, Default, Clone)]
struct PolicyArgs {
    /// Workflow guidance. New installs prefer Olem while allowing independent checks.
    #[arg(long, value_parser = choices::<RulePolicy>(["strict", "prefer", "off"]), conflicts_with = "no_rules")]
    rules: Option<RulePolicy>,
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

fn setup_hosts() -> impl TypedValueParser<Value = HostKind> {
    choices(HOSTS.into_iter().chain(installer::clients::PRODUCTS))
}

impl PolicyArgs {
    fn resolve(
        &self,
        host: HostKind,
        dir: &Path,
        mode: Option<OlemMode>,
        statuses: &[olem_host::DetectedHostInfo],
        claude_mcp: &Path,
    ) -> Result<(OlemMode, InstallPolicy)> {
        let previous = statuses
            .iter()
            .find(|h| h.id == host.as_str() && h.configured);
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
            .and_then(|host| host.configured_mode.as_deref())
            .map(parse_choice)
            .transpose()?;
        let mode = mode
            .or_else(|| saved.as_ref().map(|s| s.mode))
            .or(legacy_mode)
            .unwrap_or_default();
        let mut policy = if let Some(saved) = saved {
            saved.policy
        } else if let Some(previous) = previous {
            installer::legacy_policy(host, dir, claude_mcp, previous.configured_version.is_some())?
        } else {
            InstallPolicy::default()
        };
        if self.no_rules {
            policy.rules = RulePolicy::Off;
        } else if let Some(rules) = self.rules {
            policy.rules = rules;
        }
        if self.no_rewrite || self.rewrite {
            policy.rewrite = self.rewrite;
        }
        if !matches!(host, HostKind::Claude | HostKind::Pi) {
            policy.rewrite = false;
        }
        Ok((mode, policy))
    }
}

fn global_paths(dsh_home: Option<PathBuf>) -> Result<GlobalHostPaths> {
    let mut paths = GlobalHostPaths::from_env()?;
    if let Some(dir) = dsh_home {
        paths.dsh_dir = dir;
    }
    Ok(paths)
}

// Derive the larger argument lists separately to keep the stack used while
// constructing clap's subcommand table within Windows' default stack in debug builds.
#[derive(clap::Args, Debug)]
#[group(skip)]
struct SetupArgs {
    /// Configure specific hosts globally, separated by commas.
    #[arg(long, value_parser = setup_hosts(), value_delimiter = ',')]
    host: Vec<HostKind>,
    #[command(flatten)]
    managed: integrations::ManagedArgs,
    #[command(flatten)]
    other: integrations::OtherArgs,
    /// Configure every built-in host with a known global location.
    #[arg(long, default_value_t = false)]
    all: bool,
    /// Invoked by the updater on the newly installed binary.
    #[arg(long, hide = true, conflicts_with_all = ["host", "all", "custom", "print"])]
    refresh_managed: bool,
    /// Non-interactive mode: auto-configure all detected hosts without prompting.
    #[arg(short = 'y', long, default_value_t = false)]
    yes: bool,
    #[arg(long, value_parser = installed_mode_choices())]
    mode: Option<OlemMode>,
    #[command(flatten)]
    policy: PolicyArgs,
    #[arg(long)]
    binary: Option<PathBuf>,
    #[arg(long, value_parser = olem_host::installer::parse_dsh_profile)]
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
}

#[derive(clap::Args, Debug)]
#[group(skip)]
struct ExploreArgs {
    #[arg(long, default_value = ".")]
    root: PathBuf,
    /// Read one local branch, remote-tracking ref, tag or commit without checking it out.
    #[arg(long, conflicts_with = "spill_id", value_parser = NonEmptyStringValueParser::new())]
    git_ref: Option<String>,
    /// Read or search a pinned SVN revision (number, HEAD or BASE).
    #[arg(long, conflicts_with_all = ["git_ref", "spill_id", "svn"], value_parser = NonEmptyStringValueParser::new())]
    svn_rev: Option<String>,
    /// Run a read-only SVN query (status, log, diff or cat).
    #[arg(long, conflicts_with = "git_ref", value_parser = NonEmptyStringValueParser::new())]
    svn: Vec<String>,
    /// Read path, path:start-end or path#Symbol. Repeat for multiple slices.
    #[arg(long, value_parser = NonEmptyStringValueParser::new())]
    read: Vec<String>,
    /// Search file names by glob or fuzzy name.
    #[arg(long, value_parser = NonEmptyStringValueParser::new())]
    files: Vec<String>,
    #[arg(long, value_parser = NonEmptyStringValueParser::new())]
    lexical: Vec<String>,
    #[arg(long, value_parser = NonEmptyStringValueParser::new())]
    regex: Vec<String>,
    #[arg(long, value_parser = NonEmptyStringValueParser::new())]
    ast: Vec<String>,
    #[arg(long, requires = "ast", value_parser = NonEmptyStringValueParser::new())]
    lang: Option<String>,
    #[arg(long, value_parser = NonEmptyStringValueParser::new())]
    outline: Vec<String>,
    /// Retrieve redacted chunks using the spill_id returned by exec, verify or explore.
    #[arg(long, value_parser = NonEmptyStringValueParser::new())]
    spill_id: Option<String>,
    /// Filter and rank matching chunks. Omit to read in the original order.
    #[arg(long, requires = "spill_id")]
    spill_query: Option<String>,
    /// Skip this many matching chunks (zero-based).
    #[arg(long, requires = "spill_id")]
    spill_offset: Option<usize>,
    /// Return 1 to 50 matching chunks. Defaults to 5.
    #[arg(long, requires = "spill_id", value_parser = clap::value_parser!(u8).range(1..=50))]
    spill_limit: Option<u8>,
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
    /// Run the stdio MCP server (3 tools in lite mode, 5 tools in full mode).
    Mcp {
        #[arg(long)]
        root: Option<PathBuf>,
        /// Run in multi-repository global router mode (`olem mcp --global`) for user-wide installs.
        #[arg(long, default_value_t = false)]
        global: bool,
        /// Execute in-process without auto-spawning a background daemon.
        #[arg(long, default_value_t = false)]
        direct: bool,
        #[arg(long, value_parser = installed_mode_choices(), default_value = "full")]
        mode: OlemMode,
        /// CodeBuddy, Kimi, Qoder and custom clients require --global.
        #[arg(long, value_parser = mcp_host_choices(), default_value = "auto")]
        host: HostKind,
        /// Provide workflow guidance at initialize for CodeBuddy, Kimi or Qoder without hooks.
        #[arg(long, requires = "global", value_parser = choices::<RulePolicy>(["strict", "prefer", "off"]))]
        rules: Option<RulePolicy>,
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
    /// Synchronous lifecycle hook handler (<12ms, SessionStart L0 map & PreCompact dedup reset).
    Hook {
        #[arg(value_enum, ignore_case = true)]
        event: HookEvent,
        #[arg(long, default_value = "auto", value_parser = hook_host)]
        host: HostKind,
        #[arg(long)]
        root: Option<PathBuf>,
        /// Tool set for CodeBuddy, Kimi or Qoder SessionStart (default full).
        #[arg(long, value_parser = choices::<OlemMode>(MODES))]
        mode: Option<OlemMode>,
        /// Workflow guidance for CodeBuddy, Kimi or Qoder SessionStart (default prefer).
        #[arg(long, value_parser = choices::<RulePolicy>(["strict", "prefer", "off"]))]
        rules: Option<RulePolicy>,
    },
    /// Background index & L0 cache prewarmer spawned asynchronously on cold repositories.
    Prewarm {
        #[arg(long, default_value = ".")]
        root: PathBuf,
    },
    /// Search or read source code, or retrieve a saved log by spill ID.
    #[command(group(
        ArgGroup::new("source")
            .args(["lexical", "regex", "ast", "files", "outline", "read", "spill_id", "svn"])
            .multiple(true)
            .required(true)
    ))]
    Explore(ExploreArgs),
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
        #[arg(long, value_parser = choices::<VerifyScope>(["affected", "full"]), default_value = "affected")]
        scope: VerifyScope,
        #[arg(long, value_parser = clap::builder::NonEmptyStringValueParser::new())]
        changed: Vec<String>,
        #[arg(long, value_parser = clap::builder::NonEmptyStringValueParser::new())]
        cmd: Vec<String>,
        /// Also run trusted project rules from olem.verify.json.
        #[arg(long)]
        rules: bool,
        /// Run trusted commands in the live worktree. Writes persist, including on failure.
        #[arg(long)]
        local: bool,
        #[arg(long, default_value_t = false)]
        allow_network: bool,
    },
    /// Run a command with compact non-interactive output and a redacted failure log.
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
        #[arg(long, value_parser = NonEmptyStringValueParser::new())]
        path: String,
        #[arg(long)]
        line: std::num::NonZeroUsize,
        #[arg(long, value_parser = NonEmptyStringValueParser::new())]
        var: Option<String>,
    },
    /// Migrate outdated global Olem integrations without enabling new hosts.
    Migrate {
        /// Show which hosts would migrate without changing files.
        #[arg(long)]
        dry_run: bool,
    },
    /// Global onboarding: detects installed AI coding tools and lets you interactively select which hosts to configure.
    Setup(SetupArgs),
    /// Diagnose Olem binary PATH, MCP schema budget, host integrations, and repository daemon health.
    Doctor {
        #[command(flatten)]
        scope: projects::GlobalArgs,
        #[arg(long, default_value = ".")]
        root: PathBuf,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Install Olem MCP config & managed rules into a host directory or globally (`--global`).
    Install {
        #[arg(long, value_parser = setup_hosts(), default_value = "claude")]
        host: HostKind,
        #[command(flatten)]
        managed: integrations::ManagedArgs,
        /// Return the installation plan as JSON.
        #[arg(long)]
        json: bool,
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
        #[arg(long, value_parser = choices::<OlemMode>(MODES))]
        mode: Option<OlemMode>,
        #[command(flatten)]
        policy: PolicyArgs,
        /// Optional DeepSeek Harness profile name (e.g. `web`, `desktop`, `headless`) to patch in `$DSH_HOME/profiles/<name>/cordis.patch.yml`.
        #[arg(long, value_parser = olem_host::installer::parse_dsh_profile)]
        dsh_profile: Option<String>,
        /// Optional `$DSH_HOME` directory override when `--dsh-profile` is set (defaults to `$DSH_HOME` or `~/.dsh`).
        #[arg(long)]
        dsh_home: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        dry_run: bool,
    },
    /// Uninstall Olem managed entries from hosts (interactive selector when `--host` is omitted) while preserving user customizations.
    Uninstall {
        /// Specific hosts to uninstall, separated by commas.
        #[arg(long, value_parser = setup_hosts(), value_delimiter = ',')]
        host: Vec<HostKind>,
        /// Remove a registered custom MCP host by ID.
        #[arg(long, conflicts_with_all = ["host", "all", "target_dir", "dsh_profile", "dsh_home"])]
        custom: Option<String>,
        /// Remove the custom registration without changing the host's file.
        #[arg(long, requires = "custom")]
        forget: bool,
        /// Remove registered CodeBuddy, Kimi, Qoder and custom MCP configurations.
        #[arg(long, requires = "global", conflicts_with_all = ["all", "host", "custom", "target_dir", "dsh_profile", "dsh_home"])]
        managed_only: bool,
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
        #[arg(long, value_parser = olem_host::installer::parse_dsh_profile)]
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
        #[arg(long, value_parser = choices::<OlemMode>(MODES))]
        mode: Option<OlemMode>,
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
        #[command(flatten)]
        scope: projects::GlobalArgs,
        /// Show explicit Olem requests and possible alternatives in the last 7 days.
        #[arg(long)]
        discover: bool,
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
    let mut args = std::env::args_os().skip(1);
    if args.next().is_some_and(|arg| arg == "__code-mode-worker") {
        if args.next().is_some_and(|arg| arg == "--warmup") {
            return Ok(());
        }
        return olem_sandbox::run_worker_stdio();
    }
    olem_sandbox::mark_current_exe_as_worker_host();
    let cli = Cli::parse();
    let command = cli.command;
    match &command {
        Commands::Mcp {
            root, global, host, ..
        } => {
            let workspace = (!global).then(|| {
                discover_repo_fast(root.as_deref().unwrap_or(Path::new("."))).worktree_root
            });
            migration::on_start(workspace.as_deref().map(|root| (root, *host)));
        }
        Commands::Explore(_)
        | Commands::Apply { .. }
        | Commands::Verify { .. }
        | Commands::Status { .. }
        | Commands::Exec { .. }
        | Commands::ExecSlice { .. } => migration::on_start(None),
        _ => {}
    }
    if is_sync_command(&command) {
        return run_sync_command(command);
    }
    let mut builder = if uses_current_thread_runtime(&command) {
        tokio::runtime::Builder::new_current_thread()
    } else {
        tokio::runtime::Builder::new_multi_thread()
    };
    let rt = builder
        .enable_all()
        .build()
        .context("failed to initialize tokio runtime")?;
    let mcp = matches!(command, Commands::Mcp { .. });
    let result = rt.block_on(async_main(command));
    if mcp {
        // The MCP loop already drains accepted calls. Tokio's blocking stdin
        // thread can still be waiting for a peer that closed only stdout.
        rt.shutdown_timeout(std::time::Duration::from_secs(1));
    }
    result
}

fn is_sync_command(command: &Commands) -> bool {
    matches!(
        command,
        Commands::Hook { .. }
            | Commands::ExecSlice { .. }
            | Commands::Migrate { .. }
            | Commands::Setup(_)
            | Commands::Install { .. }
            | Commands::Uninstall { .. }
            | Commands::Update { .. }
            | Commands::AuditLicenses { .. }
    )
}

fn uses_current_thread_runtime(command: &Commands) -> bool {
    matches!(
        command,
        Commands::Status { .. } | Commands::Stop { .. } | Commands::Doctor { .. }
    )
}

fn run_sync_command(command: Commands) -> Result<()> {
    match command {
        Commands::Migrate { dry_run } => migration::migrate(None, dry_run),
        Commands::Hook {
            event,
            host,
            root,
            mode,
            rules,
        } => run_sync_hook(event, host, root.as_deref(), mode, rules),
        Commands::ExecSlice {
            root,
            path,
            line,
            var,
        } => {
            let repo = discover_repo(&root);
            let abs = repo.worktree_root.join(&path);
            let canon_root = olem_proto::normalize_canon_path(&repo.worktree_root);
            let canon_abs = olem_proto::normalize_canon_path(&abs);
            let rel = olem_proto::strip_prefix_platform(&canon_abs, &canon_root)
                .with_context(|| {
                    format!(
                        "exec-slice path '{}' escapes workspace root '{}'",
                        path,
                        repo.worktree_root.display()
                    )
                })?;
            let rel_str = olem_proto::git::slash_path(&rel);
            anyhow::ensure!(
                !olem_proto::is_sensitive_path(&canon_abs),
                "exec-slice refused sensitive path '{rel_str}'"
            );
            let bytes = olem_proto::read_regular_file(&canon_abs)
                .with_context(|| format!("failed to read {}", canon_abs.display()))?;
            let text = DecodedFile::decode_text(&bytes);
            let grammar = GrammarId::from_path(&canon_abs);
            let mut slice =
                olem_graph::backward_slice(&rel_str, grammar, &text, line.get(), var.as_deref())?;
            let texts: Vec<String> = slice.lines.iter().map(|l| l.text.clone()).collect();
            let redacted = olem_firewall::redact_line_texts(&texts);
            for (entry, safe) in slice.lines.iter_mut().zip(redacted) {
                entry.text = safe;
            }
            println!("{}", serde_json::to_string_pretty(&slice)?);
            Ok(())
        }
        Commands::Setup(SetupArgs {
            host,
            managed,
            mut other,
            refresh_managed,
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
        }) => {
            let olem_mode = mode.unwrap_or_default();
            anyhow::ensure!(
                other.custom.is_some() || other.config.is_none(),
                "--config requires --custom"
            );
            if let Some(what) = other.print {
                return other.print_content(what, binary.as_deref(), olem_mode, &policy);
            }
            anyhow::ensure!(
                other.custom.is_some() || (other.format.is_none() && other.mcp_path.is_none()),
                "--format and --mcp-path require --custom or --print mcp"
            );
            managed.validate(&host, other.custom.as_deref(), all, &policy)?;
            let gpaths = global_paths(dsh_home)?;
            let host_statuses = detect_host_statuses(&gpaths);
            let interactive = !yes
                && !as_json
                && !refresh_managed
                && !all
                && host.is_empty()
                && other.custom.is_none()
                && setup_ui::is_interactive_setup_terminal();
            let request = integrations::Request {
                hosts: host,
                custom: other.custom.as_deref(),
                all,
                managed_only: refresh_managed,
                interactive,
                action: setup_ui::PromptActionMode::Install,
            };
            let Some(mut selection) =
                request.select(Some(&gpaths), &host_statuses, olem_mode.as_str())?
            else {
                return Ok(());
            };
            if selection.other {
                if !setup_ui::prompt_other(&mut other)? {
                    return Ok(());
                }
                if let Some(what) = other.print {
                    return other.print_content(what, binary.as_deref(), olem_mode, &policy);
                }
                if let Some(key) = &other.custom {
                    selection.ids.push(installer::managed::custom_id(key)?);
                }
            }
            let selected_hosts = &selection.hosts;
            if !as_json {
                for note in &selection.notes {
                    eprintln!("  [note] {note}");
                }
            }
            if selected_hosts.is_empty() && selection.ids.is_empty() {
                if interactive {
                    println!("Run `olem setup` anytime to configure AI coding hosts.");
                } else {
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
                                "notes": selection.notes,
                                "message": "No supported AI coding hosts detected. Choose --host, --custom, or --all.",
                            }))?
                        );
                    } else {
                        println!(
                            "No supported AI coding tools with a known configuration file were detected."
                        );
                        println!(
                            "Run `olem setup` interactively, or choose --host, --custom or --all."
                        );
                    }
                }
                return Ok(());
            }

            let bin = match binary {
                Some(b) => b,
                None => std::env::current_exe().context("cannot determine current olem binary")?,
            };
            let changes = selection.changes(&managed, &other, &policy, mode)?;
            let mut planned = Vec::new();
            for &host in selected_hosts {
                let (mode, policy) = policy.resolve(
                    host,
                    &gpaths.config_dir(host.as_str()),
                    mode,
                    &host_statuses,
                    &gpaths.claude_json_path,
                )?;
                planned.push((host, mode, policy));
            }
            let (setup, plan) = selection.prepare(&gpaths, &bin, dry_run, &changes)?;
            let mut reports = Vec::new();
            for (host, mode, policy) in planned {
                reports.push(setup.install(host, mode, policy, dsh_profile.as_deref())?);
            }
            integrations::finish(plan.as_ref(), &mut reports, dry_run, Some(&setup))?;
            let modes_consistent = reports.iter().all(|r| r.mode == reports[0].mode);
            let mode_label = if modes_consistent {
                reports
                    .first()
                    .map_or(olem_mode.as_str(), |r| r.mode.as_str())
            } else {
                "mixed"
            };

            let detected_hard_conflicts = if selected_hosts.is_empty() {
                Vec::new()
            } else {
                let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
                scan_host_conflicts(&gpaths, &cwd)
                    .into_iter()
                    .filter(|c| {
                        c.severity == ConflictSeverity::HardConflict
                            && selected_hosts.iter().any(|h| h.as_str() == c.host)
                    })
                    .collect()
            };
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
                    serde_json::to_string_pretty(&integrations::report_json(
                        json!({
                            "version": env!("CARGO_PKG_VERSION"),
                            "scope": "global",
                            "mode": mode_label,
                            "dry_run": dry_run,
                            "reports": reports,
                            "detected_hard_conflicts": detected_hard_conflicts,
                            "conflict_actions": conflict_actions,
                            "notes": selection.notes,
                        }),
                        plan.as_ref()
                    ))?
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
                        if selection.ids.contains(&rep.host) {
                            println!("       - {} ({})", act.path.display(), act.action);
                        } else {
                            println!("       - {}", act.path.display());
                        }
                    }
                    for w in &rep.warnings {
                        if printed_warnings.insert(w.clone()) {
                            eprintln!("  [note] {w}");
                        }
                    }
                }
                if !conflict_actions.is_empty() {
                    println!("\nConflict actions:");
                    for act in &conflict_actions {
                        let status = if act.applied {
                            "OK"
                        } else if dry_run {
                            "dry-run"
                        } else {
                            "manual"
                        };
                        println!(
                            "  [{status}] {}/{}: {} ({})",
                            act.host,
                            act.plugin_id,
                            act.action,
                            act.config_path.display()
                        );
                        if let Some(backup) = &act.backup_path {
                            println!("       backup: {}", backup.display());
                        }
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
            Ok(())
        }
        Commands::Install {
            host,
            managed,
            json,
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
            if integrations::product(host) {
                anyhow::ensure!(
                    global && target_dir.is_none() && repo_root.is_none(),
                    "{} requires --global without --target-dir or --repo-root",
                    host.as_str()
                );
                return run_sync_command(Commands::Setup(SetupArgs {
                    host: vec![host],
                    managed,
                    other: Default::default(),
                    all: false,
                    yes: true,
                    refresh_managed: false,
                    mode,
                    policy,
                    binary,
                    dsh_profile,
                    dsh_home,
                    disable_conflicts: false,
                    dry_run,
                    json,
                }));
            }
            managed.validate(&[host], None, false, &policy)?;
            let bin = match binary {
                Some(b) => b,
                None => std::env::current_exe().context("cannot determine current olem binary")?,
            };
            let report = if global {
                let gpaths = global_paths(dsh_home)?;
                let (mode, policy) = policy.resolve(
                    host,
                    &gpaths.config_dir(host.as_str()),
                    mode,
                    &detect_host_statuses(&gpaths),
                    &gpaths.claude_json_path,
                )?;
                installer::GlobalSetup::prepare(&gpaths, &bin, dry_run)?.install(
                    host,
                    mode,
                    policy,
                    dsh_profile.as_deref(),
                )?
            } else {
                let resolved_target = target_dir.unwrap_or_else(|| PathBuf::from("."));
                let repo = repo_root.unwrap_or_else(|| resolved_target.clone());
                let (mode, policy) = policy.resolve(
                    host,
                    &installer::workspace_config_dir(&resolved_target, host.as_str()),
                    mode,
                    &detect_workspace_host_statuses(&resolved_target),
                    &resolved_target.join(".mcp.json"),
                )?;
                let opts = InstallOptions {
                    target_dir: resolved_target,
                    olem_binary: bin,
                    repo_root: repo,
                    mode,
                    policy,
                    dry_run,
                };
                let report = match host {
                    HostKind::Claude => install_claude(&opts)?,
                    HostKind::Codex => install_codex(&opts)?,
                    HostKind::Agy => install_agy(&opts)?,
                    HostKind::Dsh => match dsh_profile.as_deref() {
                        Some(profile) => install_dsh_with_profile(
                            &opts,
                            &resolve_dsh_home_path(dsh_home)?,
                            profile,
                        )?,
                        None => install_dsh(&opts)?,
                    },
                    HostKind::Pi => install_pi(&opts)?,
                    HostKind::CodeBuddy | HostKind::Kimi | HostKind::Qoder | HostKind::Custom => {
                        anyhow::bail!("{} only supports global setup", host.as_str())
                    }
                    HostKind::Auto => anyhow::bail!("installation requires an explicit host"),
                };
                if !dry_run {
                    let repo_id = discover_repo_fast(&opts.repo_root);
                    if repo_id.is_git_repo {
                        ensure_git_info_excludes(&repo_id.git_dir);
                        let _ = read_or_build_l0_with_async_prewarm(&opts.repo_root);
                    }
                }
                report
            };
            for warn in &report.warnings {
                eprintln!("[olem install warning] {warn}");
            }
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(())
        }
        Commands::Uninstall {
            host,
            custom,
            forget,
            managed_only,
            all,
            yes,
            target_dir,
            global,
            dsh_profile,
            dsh_home,
            dry_run,
            json: as_json,
        } => {
            anyhow::ensure!(
                target_dir.is_none() || !host.iter().copied().any(integrations::product),
                "CodeBuddy, Kimi and Qoder require --global without --target-dir"
            );
            let global_paths = (global || target_dir.is_none())
                .then(|| global_paths(dsh_home.clone()))
                .transpose()?;
            let ws = target_dir.as_deref().unwrap_or(Path::new("."));
            let (scope, host_statuses) = match &global_paths {
                Some(paths) => ("global", detect_host_statuses(paths)),
                None => ("workspace", detect_workspace_host_statuses(ws)),
            };

            let interactive =
                !yes && !as_json && !managed_only && setup_ui::is_interactive_setup_terminal();
            let request = integrations::Request {
                hosts: host,
                custom: custom.as_deref(),
                all,
                managed_only,
                interactive,
                action: setup_ui::PromptActionMode::Uninstall,
            };
            let Some(selection) = request.select(
                global_paths.as_ref(),
                &host_statuses,
                &format!("scope={scope}"),
            )?
            else {
                return Ok(());
            };
            if selection.hosts.is_empty() && selection.ids.is_empty() {
                if !interactive {
                    if as_json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&json!({
                                "version": env!("CARGO_PKG_VERSION"),
                                "scope": scope,
                                "dry_run": dry_run,
                                "reports": [],
                                "skipped": true,
                                "message": "No hosts have Olem configured.",
                            }))?
                        );
                    } else {
                        println!(
                            "No hosts have Olem configured ({}). Nothing to uninstall.",
                            scope
                        );
                    }
                }
                return Ok(());
            }

            let changes: Vec<_> = selection
                .ids
                .iter()
                .map(|id| installer::managed::Operation::Remove {
                    id: id.clone(),
                    forget,
                })
                .collect();
            let plan = selection.plan(Path::new(""), &changes)?;
            let mut reports = Vec::new();
            for host in selection.hosts {
                let report = match (host, &global_paths) {
                    (HostKind::Claude, Some(paths)) => uninstall_claude_global(paths, dry_run)?,
                    (HostKind::Codex, Some(paths)) => uninstall_codex_global(paths, dry_run)?,
                    (HostKind::Agy, Some(paths)) => uninstall_agy_global(paths, dry_run)?,
                    (HostKind::Dsh, Some(paths)) => {
                        uninstall_dsh_global(paths, dsh_profile.as_deref(), dry_run)?
                    }
                    (HostKind::Pi, Some(paths)) => uninstall_pi_global(paths, dry_run)?,
                    (HostKind::Claude, None) => uninstall_claude(ws, dry_run)?,
                    (HostKind::Codex, None) => uninstall_codex(ws, dry_run)?,
                    (HostKind::Agy, None) => uninstall_agy(ws, dry_run)?,
                    (HostKind::Pi, None) => uninstall_pi(ws, dry_run)?,
                    (
                        HostKind::CodeBuddy | HostKind::Kimi | HostKind::Qoder | HostKind::Custom,
                        _,
                    ) => {
                        anyhow::bail!("{} only supports global setup", host.as_str())
                    }
                    (HostKind::Auto, _) => {
                        anyhow::bail!("uninstallation requires an explicit host")
                    }
                    (HostKind::Dsh, None) => {
                        let home = dsh_profile
                            .as_ref()
                            .map(|_| resolve_dsh_home_path(dsh_home.clone()))
                            .transpose()?;
                        olem_host::installer::uninstall_dsh_workspace(
                            ws,
                            home.as_deref().zip(dsh_profile.as_deref()),
                            dry_run,
                        )?
                    }
                };
                reports.push(report);
            }

            integrations::finish(plan.as_ref(), &mut reports, dry_run, None)?;
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&integrations::report_json(
                        json!({
                            "version": env!("CARGO_PKG_VERSION"),
                            "scope": scope,
                            "dry_run": dry_run,
                            "reports": reports,
                        }),
                        plan.as_ref()
                    ))?
                );
            } else {
                println!(
                    "Olem v{} {} uninstall complete (dry_run={}):",
                    env!("CARGO_PKG_VERSION"),
                    scope,
                    dry_run
                );
                for rep in &reports {
                    for note in &rep.warnings {
                        eprintln!("  [note] {note}");
                    }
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
                if global_paths.is_some() {
                    println!(
                        "\nUser configurations in each host were preserved. To also remove the `olem` binary & cache, run `uninstall.sh` / `uninstall.ps1`."
                    );
                }
            }
            Ok(())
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
                mode_override: mode,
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
            Ok(())
        }
        Commands::AuditLicenses {
            workspace_root,
            write_notices,
            json,
        } => {
            run_license_audit(&workspace_root, write_notices.as_deref(), json)?;
            Ok(())
        }
        _ => unreachable!("Tokio commands run in async_main"),
    }
}

const EXEC_STREAM_HEAD_BYTES: usize = 128 * 1024;
const EXEC_STREAM_TAIL_BYTES: usize = 896 * 1024;
const MAX_EXEC_TEE_BYTES: usize = 16 * 1024 * 1024;
const EXEC_TEE_TRUNC_NOTICE: &[u8] = b"\n[olem exec: raw failure tee truncated at 16 MiB limit]\n";
const EXEC_READ_BYTES: usize = 16 * 1024;
const EXEC_PARTIAL_LINE_BYTES: usize = 64 * 1024;
/// Keep complete runs of lines rather than one allocation and sequence number per line.
struct StreamCapture {
    head_cap: usize,
    tail_cap: usize,
    head: Vec<u8>,
    tail: std::collections::VecDeque<Vec<u8>>,
    first: usize,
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
            tail: std::collections::VecDeque::new(),
            first: 0,
            tail_bytes: 0,
            dropped_bytes: 0,
            dropped_lines: 0,
            tail_ctx: LogTailContext::default(),
        }
    }

    fn push(&mut self, mut bytes: &[u8]) {
        if self.tail.is_empty() && self.dropped_bytes == 0 {
            let room = self.head_cap - self.head.len();
            let keep = if bytes.len() <= room {
                bytes.len()
            } else {
                // A first line larger than the head still contributes its prefix.
                bytes[..room]
                    .iter()
                    .rposition(|&b| b == b'\n')
                    .map_or(if self.head.is_empty() { room } else { 0 }, |i| i + 1)
            };
            self.head.extend_from_slice(&bytes[..keep]);
            bytes = &bytes[keep..];
        }
        if bytes.is_empty() {
            return;
        }
        if let Some(last) = self.tail.back_mut()
            && last.len() < EXEC_READ_BYTES
            && last.ends_with(b"\n")
        {
            last.extend_from_slice(bytes);
        } else {
            self.tail.push_back(bytes.to_vec());
        }
        self.tail_bytes += bytes.len();
        if self.tail_bytes > self.tail_cap && self.dropped_bytes == 0 {
            for line in self.head.split_inclusive(|&b| b == b'\n') {
                self.tail_ctx.observe_evicted_bytes(line);
            }
        }
        while self.tail_bytes > self.tail_cap {
            let front = &self.tail[0];
            let line = front[self.first..]
                .split_inclusive(|&b| b == b'\n')
                .next()
                .unwrap();
            let drop_len = if line.len() > self.tail_cap {
                line.len() - self.tail_cap
            } else {
                line.len()
            };
            self.tail_ctx.observe_evicted_bytes(&line[..drop_len]);
            self.dropped_bytes += drop_len;
            self.dropped_lines += 1;
            self.tail_bytes -= drop_len;
            self.first += drop_len;
            if self.first == front.len() {
                self.tail.pop_front();
                self.first = 0;
            }
        }
    }

    fn append_to(self, output: &mut String, label: &str) {
        use std::fmt::Write as _;
        if self.head.is_empty() && self.tail.is_empty() {
            return;
        }
        if !output.is_empty() && !output.ends_with('\n') {
            output.push('\n');
        }
        output.push_str(&String::from_utf8_lossy(&self.head));
        let mut tail = Vec::with_capacity(self.tail_bytes);
        for (i, chunk) in self.tail.into_iter().enumerate() {
            tail.extend_from_slice(if i == 0 { &chunk[self.first..] } else { &chunk });
        }
        let text = String::from_utf8_lossy(&tail);
        if self.dropped_bytes == 0 {
            output.push_str(&text);
        } else {
            if !output.is_empty() && !output.ends_with('\n') {
                output.push('\n');
            }
            let _ = writeln!(
                output,
                "[olem exec: omitted {} bytes ({} lines) from {label} middle; kept head + tail]",
                self.dropped_bytes, self.dropped_lines
            );
            output.push_str(&redact_tail_with_context(&self.tail_ctx, &text));
        }
    }
}

struct ExecSink {
    partial: [Vec<u8>; 2],
    streams: [StreamCapture; 2],
    // The failure log already preserves interleaving. Reuse its prefix for non-truncated output.
    merged: Vec<u8>,
    merged_cap: usize,
    notices: String,
    path: PathBuf,
    tee_cap: usize,
    last_written: Option<usize>,
}

impl ExecSink {
    fn new(path: &Path) -> Self {
        Self::new_with_limits(
            path,
            EXEC_STREAM_HEAD_BYTES,
            EXEC_STREAM_TAIL_BYTES,
            MAX_EXEC_TEE_BYTES,
        )
    }

    fn new_with_limits(path: &Path, head: usize, tail: usize, tee_cap: usize) -> Self {
        Self {
            partial: [Vec::new(), Vec::new()],
            streams: std::array::from_fn(|_| StreamCapture::new(head, tail)),
            merged: Vec::new(),
            merged_cap: tee_cap.max(2 * (head + tail)),
            notices: String::new(),
            path: path.to_owned(),
            tee_cap,
            last_written: None,
        }
    }

    fn push(&mut self, stream: usize, bytes: &[u8]) {
        let pending = &mut self.partial[stream];
        let before = pending.len();
        pending.extend_from_slice(bytes);
        let end = match bytes.iter().rposition(|&b| b == b'\n') {
            Some(i) => before + i + 1,
            None if pending.len() > EXEC_PARTIAL_LINE_BYTES => pending.len(),
            None => return,
        };
        let room = self.merged_cap - self.merged.len();
        self.merged.extend_from_slice(&pending[..end.min(room)]);
        self.streams[stream].push(&pending[..end]);
        pending.drain(..end);
    }

    fn end_stream(&mut self, stream: usize) {
        if !self.partial[stream].is_empty() {
            self.push(stream, b"\n");
        }
    }

    fn push_notice(&mut self, notice: &str) {
        self.notices.push_str(notice);
    }

    fn flush_tee(&mut self, force: bool) -> std::io::Result<()> {
        const STEP: usize = 512 * 1024;
        let size = self.merged.len().min(self.tee_cap);
        if self.last_written == Some(size)
            || (!force && size == 0)
            || (!force
                && size >= STEP
                && size < self.tee_cap
                && size - self.last_written.unwrap_or(0) < STEP)
        {
            return Ok(());
        }
        let raw = String::from_utf8_lossy(&self.merged[..size]);
        let normalized = olem_firewall::normalize_ansi_and_cr(&raw);
        let (safe, _) = olem_firewall::redact_secrets_keep_lines_cow(&normalized);
        let notice = if self.tee_cap >= EXEC_TEE_TRUNC_NOTICE.len() {
            EXEC_TEE_TRUNC_NOTICE
        } else {
            &[]
        };
        let limit = self.tee_cap - notice.len();
        if safe.len().max(size) > limit {
            let mut prefix = safe.as_bytes()[..safe.floor_char_boundary(limit)].to_vec();
            prefix.extend_from_slice(notice);
            olem_proto::write_bytes_atomic(&self.path, &prefix)?;
        } else {
            olem_proto::write_bytes_atomic(&self.path, safe.as_bytes())?;
        }
        self.last_written = Some(size);
        Ok(())
    }

    fn finish(mut self) -> (String, Result<()>) {
        self.end_stream(0);
        self.end_stream(1);
        self.merged.extend_from_slice(self.notices.as_bytes());
        let saved = self
            .flush_tee(true)
            .with_context(|| format!("failed to write failure log {}", self.path.display()));
        let output = if self.streams.iter().all(|s| s.dropped_bytes == 0) {
            String::from_utf8_lossy(&self.merged).into_owned()
        } else {
            let mut output = String::new();
            for (stream, label) in self.streams.into_iter().zip(["stdout", "stderr"]) {
                stream.append_to(&mut output, label);
            }
            output.push_str(&self.notices);
            output
        };
        (output, saved)
    }
}

fn exit_exec_error(code: i32, message: std::fmt::Arguments<'_>) -> ! {
    use std::io::Write;
    // stderr itself may be the closed pipe. Never replace the command status with a panic.
    let _ = writeln!(std::io::stderr().lock(), "[olem exec] {message}");
    std::process::exit(code)
}

async fn capture_exec_pipes(
    mut stdout: impl tokio::io::AsyncRead + Unpin,
    mut stderr: impl tokio::io::AsyncRead + Unpin,
    stream_live: bool,
    sink: &mut ExecSink,
) -> Result<()> {
    use tokio::io::AsyncReadExt;
    let (mut out, mut err) = (vec![0u8; EXEC_READ_BYTES], vec![0u8; EXEC_READ_BYTES]);
    let mut open = [true, true];
    let mut tick = tokio::time::interval(std::time::Duration::from_millis(100));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    while open[0] || open[1] {
        let (stream, result, buffer) = tokio::select! {
            result = stdout.read(&mut out), if open[0] => (0, result, &out),
            result = stderr.read(&mut err), if open[1] => (1, result, &err),
            _ = tick.tick() => {
                // A transient write failure is retried at the next flush and reported by finish.
                let _ = sink.flush_tee(false);
                continue;
            }
        };
        let n = result.context(if stream == 0 {
            "read command stdout"
        } else {
            "read command stderr"
        })?;
        if n == 0 {
            open[stream] = false;
            sink.end_stream(stream);
            continue;
        }
        let bytes = &buffer[..n];
        sink.push(stream, bytes);
        if stream_live {
            let forward = |writer: &mut dyn std::io::Write| {
                writer.write_all(bytes)?;
                writer.flush()
            };
            if stream == 0 {
                forward(&mut std::io::stdout().lock())?;
            } else {
                forward(&mut std::io::stderr().lock())?;
            }
        }
    }
    Ok(())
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
            rules,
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
                olem_host::mcp::run_stdio_mcp_global_with_rules(
                    &default_dir,
                    explicit_default_root,
                    direct,
                    exe.as_deref(),
                    mode,
                    host,
                    rules,
                )
                .await?;
            } else {
                let root = root.unwrap_or_else(|| PathBuf::from("."));
                run_stdio_mcp_with_options(&root, direct, exe.as_deref(), mode, host).await?;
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
                let log = diagnostic_log_tail(&flight_log_path);
                let log_tail = log.as_deref().unwrap_or(&[]);
                let latest_issue = log_tail
                    .iter()
                    .rev()
                    .enumerate()
                    .find_map(|(offset, line)| {
                        let entry: Value = match serde_json::from_str(line) {
                            Ok(entry) => entry,
                            Err(err) => {
                                return Some(json!({
                                    "level": "warn", "event": "flight_log_decode_failed",
                                    "offset_from_end": offset, "detail": err.to_string(),
                                }));
                            }
                        };
                        matches!(
                            entry
                                .get("status")
                                .or_else(|| entry.get("level"))?
                                .as_str()?,
                            "warn" | "error"
                        )
                        .then_some(entry)
                    });
                let daemon_log_path = repo.daemon_log_path();
                let daemon_log = diagnostic_log_tail(&daemon_log_path);
                let live_status = DaemonClient::send(&sock, &DaemonRequest::Status).await;
                let daemon_lock_pid = repo.read_daemon_lock_pid();
                let db_size_bytes = std::fs::metadata(repo.db_path()).ok().map(|m| m.len());
                let daemon_online = matches!(live_status, Ok(DaemonResponse::Status { .. }));
                let daemon_error = match &live_status {
                    Err(err) => Some(olem_proto::format_concise_error(err)),
                    Ok(DaemonResponse::Error { message }) => Some(message.clone()),
                    _ => None,
                };
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "repo_id": repo.repo_id,
                        "worktree_root": repo.worktree_root,
                        "socket_path": sock,
                        "daemon_online": daemon_online,
                        "daemon_lock_pid": daemon_lock_pid,
                        "daemon_error": daemon_error,
                        "db_size_bytes": db_size_bytes,
                        "tx_lock_held": lock_probe.as_ref().ok(),
                        "tx_lock_error": lock_probe.as_ref().err().map(ToString::to_string),
                        "latest_issue": latest_issue,
                        "status": live_status.as_ref().ok(),
                        "flight_log_path": flight_log_path,
                        "flight_log_error": log.as_ref().err().map(ToString::to_string),
                        "flight_log_tail": log_tail,
                        "daemon_log_path": daemon_log_path,
                        "daemon_log_error": daemon_log.as_ref().err().map(ToString::to_string),
                        "daemon_log_tail": daemon_log.as_deref().unwrap_or(&[]),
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
                            Err(daemon_err) => {
                                let engine = OlemEngine::open(&root).with_context(|| {
                                    format!(
                                        "daemon query failed ({}) and direct open failed",
                                        olem_proto::format_concise_error(&daemon_err)
                                    )
                                })?;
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
                                    Err(err) => {
                                        anyhow::bail!("{}", olem_proto::format_concise_error(&err));
                                    }
                                }
                            }
                        }
                    }
                    None => DaemonClient::send(&sock, &DaemonRequest::Status).await?,
                };
                if let DaemonResponse::Error { message } = resp {
                    anyhow::bail!("{message}");
                }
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
        | Commands::Migrate { .. }
        | Commands::Setup(_)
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
            let wt_lock = repo.prewarm_lock_path();
            let inherited_token = std::env::var(PREWARM_LOCK_TOKEN_ENV).ok();
            let Some(lock) =
                PrewarmLock::try_acquire_for_run(&wt_lock, inherited_token.as_deref())?
            else {
                return Ok(());
            };
            let request = DaemonRequest::IndexWorktree {
                worktree_root: repo.worktree_root.clone(),
            };
            let result = DaemonClient::run_once(repo, request)
                .await
                .and_then(|response| match response {
                    DaemonResponse::WorktreeIndexed(_) => Ok(()),
                    other => anyhow::bail!("unexpected daemon response: {other:?}"),
                });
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
        Commands::Explore(ExploreArgs {
            root,
            git_ref,
            svn_rev,
            svn,
            read,
            files,
            lexical,
            regex,
            ast,
            lang,
            outline,
            spill_id,
            spill_query,
            spill_offset,
            spill_limit,
        }) => {
            let mut queries = Vec::new();
            queries.extend(svn.into_iter().map(|args| ExploreQuery::Svn { args }));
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
            for pattern in files {
                queries.push(ExploreQuery::Files {
                    pattern,
                    path: None,
                    glob: None,
                    max_results: None,
                });
            }
            if let Some(id) = spill_id {
                queries.push(ExploreQuery::Spill {
                    spill_id: id,
                    query: spill_query,
                    offset: spill_offset,
                    limit: spill_limit.map(usize::from),
                });
            }

            let repo = discover_repo(&root);
            let req = ExploreRequest {
                worktree_root: Some(repo.worktree_root.clone()),
                git_ref,
                svn_rev,
                queries,
                outline_paths: outline,
                read_files: read,
                ..Default::default()
            };
            let resp = match DaemonClient::run_once(repo, DaemonRequest::Explore(req)).await? {
                DaemonResponse::Explore(response) => response,
                other => anyhow::bail!("unexpected daemon response: {other:?}"),
            };
            println!("{}", serde_json::to_string_pretty(&resp)?);
            if resp.unavailable_outlines > 0
                || resp.results.iter().any(|r| match r {
                    olem_proto::ExploreResultItem::Error { .. } => true,
                    olem_proto::ExploreResultItem::Slices { slices } => {
                        slices.iter().any(|s| s.content.starts_with("[Error]"))
                    }
                    _ => false,
                })
            {
                std::process::exit(1);
            }
        }
        Commands::Apply { root, request_json } => {
            let raw = std::fs::read_to_string(&request_json)
                .with_context(|| format!("failed to read {}", request_json.display()))?;
            let mut req: ApplyRequest = serde_json::from_str(&raw)
                .with_context(|| format!("stage=apply_request path={request_json:?}"))?;
            let repo = discover_repo(&root);
            if req.worktree_root.is_none() {
                req.worktree_root = Some(repo.worktree_root.clone());
            }
            let resp = match DaemonClient::run_once(repo, DaemonRequest::Apply(req)).await? {
                DaemonResponse::Apply(response) => response,
                other => anyhow::bail!("unexpected daemon response: {other:?}"),
            };
            println!("{}", serde_json::to_string_pretty(&resp)?);
            if !resp.succeeded() {
                std::process::exit(1);
            }
        }
        Commands::Verify {
            root,
            scope,
            changed,
            cmd,
            rules,
            local,
            allow_network,
        } => {
            let repo = discover_repo(&root);
            let req = VerifyRequest {
                worktree_root: Some(repo.worktree_root.clone()),
                mode: Some(OlemMode::default()),
                scope,
                changed_files: changed,
                commands: cmd,
                rules,
                expected_post_apply_hashes: Default::default(),
                client_env: olem_proto::capture_client_toolchain_env(),
                allow_network,
                ..Default::default()
            };
            let resp = if local {
                olem_verify::run_local_verify(&repo.worktree_root, &req).await?
            } else {
                match DaemonClient::run_once(repo, DaemonRequest::Verify(req)).await? {
                    DaemonResponse::Verify(response) => response,
                    other => anyhow::bail!("unexpected daemon response: {other:?}"),
                }
            };
            println!("{}", serde_json::to_string_pretty(&resp)?);
            if !resp.passed {
                std::process::exit(cli_failure_exit_code(resp.exit_code));
            }
        }
        Commands::Exec { root, cwd, command } => {
            use std::io::{IsTerminal, Write};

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

            let mut child = proc_cmd.spawn().unwrap_or_else(|err| {
                let code = match err.kind() {
                    #[cfg(unix)]
                    std::io::ErrorKind::NotFound if cwd.is_dir() => 127,
                    #[cfg(unix)]
                    std::io::ErrorKind::PermissionDenied => 126,
                    _ => 1,
                };
                exit_exec_error(
                    code,
                    format_args!(
                        "failed to execute `{}` in {}: {err}",
                        resolved_prog.display(),
                        cwd.display()
                    ),
                )
            });
            let tree_guard = olem_proto::ProcessTreeGuard::attach_tokio_child(
                &child,
                olem_proto::JobQuotaLimits::default(),
            );

            // Never let one command's periodic flush or success cleanup touch another's log.
            let mut notices = String::new();
            let tee_dir = repo.tee_dir();
            let owner = match olem_proto::try_lock_file(&tee_dir.join("exec.lock")) {
                Ok(lease) => lease,
                Err(err) => {
                    notices.push_str(&format!(
                        "[olem exec] cannot reserve last-fail.log: {err:#}\n"
                    ));
                    None
                }
            };
            let live_tee_path = if owner.is_some() {
                tee_dir.join("last-fail.log")
            } else {
                tee_dir
                    .join(olem_proto::next_unique_id("concurrent-fail"))
                    .with_extension("log")
            };
            let mut sink = ExecSink::new(&live_tee_path);
            let stdout = child.stdout.take().context("missing child stdout")?;
            let stderr = child.stderr.take().context("missing child stderr")?;
            // Descendants may inherit the pipes even if the command has already exited.
            let run = async {
                tokio::try_join!(
                    async { child.wait().await.context("wait for command") },
                    capture_exec_pipes(stdout, stderr, stream_live, &mut sink)
                )
            };
            let (exit_code, timed_out) =
                match tokio::time::timeout(std::time::Duration::from_secs(timeout_secs), run).await
                {
                    Ok(Ok((status, ()))) => (olem_proto::proc_exec::shell_exit_code(status), false),
                    failure => {
                        tree_guard.kill_tree();
                        let _ = child.kill().await;
                        if let Ok(Err(err)) = failure {
                            sink.push_notice(&format!("\n[olem exec] {err:#}\n"));
                            let (_, saved) = sink.finish();
                            if let Err(failure) = saved {
                                notices.push_str(&format!("[olem exec] {failure:#}\n"));
                            }
                            if !notices.is_empty() {
                                return Err(err.context(notices));
                            }
                            return Err(err);
                        }
                        (124, true)
                    }
                };
            if timed_out {
                sink.push_notice(&format!(
                    "\n[olem exec] command timed out after {timeout_secs}s and process group was terminated.\n"
                ));
            }
            let capture_truncated = sink.streams.iter().any(|s| s.dropped_bytes > 0);
            let (combined, saved) = sink.finish();
            let succeeded = exit_code == 0 && !timed_out;
            let tee_path_saved = match saved {
                Err(err) => {
                    notices.push_str(&format!("[olem exec] {err:#}\n"));
                    None
                }
                Ok(()) if succeeded => {
                    if let Err(err) = std::fs::remove_file(&live_tee_path) {
                        notices.push_str(&format!(
                            "[olem exec] failed to remove {}: {err}\n",
                            live_tee_path.display()
                        ));
                    }
                    None
                }
                Ok(()) => Some(live_tee_path),
            };

            // Live output has already been forwarded verbatim. It cannot earn folding savings.
            let mut show_tee = owner.is_none() || timed_out || capture_truncated;
            if !stream_live && !combined.is_empty() {
                let store = match olem_store::StoreHandle::open(repo.db_path()) {
                    Ok(store) => {
                        repo.remember_project();
                        Some(store)
                    }
                    Err(err) => {
                        notices.push_str(&format!(
                            "[olem exec] recovery and telemetry unavailable: {err:#}\n"
                        ));
                        show_tee = true;
                        None
                    }
                };
                let processed = olem_firewall::process_output(
                    store.as_ref(),
                    olem_firewall::LogSource::Exec,
                    &combined,
                )
                .await;
                if let Some(warning) = processed.spill_warning {
                    notices.push_str(&format!("[olem exec] {warning}\n"));
                    show_tee = true;
                }
                let mut text = processed.text;
                if !text.is_empty() && !text.ends_with('\n') {
                    text.push('\n');
                }
                if let Some(id) = processed.spill_id
                    && !text.contains(&id)
                {
                    notices.push_str(&format!("spill_id={id}\n"));
                }
                if show_tee && let Some(tp) = tee_path_saved.as_ref() {
                    notices.push_str(&format!(
                        "[olem exec] raw failure log saved: {}\n",
                        tp.display()
                    ));
                }
                let mut stdout = std::io::stdout();
                let sent = stdout
                    .write_all(text.as_bytes())
                    .and_then(|_| stdout.flush())
                    .map_err(|e| ("stdout", e));
                let reported = std::io::stderr()
                    .write_all(notices.as_bytes())
                    .map_err(|e| ("stderr", e));
                if let Err((stream, err)) = sent.and(reported) {
                    if let Some(store) = store {
                        store.shutdown().await;
                    }
                    let code = match err.kind() {
                        _ if !succeeded => exit_code,
                        #[cfg(unix)]
                        std::io::ErrorKind::BrokenPipe => 128 + libc::SIGPIPE,
                        _ => 1,
                    };
                    exit_exec_error(code, format_args!("failed to write {stream}: {err}"));
                }
                if let Some(store) = store {
                    if let Err(err) = store
                        .record_telemetry(
                            &repo.worktree_id,
                            "olem_exec",
                            0,
                            processed.raw_bytes as u64,
                            (text.len() + notices.len()) as u64,
                            processed.redaction_count as u64,
                            &command[0],
                        )
                        .await
                    {
                        let _ = writeln!(
                            std::io::stderr().lock(),
                            "[olem exec] failed to record telemetry: {err:#}"
                        );
                    }
                    store.shutdown().await;
                }
            } else {
                if show_tee && let Some(tp) = tee_path_saved {
                    notices.push_str(&format!(
                        "[olem exec] raw failure log saved: {}\n",
                        tp.display()
                    ));
                }
                // A failed warning on a closed stderr cannot change the command's status.
                let _ = std::io::stderr().write_all(notices.as_bytes());
            }
            if !succeeded {
                std::process::exit(exit_code);
            }
        }
        Commands::Doctor {
            scope,
            root,
            json: as_json,
        } => {
            let extra = scope.extra_paths(false)?;
            let report = if scope.global {
                doctor::run_global_doctor(projects::Projects::known(extra)).await?
            } else {
                doctor::run_doctor(&root, None).await?
            };
            if as_json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print!("{}", doctor::render_doctor_terminal(&report));
            }
        }
        Commands::Gain {
            scope,
            discover,
            root,
            claude_dir,
            codex_dir,
            agy_dir,
            dsh_dir,
            pi_dir,
            json,
        } => {
            let opts = gain::GainOptions {
                discover,
                root,
                claude_dir,
                codex_dir,
                agy_dir,
                dsh_dir,
                pi_dir,
                json,
            };
            let extra = scope.extra_paths(discover)?;
            let report = if scope.global {
                gain::run_global_gain(&opts, projects::Projects::known(extra)).await?
            } else {
                gain::run_gain(&opts, extra).await?
            };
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

fn diagnostic_log_tail(path: &Path) -> std::io::Result<Vec<String>> {
    use std::io::{Seek, SeekFrom};

    // Keep the last 15 complete records. A byte window may start inside a
    // multibyte character, so locate the first included line before decoding.
    let mut file = std::fs::File::open(path)?;
    let end = file.metadata()?.len();
    let mut window = 8192u64;
    loop {
        let start = end.saturating_sub(window);
        file.seek(SeekFrom::Start(start))?;
        let mut bytes = vec![0; (end - start) as usize];
        file.read_exact(&mut bytes)?;
        let body = bytes.strip_suffix(b"\n").unwrap_or(&bytes);
        let boundary = body
            .iter()
            .enumerate()
            .rev()
            .filter(|&(_, &b)| b == b'\n')
            .nth(14)
            .map(|(i, _)| i + 1);
        if start == 0 || boundary.is_some() {
            let text = std::str::from_utf8(&bytes[boundary.unwrap_or(0)..])
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
            return Ok(text.lines().map(str::to_owned).collect());
        }
        window *= 2;
    }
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

fn supported_check(cmd: &str) -> Option<&'static str> {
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

    ALLOWED_PREFIXES.iter().copied().find(|prefix| {
        cmd == *prefix
            || cmd
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with([' ', '\t']))
    })
}

pub(crate) fn rewrite_bash_for_olem(
    exe: &Path,
    root: &Path,
    tool_input: &serde_json::Map<String, Value>,
) -> Option<Value> {
    let cmd = standalone_bash_command(tool_input.get("command")?.as_str()?)?;
    if is_already_olem_command(cmd) {
        return None;
    }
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
    if !is_dotenv_read_probe && supported_check(cmd).is_none() {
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
fn hook_session_result<T>(event: HookEvent, result: Result<T>) -> Option<T> {
    match result {
        Ok(value) => Some(value),
        Err(err) => {
            eprintln!("[olem] session storage failed during {event:?}: {err:#}");
            None
        }
    }
}

fn hook_payload() -> Result<Value> {
    if atty_stdin() {
        return Ok(Value::Null);
    }
    const LIMIT: u64 = 64 * 1024;
    let mut bytes = Vec::new();
    std::io::stdin().take(LIMIT + 1).read_to_end(&mut bytes)?;
    anyhow::ensure!(bytes.len() <= LIMIT as usize, "input exceeds {LIMIT} bytes");
    if bytes.trim_ascii().is_empty() {
        return Ok(Value::Null);
    }
    let payload: Value = serde_json::from_slice(&bytes)?;
    anyhow::ensure!(payload.is_object(), "expected a JSON object");
    Ok(payload)
}

fn hook_context(host: HostKind, event: &str, message: String, restart: bool) -> Value {
    if host == HostKind::Agy {
        return json!({"injectSteps": [{"systemMessage": {"systemMessage": message}}]});
    }
    if host == HostKind::Kimi {
        return json!({"hookSpecificOutput": {"additionalContext": message}});
    }
    let mut output = json!({"hookSpecificOutput": {
        "hookEventName": event,
        "additionalContext": message,
    }});
    if host == HostKind::Pi && restart {
        output["hookSpecificOutput"]["restartMcp"] = json!(true);
    }
    output
}

fn hook_bash(host: HostKind, root: &Path, payload: &Value) -> Result<Option<Value>> {
    if !payload["tool_name"]
        .as_str()
        .is_some_and(|name| name.eq_ignore_ascii_case("bash"))
    {
        return Ok(None);
    }
    let Some(input) = payload["tool_input"].as_object() else {
        return Ok(None);
    };
    if host == HostKind::Claude {
        let repo = discover_repo_fast(root);
        // Installing the legacy Bash hook was an explicit opt-in.
        if let Some((settings, _)) =
            installer::effective_installation(&repo.worktree_root, "claude")?
            && !settings.policy.rewrite
        {
            return Ok(None);
        }
    }
    Ok(rewrite_bash_for_olem(
        &std::env::current_exe()?,
        root,
        input,
    ))
}

fn run_sync_hook(
    event: HookEvent,
    mut host: HostKind,
    explicit_root: Option<&Path>,
    mode: Option<OlemMode>,
    rules: Option<RulePolicy>,
) -> Result<()> {
    use HookEvent::*;

    let unbound = matches!(host, HostKind::CodeBuddy | HostKind::Kimi | HostKind::Qoder);
    anyhow::ensure!(
        !unbound || matches!(event, SessionStart | PreCompact),
        "--host {} only supports session-start and pre-compact",
        host.as_str()
    );
    anyhow::ensure!(
        (mode.is_none() && rules.is_none()) || (unbound && event == SessionStart),
        "hook --mode and --rules require session-start with --host codebuddy, kimi or qoder"
    );
    let payload = match hook_payload() {
        Ok(value) => value,
        Err(error) => {
            eprintln!("[olem] stage=hook_payload event={event:?} ignoring input: {error:#}");
            println!("{{}}");
            return Ok(());
        }
    };
    if unbound {
        // These hook session IDs have no verified counterpart on MCP tool calls.
        // PreCompact has no saved reads to reset. Resume must never look up a digest.
        if event == PreCompact {
            println!("{{}}");
            return Ok(());
        }
        if let Some(name) = payload.get("hook_event_name") {
            anyhow::ensure!(name == "SessionStart", "expected a SessionStart payload");
        }
        let root = explicit_root
            .map(Path::to_owned)
            .or_else(|| {
                payload["cwd"]
                    .as_str()
                    .and_then(olem_proto::parse_file_uri_or_path)
            })
            .unwrap_or_else(|| PathBuf::from("."));
        let probe = discover_repo_fast(&root);
        let (mut rendered, pending) = if explicit_root.is_none()
            && !probe.is_git_repo
            && (olem_proto::is_user_home_dir(&probe.worktree_root)
                || probe.worktree_root.parent().is_none())
        {
            (String::new(), None)
        } else {
            let (mut map, _, pending) = read_or_build_l0_with_deferred_prewarm(&root);
            map.push('\n');
            map.push_str(olem_host::mcp::EXPLORE_QUERY_HINT);
            (map, pending)
        };
        let guidance = installer::workflow(
            host.as_str(),
            mode.unwrap_or_default(),
            rules.unwrap_or(RulePolicy::Prefer),
            true,
        );
        if !guidance.is_empty() {
            if !rendered.is_empty() {
                rendered.push('\n');
            }
            rendered.push_str(&guidance);
        }
        migration::on_start(None);
        return emit_session_start(host, rendered, false, pending);
    }
    if host == HostKind::Auto {
        host = if ["workspacePaths", "lastUserInput", "invocationNum"]
            .iter()
            .any(|key| payload.get(key).is_some())
        {
            HostKind::Agy
        } else {
            HostKind::Claude
        };
    }
    let target_root = explicit_root
        .map(Path::to_owned)
        .or_else(|| extract_hook_payload_root(&payload))
        .or_else(env_workspace_root_hint)
        .unwrap_or_else(|| PathBuf::from("."));

    if event == PreToolUse {
        match hook_bash(host, &target_root, &payload) {
            Ok(Some(output)) => {
                println!("{output}");
                return Ok(());
            }
            Err(error) => eprintln!("[olem] leaving Bash command unchanged: {error:#}"),
            Ok(None) => {}
        }
    }
    if matches!(event, PreToolUse | PostToolUse) || (event == PreCompact && host == HostKind::Pi) {
        println!("{{}}");
        return Ok(());
    }

    // Codex can send both a parent session ID and the spawned agent's ID.
    let session_id = [
        "agent_id",
        "session_id",
        "sessionId",
        "conversationId",
        "conversation_id",
    ]
    .into_iter()
    .filter(|key| *key != "agent_id" || host == HostKind::Codex)
    .find_map(|key| payload[key].as_str().filter(|id| !id.trim().is_empty()))
    .map(str::to_owned)
    .or_else(|| olem_host::session::host_session_id(host));
    let session_for = |repo: &olem_proto::RepoIdentity| {
        session_id
            .as_deref()
            .map(|id| olem_host::session::Session::new(repo, host.as_str(), id))
    };
    let reset_anonymous = |repo: &olem_proto::RepoIdentity| {
        if host != HostKind::Pi {
            hook_session_result(
                event,
                olem_host::session::reset_anonymous(repo, host.as_str()),
            );
        }
    };
    if event != SessionStart {
        let repo = discover_repo_fast(&target_root);
        let session = session_for(&repo);
        match event {
            SessionEnd if host == HostKind::Claude && payload["reason"] == "clear" => {
                if let Some(session) = session {
                    hook_session_result(event, session.retire());
                }
            }
            PreInvocation => {
                let prompt = [
                    "lastUserInput",
                    "prompt",
                    "userMessage",
                    "input",
                    "query",
                    "message",
                ]
                .into_iter()
                .find_map(|key| payload.get(key))
                .and_then(Value::as_str)
                .unwrap_or("");
                // Empty subagent prompts must not consume the pending digest.
                if let Some(first) = prompt.split_whitespace().next() {
                    if first.eq_ignore_ascii_case("/compact") {
                        reset_anonymous(&repo);
                        if let Some(session) = session {
                            hook_session_result(event, session.before_compact(true));
                        }
                    } else if let Some(session) = session
                        && let Some(digest) = hook_session_result(event, session.take_pending())
                        && !digest.is_empty()
                    {
                        let msg = format!("[olem continuity digest]\n{digest}");
                        println!("{}", hook_context(host, "PreInvocation", msg, false));
                        return Ok(());
                    }
                }
            }
            ClearReads | PreCompact => {
                reset_anonymous(&repo);
                if let Some(session) = session {
                    let result = if event == ClearReads {
                        session.switch_branch()
                    } else {
                        session.before_compact(false)
                    };
                    hook_session_result(event, result);
                }
            }
            _ => {}
        }
        println!("{{}}");
        return Ok(());
    }

    if explicit_root.is_none() {
        let probe = discover_repo_fast(&target_root);
        if !probe.is_git_repo && olem_proto::is_user_home_dir(&probe.worktree_root) {
            migration::on_start(None);
            println!("{{}}");
            return Ok(());
        }
    }

    // Fast warm-cache path: if pre-computed L0 cache exists for this worktree, read in ~1-2 ms!
    // Otherwise run < 6 ms fast scan, flush JSON to stdout, and spawn detached `olem prewarm`.
    let (mut rendered, repo_fast, pending_prewarm) =
        read_or_build_l0_with_deferred_prewarm(&target_root);
    migration::on_start(Some((&repo_fast.worktree_root, host)));
    // Some hosts expose the tool schema but omit MCP initialize.instructions.
    rendered.push('\n');
    rendered.push_str(olem_host::mcp::EXPLORE_QUERY_HINT);
    if matches!(host, HostKind::Codex | HostKind::Claude) {
        match installer::effective_installation(&repo_fast.worktree_root, host.as_str()) {
            Ok(Some((settings, global))) => {
                let rules = installer::workflow(
                    host.as_str(),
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
    let source = payload["source"].as_str().unwrap_or("");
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

    emit_session_start(host, rendered, restart_mcp, pending_prewarm)
}

fn emit_session_start(
    host: HostKind,
    rendered: String,
    restart_mcp: bool,
    pending_prewarm: Option<(PathBuf, PathBuf)>,
) -> Result<()> {
    if rendered.is_empty() {
        println!("{{}}");
        return Ok(());
    }
    println!(
        "{}",
        hook_context(host, "SessionStart", rendered, restart_mcp)
    );
    std::io::Write::flush(&mut std::io::stdout())?;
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

    // A cold miss should pay for just the bounded map walk.
    let mut computed_stamp = None;
    let cache_path = repo.l0_cache_path();
    if allow_external_cache
        && let Ok(cached) = std::fs::read_to_string(&cache_path)
        && !cached.trim().is_empty()
        && !cached.starts_with("[olem L0 map] root=")
    {
        computed_stamp = compute_worktree_l0_stamp(&canon, &repo.git_dir);
        if let Some(current) = &computed_stamp
            && std::fs::read_to_string(repo.l0_stamp_path())
                .is_ok_and(|saved| saved.trim() == current)
        {
            // For >2500-file repos using a `"partial:"` directory-mtime stamp, schedule a
            // non-blocking background `olem prewarm` when cache is older than 5s so in-place
            // leaf edits revalidate asynchronously without hurting `<12ms` SessionStart SLA.
            // Also retry when a preserved `prewarm-<wt8>.lock` remains on disk from a prior
            // failed/crashed prewarm (subject to `spawn_prewarm_if_unlocked` backoff/locking).
            let needs_partial_refresh = current.starts_with("partial:")
                && std::fs::metadata(&cache_path)
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| t.elapsed().ok())
                    .is_some_and(|d| d.as_secs() >= 5);
            let lock = repo.prewarm_lock_path();
            let deferred = (needs_partial_refresh || lock.exists()).then_some((canon, lock));
            return (cached, repo, deferred);
        }
    }

    // Cold or invalidated repo: build bounded < 6 ms skeleton (sharing `.gitignore` rules,
    // zero `git config` subprocesses) without blocking on L2 indexing, write updated cache,
    // and defer spawning detached `olem prewarm` until after stdout JSON flush.
    let map = build_l0_map_fast(&canon, olem_graph::map::DEFAULT_L0_MAX_BYTES, 6);
    let mut deferred_prewarm = None;
    if allow_external_cache && repo.ensure_olem_data_dir_in_place().is_ok() {
        if map.walk_timed_out {
            computed_stamp = None;
        }
        if !(map.truncated && map.total_files == 0)
            && let Err(error) = repo.write_l0_cache(&map.rendered, computed_stamp.as_deref())
        {
            olem_proto::log_daemon_event("warn", "session_l0_write_failed", &format!("{error:#}"));
        }
        deferred_prewarm = Some((canon, repo.prewarm_lock_path()));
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

fn prewarm_failure_backoff(attempts: u32) -> std::time::Duration {
    let factor = match attempts {
        0 | 1 => 1,
        2 => 3,
        _ => 6,
    };
    (PREWARM_FAIL_BACKOFF_BASE * factor).min(PREWARM_FAIL_BACKOFF_MAX)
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

fn read_locked_file_state(
    file: &mut std::fs::File,
) -> std::io::Result<(String, Option<std::time::Duration>)> {
    use std::io::Seek;
    // A timestamp in the future cannot prove that a reservation expired.
    let age = file.metadata()?.modified()?.elapsed().ok();
    let mut raw = String::new();
    file.rewind()?;
    file.read_to_string(&mut raw)?;
    Ok((raw, age))
}

#[cfg(unix)]
fn is_same_file_path(file: &std::fs::File, path: &Path) -> std::io::Result<bool> {
    use std::os::unix::fs::MetadataExt;
    let current = match std::fs::metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    let locked = file.metadata()?;
    Ok(locked.dev() == current.dev() && locked.ino() == current.ino())
}

#[cfg(not(unix))]
fn is_same_file_path(_file: &std::fs::File, path: &Path) -> std::io::Result<bool> {
    path.try_exists()
}

enum PrewarmAction<'a> {
    Run(Option<&'a str>),
    Reserve(&'a str),
}

struct PrewarmLock {
    file: std::fs::File,
    path: PathBuf,
    prev_attempts: u32,
}

impl Drop for PrewarmLock {
    fn drop(&mut self) {
        // A child starting concurrently can still own a duplicate of this
        // descriptor. A close alone would leave the lock held until exec.
        if let Err(e) = self.file.unlock() {
            eprintln!("stage=prewarm_unlock path={} {e}", self.path.display());
        }
    }
}

impl PrewarmLock {
    fn open(path: &Path, create: bool, handoff: bool) -> std::io::Result<Option<(Self, bool)>> {
        use std::{fs::TryLockError, io::ErrorKind};
        let mut options = std::fs::OpenOptions::new();
        options.read(true).write(true);
        for _ in 0..4 {
            let (file, created) = match options.clone().create_new(create).open(path) {
                Ok(f) => (f, create),
                Err(e) if create && e.kind() == ErrorKind::AlreadyExists => {
                    match options.open(path) {
                        Ok(f) => (f, false),
                        Err(e) if e.kind() == ErrorKind::NotFound => continue,
                        Err(e) => return Err(e),
                    }
                }
                Err(e) if !create && e.kind() == ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(e),
            };
            // Only a new file can race a reader inspecting its empty banner.
            let mut retries = if created { 3 } else { 0 };
            loop {
                match file.try_lock() {
                    Ok(()) => break,
                    // A concurrent hook can briefly hold the reservation while
                    // inspecting it. Only its designated child needs to wait.
                    Err(TryLockError::WouldBlock) if handoff => {
                        file.lock()?;
                        break;
                    }
                    Err(TryLockError::WouldBlock) if retries > 0 => {
                        retries -= 1;
                        std::thread::sleep(std::time::Duration::from_millis(1));
                    }
                    Err(TryLockError::WouldBlock) => return Ok(None),
                    Err(TryLockError::Error(e)) => return Err(e),
                }
            }
            let lock = Self {
                file,
                path: path.to_owned(),
                prev_attempts: 0,
            };
            if is_same_file_path(&lock.file, path)? {
                return Ok(Some((lock, created)));
            }
        }
        Ok(None)
    }

    fn claim(path: &Path, action: PrewarmAction<'_>) -> std::io::Result<Option<Self>> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let handoff = matches!(action, PrewarmAction::Run(Some(_)));
        let Some((mut lock, created)) = Self::open(path, !handoff, handoff)? else {
            return Ok(None);
        };
        if !created {
            let (raw, age) = read_locked_file_state(&mut lock.file)?;
            let expired = |ttl| age.is_some_and(|d| d >= ttl);
            lock.prev_attempts = match parse_prewarm_lock_state(&raw) {
                PrewarmLockState::Spawning {
                    token,
                    prev_attempts,
                } if matches!(action, PrewarmAction::Run(Some(t)) if t == token)
                    || expired(PREWARM_SPAWN_HANDOFF_TTL) =>
                {
                    prev_attempts
                }
                // Owning the OS lock proves the previous runner exited.
                PrewarmLockState::Running { prev_attempts } => prev_attempts,
                PrewarmLockState::Failed { attempts }
                    if matches!(action, PrewarmAction::Run(None))
                        || expired(prewarm_failure_backoff(attempts)) =>
                {
                    attempts
                }
                PrewarmLockState::LegacyOrEmpty if expired(PREWARM_LEGACY_STALE_TTL) => 0,
                _ => return Ok(None),
            };
        }
        let mut banner = match action {
            PrewarmAction::Run(_) => format!("running pid={}", std::process::id()),
            PrewarmAction::Reserve(token) => format!("spawning token={token}"),
        };
        if lock.prev_attempts != 0 {
            banner.push_str(&format!(" attempts={}", lock.prev_attempts));
        }
        banner.push('\n');
        if let Err(e) = rewrite_locked_file(&mut lock.file, &banner) {
            if created {
                lock.remove();
            }
            return Err(e);
        }
        Ok(Some(lock))
    }

    fn try_acquire_for_run(path: &Path, inherited_token: Option<&str>) -> Result<Option<Self>> {
        Self::claim(path, PrewarmAction::Run(inherited_token))
            .with_context(|| format!("stage=prewarm_lock path={}", path.display()))
    }

    fn remove(self) {
        // Rust opens Windows files with FILE_SHARE_DELETE. Request deletion
        // before unlocking so we cannot erase a successor's failure record.
        remove_prewarm_file(&self.path);
    }

    fn finish_success(self, legacy_lock: &Path) {
        remove_prewarm_file(legacy_lock);
        self.remove();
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
        if let Err(e) = rewrite_locked_file(&mut self.file, &body) {
            eprintln!(
                "stage=prewarm_record_failure path={} {e}",
                self.path.display()
            );
        }
    }
}

fn remove_prewarm_file(path: &Path) {
    if let Err(e) = std::fs::remove_file(path)
        && e.kind() != std::io::ErrorKind::NotFound
    {
        eprintln!("stage=prewarm_cleanup path={} {e}", path.display());
    }
}

fn try_reserve_prewarm_spawn(path: &Path, token: &str) -> bool {
    match PrewarmLock::claim(path, PrewarmAction::Reserve(token)) {
        Ok(lock) => lock.is_some(),
        Err(e) => {
            eprintln!("stage=prewarm_reserve path={} {e}", path.display());
            false
        }
    }
}

fn release_spawn_reservation_if_matching(path: &Path, token: &str) -> std::io::Result<()> {
    if let Some((mut lock, _)) = PrewarmLock::open(path, false, false)? {
        let (raw, _) = read_locked_file_state(&mut lock.file)?;
        if matches!(parse_prewarm_lock_state(&raw),
            PrewarmLockState::Spawning { token: current, .. } if current == token)
        {
            lock.remove();
        }
    }
    Ok(())
}

fn spawn_prewarm_if_unlocked(canon: &Path, lpath: &Path) {
    if cfg!(test) {
        return;
    }
    let token = next_prewarm_lock_token();
    if !try_reserve_prewarm_spawn(lpath, &token) {
        return;
    }
    let spawn = std::env::current_exe().and_then(|exe| {
        let mut cmd = Command::new(exe);
        cmd.arg("prewarm")
            .arg("--root")
            .arg(canon)
            .env(PREWARM_LOCK_TOKEN_ENV, &token)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        olem_proto::configure_no_window_std(&mut cmd, true);
        cmd.spawn()
    });
    if let Err(e) = spawn {
        eprintln!("stage=prewarm_spawn path={} {e}", lpath.display());
        if let Err(e) = release_spawn_reservation_if_matching(lpath, &token) {
            eprintln!("stage=prewarm_release path={} {e}", lpath.display());
        }
    }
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
    fn mode_help_and_new_installs_offer_only_lite_and_full() {
        for command in ["mcp", "setup", "install", "update"] {
            let help = Cli::try_parse_from(["olem", command, "--help"])
                .unwrap_err()
                .to_string();
            assert!(
                help.contains("lite, full") && !help.contains("ultra"),
                "{help}"
            );
        }
        for command in ["install", "update"] {
            assert!(Cli::try_parse_from(["olem", command, "--mode", "ultra"]).is_err());
        }
    }

    #[test]
    fn exec_tee_does_not_report_a_failed_publish_as_a_saved_log() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("log");
        let mut sink = ExecSink::new(&path);
        sink.push(0, b"cannot persist this line\n");
        if path.is_file() {
            std::fs::remove_file(&path).unwrap();
        }
        std::fs::create_dir(&path).unwrap();
        let (output, saved) = sink.finish();
        assert_eq!(output, "cannot persist this line\n");
        assert!(
            saved
                .unwrap_err()
                .to_string()
                .contains("failed to write failure log")
        );
        assert!(path.is_dir());
    }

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
        small_tee.unwrap();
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

        tee_written.unwrap();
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
        tee_written.unwrap();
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
    fn exec_cut_inside_a_line_keeps_diagnostics_without_exposing_a_value_suffix() {
        let dir = tempdir().unwrap();
        let log = dir.path().join("failed.log");
        for (start, private) in [
            ("password=", true),
            ("password: |\n  ", true),
            ("progress=", false),
        ] {
            let mut sink = ExecSink::new_with_limits(&log, 6, 128, 4096);
            sink.push(0, b"start\n");
            sink.push(0, start.as_bytes());
            sink.push(0, &vec![b'w'; EXEC_PARTIAL_LINE_BYTES + 1]);
            sink.push(0, b"retained_value_suffix\nerror: final diagnostic\n");
            let (summary, _) = sink.finish();
            assert_eq!(
                summary.contains("retained_value_suffix"),
                !private,
                "{summary}"
            );
            assert!(summary.contains("error: final diagnostic"), "{summary}");
        }
    }

    #[test]
    fn truncated_exec_recognizes_colored_credential_headers_and_values() {
        let dir = tempdir().unwrap();
        let log = dir.path().join("failed.log");
        let value = "fixture_value_for_truncated_output";
        for (header, indent) in [
            ("pass\x1b[38:5:123mword: |", "  "),
            ("password: |", "\x1b[32m  "),
            ("Authorization: Bea\x1b[0mrer", ""),
        ] {
            let tail = format!("{indent}{value}\nerror: expected failure\n");
            let mut sink = ExecSink::new_with_limits(&log, 6, tail.len(), 4096);
            sink.push(0, format!("start\n{header}\n{tail}").as_bytes());
            let (summary, saved) = sink.finish();
            saved.unwrap();
            for text in [summary, std::fs::read_to_string(&log).unwrap()] {
                assert!(!text.contains(value), "{text}");
                assert!(text.contains("error: expected failure"), "{text}");
            }
        }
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
                line: std::num::NonZeroUsize::MIN,
                var: None,
            },
            Commands::Setup(SetupArgs {
                host: vec![],
                managed: Default::default(),
                other: Default::default(),
                refresh_managed: false,
                all: false,
                yes: false,
                mode: Some(OlemMode::Full),
                policy: Default::default(),
                binary: None,
                dsh_profile: None,
                dsh_home: None,
                disable_conflicts: false,
                dry_run: true,
                json: true,
            }),
            Commands::Install {
                host: HostKind::Claude,
                managed: Default::default(),
                json: false,
                target_dir: None,
                global: false,
                repo_root: None,
                binary: None,
                mode: Some(OlemMode::Full),
                policy: Default::default(),
                dsh_profile: None,
                dsh_home: None,
                dry_run: true,
            },
            Commands::Uninstall {
                host: vec![HostKind::Claude],
                custom: None,
                forget: false,
                managed_only: false,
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

        assert!(crate::test_git::run(&main_ws, &["init", "-q"]).success());
        assert!(crate::test_git::run(&main_ws, &["config", "user.name", "T"]).success());
        assert!(crate::test_git::run(&main_ws, &["config", "user.email", "t@t"]).success());
        std::fs::write(
            main_ws.join("src/lib.rs"),
            "pub fn original_symbol_alpha() -> i32 { 1 }\n",
        )
        .unwrap();
        assert!(crate::test_git::run(&main_ws, &["add", "."]).success());
        assert!(crate::test_git::run(&main_ws, &["commit", "-q", "-m", "init"]).success());
        assert!(
            crate::test_git::run(
                &main_ws,
                &[
                    "worktree",
                    "add",
                    "-q",
                    "-b",
                    "wt-b",
                    linked_ws.to_str().unwrap(),
                ]
            )
            .success()
        );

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
        assert!(crate::test_git::run(&ws, &["init", "-q"]).success());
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
        assert!(crate::test_git::run(root, &["init", "-q"]).success());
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
        let (content, _) = read_locked_file_state(&mut lock.file).unwrap();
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
    fn prewarm_child_waits_for_a_hook_inspecting_its_reservation() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("prewarm.lock");
        assert!(try_reserve_prewarm_spawn(&path, "child"));
        let (reader, _) = PrewarmLock::open(&path, false, false).unwrap().unwrap();
        std::thread::scope(|scope| {
            let child = scope.spawn(|| PrewarmLock::try_acquire_for_run(&path, Some("child")));
            std::thread::sleep(std::time::Duration::from_millis(20));
            drop(reader);
            let lock = child.join().unwrap().unwrap().expect("handoff lost");
            lock.finish_success(&dir.path().join("legacy.lock"));
        });
        assert!(!path.exists());
    }

    #[test]
    #[cfg(unix)]
    fn prewarm_unlocks_even_while_a_child_still_has_the_descriptor() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("prewarm.lock");
        let first = PrewarmLock::try_acquire_for_run(&path, None)
            .unwrap()
            .unwrap();
        let inherited = first.file.try_clone().unwrap();
        assert!(
            PrewarmLock::try_acquire_for_run(&path, None)
                .unwrap()
                .is_none()
        );
        drop(first);
        let recovered = PrewarmLock::try_acquire_for_run(&path, None).unwrap();
        assert!(
            recovered.is_some(),
            "a duplicate descriptor held the released lock"
        );
        drop(inherited);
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
        assert_eq!(
            prewarm_failure_backoff(1),
            std::time::Duration::from_secs(10)
        );
        assert_eq!(
            prewarm_failure_backoff(2),
            std::time::Duration::from_secs(30)
        );
        assert_eq!(
            prewarm_failure_backoff(3),
            std::time::Duration::from_secs(60)
        );
        assert_eq!(
            prewarm_failure_backoff(9),
            std::time::Duration::from_secs(60)
        );

        // Attempt 1 -> blocked before 10s, allowed after 10s.
        assert!(!try_reserve_prewarm_spawn(&wt_lock, "tok-too-soon"));
        backdate(12);
        assert!(try_reserve_prewarm_spawn(&wt_lock, "tok-retry-1"));
        // Another manual run sees the fresh spawning handoff and skips.
        assert!(
            PrewarmLock::try_acquire_for_run(&wt_lock, None)
                .unwrap()
                .is_none()
        );
        // The spawned child with matching token claims ownership and escalates to attempts=2 on failure.
        let child_lock = PrewarmLock::try_acquire_for_run(&wt_lock, Some("tok-retry-1"))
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
        assert!(!try_reserve_prewarm_spawn(&wt_lock, "tok-2-early"));
        backdate(35);
        assert!(try_reserve_prewarm_spawn(&wt_lock, "tok-retry-2"));
        let child_lock2 = PrewarmLock::try_acquire_for_run(&wt_lock, Some("tok-retry-2"))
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
        assert!(!try_reserve_prewarm_spawn(&wt_lock, "tok-3-early"));
        backdate(65);
        assert!(try_reserve_prewarm_spawn(&wt_lock, "tok-retry-3"));
        let child_lock3 = PrewarmLock::try_acquire_for_run(&wt_lock, Some("tok-retry-3"))
            .unwrap()
            .expect("third spawned retry must claim lock");
        child_lock3.finish_failure("still readonly");

        // Manual retry immediately after failure must NOT wait for hook backoff, and success resets lock.
        let manual_retry = PrewarmLock::try_acquire_for_run(&wt_lock, None)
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
        release_spawn_reservation_if_matching(&wt_lock, "tok-after-crash").unwrap();
        assert!(!wt_lock.exists());
    }

    #[tokio::test]
    async fn session_start_l0_warm_hit_schedules_retry_when_failed_prewarm_lock_remains() {
        let dir = tempdir().unwrap();
        let root = dir.path().join("warm-retry-repo");
        std::fs::create_dir_all(root.join("src")).unwrap();
        assert!(crate::test_git::run(&root, &["init", "-q"]).success());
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
