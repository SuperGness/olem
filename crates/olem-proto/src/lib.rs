pub mod budget;
pub mod encoding;
pub mod git;
pub mod grammar;
pub mod ipc;
pub mod license;
pub mod proc_exec;
pub mod protocol;
pub mod sensitive;

pub use budget::CallBudget;
pub use encoding::{DecodedFile, LineEnding};
pub use git::{
    DaemonDiscoveryRecord, LeaderLock, RepoIdentity, TxLock, current_parent_pid, discover_gix_repo,
    discover_gix_repo_isolated, discover_repo, discover_repo_fast, is_pid_alive,
    normalize_canon_path,
};
pub use grammar::GrammarId;
pub use ipc::{
    IpcListener, IpcStream, cleanup_endpoint_file, endpoint_exists, send_daemon_oneway_sync,
    send_daemon_sync, sweep_stale_ipc_endpoints,
};
pub use license::{
    AuditReport, CrateLicenseAudit, EmbeddedComponentAudit, LicenseAuditError, LicenseDecision,
    audit_cargo_metadata, evaluate_license_expression, render_third_party_notices,
};
pub use proc_exec::{
    BoundedOutput, JobQuotaLimits, ProcessTreeGuard, capture_client_toolchain_env,
    open_rotating_daemon_log, release_process_freed_memory, run_command_bounded_sync,
    run_command_bounded_sync_with_stdin, spawn_detached_daemon,
};
pub use protocol::*;
pub use sensitive::is_sensitive_path;
