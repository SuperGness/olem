#[cfg(test)]
#[path = "../../test-support/cache.rs"]
mod test_cache;

pub mod aho_corasick;
pub mod arena_csr;
pub mod binary;
mod calls;
mod changes;
pub use calls::*;
pub use changes::*;
pub mod encoding;
pub mod file_meta;
pub mod flight_log;
pub mod git;
pub mod git_snapshot;
pub mod grammar;
pub mod impact_query;
pub mod ipc;
pub mod json_frame;
#[cfg(target_os = "linux")]
pub mod landlock;
pub mod license;
pub mod proc_exec;
pub mod protobuf;
pub mod protocol;
pub mod query_args;
pub mod redact;
#[cfg(target_os = "macos")]
pub mod seatbelt;
pub mod segmented_csr;
pub mod sensitive;
pub mod subrepo;
pub mod svn;
pub mod sync_id;
#[cfg(test)]
#[path = "../../test-support/git.rs"]
mod test_git;
#[cfg(test)]
#[path = "../../test-support/semantic.rs"]
mod test_semantic;
pub mod toml_fields;
pub mod workspace_filter;
pub mod xml;

pub use arena_csr::{
    CompactEdge, CompactExport, CsrSemanticGraph, EncodedSegment, ReadOnlyMmap, SegmentedDeltaPlan,
    SegmentedGraphBuilder, SegmentedSemanticGraph, StringArena, current_live_rss_bytes,
    current_peak_rss_bytes, norm_rel_path, norm_rel_path_cow, process_rss_bytes,
};
pub use encoding::{
    DecodedFile, LineEnding, read_regular_file, read_regular_file_bounded,
    read_regular_file_with_metadata,
};
pub use flight_log::{
    DiskIoBucket, DiskIoCounters, DiskIoThreadGuard, FlightEntry, attach_disk_io_bucket,
    current_disk_io_bucket, format_concise_error, init_flight_log_file, log_daemon_event,
    next_req_id, now_epoch_ms, panic_payload_message, recent_flights, record_disk_read,
    record_disk_skip_binary, record_disk_skip_oversize, record_disk_write, record_flight,
    snapshot_disk_io, spawn_blocking_with_disk_io, with_request_disk_io,
};
pub use git::{
    DaemonDiscoveryRecord, LeaderLock, ProcessIdentity, RepoIdentity, TxLock,
    capture_process_identity, collect_git_tracked_rel_paths, discover_repo, discover_repo_fast,
    gc_stale_non_git_workspaces, gc_stale_non_git_workspaces_in, git_readonly, has_ntfs_ads_str,
    has_windows_reserved_device_name, is_drive_relative_path, is_pid_alive, is_same_process_alive,
    is_user_home_dir, is_user_home_dir_with_home, non_git_workspaces_root, normalize_canon_path,
    olem_cache_root, parse_file_uri_or_path, parse_file_uri_str_for_platform, paths_eq_platform,
    query_file_os_identity, remove_file_with_windows_retry, rename_with_windows_retry,
    strip_prefix_platform, strip_prefix_platform_str, strip_windows_verbatim_prefix,
    strip_windows_verbatim_prefix_str,
    terminate_pid_gracefully, try_lock_file, try_normalize_canon_path, user_home_dir,
    write_bytes_atomic, write_json_atomic,
};
pub use grammar::GrammarId;
pub use ipc::{
    IpcListener, IpcStream, MAX_IPC_REQUEST_BYTES, MAX_IPC_RESPONSE_BYTES, cleanup_endpoint_file,
    endpoint_exists, read_ipc_frame_async, read_ipc_frame_sync,
    send_daemon_sync, send_daemon_sync_cancellable, sweep_stale_ipc_endpoints,
    write_ipc_frame_async, write_ipc_frame_sync,
};
pub use license::{
    AuditReport, CrateLicenseAudit, EmbeddedComponentAudit, LicenseAuditError, LicenseDecision,
    audit_cargo_metadata, evaluate_license_expression, render_third_party_notices,
};
#[cfg(windows)]
pub use proc_exec::create_windows_junction;
pub use proc_exec::{
    BoundedOutput, CommandOutputFuture, CommandOutputSink, CommandOutputStream, CommandSpawnError,
    JobQuotaLimits,
    NullCommandOutputSink, ProcessTreeGuard, capture_client_toolchain_env, configure_no_window_std,
    configure_no_window_tokio, quote_shell_arg_for_platform, release_process_freed_memory,
    resolve_windows_command_program, run_command_bounded_async, run_command_bounded_sync,
    run_command_bounded_sync_with_stdin, spawn_detached_daemon, split_posix_shell_words,
};
pub use protocol::*;
pub use redact::regex_is_match;
pub use sensitive::is_sensitive_path;
pub use subrepo::{
    ContainerTopology, DiscoveredSubrepo, detect_manifest_toolchain, discover_container_topology,
    try_discover_nested_manifest_roots,
};
pub use sync_id::{Lock, RwLock, TempDirGuard, next_unique_id};
pub use workspace_filter::{
    VCS_METADATA_DIRS, VcsKind, WorkspaceIgnoreConfig, detect_vcs_kind, has_any_vcs_marker,
    has_cachedir_tag, is_agent_host_dir_name, is_editor_config_dir_name,
    is_fingerprint_candidate_dir_name, is_fingerprint_noise_dir,
    is_high_confidence_fingerprint_noise_dir, is_junk_file_name, is_olem_internal_dir_name,
    is_os_or_editor_transient_file_name, is_unambiguous_noise_dir_name,
    is_unambiguous_non_editable_dir_name, is_vcs_metadata_dir_name, load_workspace_ignore_config,
    load_workspace_ignore_config_from_paths, path_explicitly_enters, protected_edit_ancestor_dir,
    rel_path_explicitly_enters, resolve_global_gitignore, resolve_global_gitignore_candidates,
    root_has_gitignore_coverage, should_prune_verify_snapshot_entry, should_prune_walk_dir,
    should_prune_walk_dir_with_config, should_prune_walk_entry, subtree_has_gitignore_coverage,
};
pub fn user_config_candidates() -> Vec<std::path::PathBuf> {
    let mut candidates = Vec::new();
    for (var, sub) in [
        ("XDG_CONFIG_HOME", "olem/config.toml"),
        ("HOME", ".config/olem/config.toml"),
    ] {
        if let Ok(v) = std::env::var(var)
            && !v.trim().is_empty()
        {
            candidates.push(std::path::PathBuf::from(v).join(sub));
        }
    }
    #[cfg(windows)]
    if let Ok(a) = std::env::var("APPDATA")
        && !a.trim().is_empty()
    {
        candidates.push(std::path::PathBuf::from(a).join("olem/config.toml"));
    }
    candidates
}
