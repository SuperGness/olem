pub mod conflicts;
pub mod daemon;
pub mod engine;
mod followup;
pub mod installer;
pub mod jsonrpc;
pub mod mcp;
pub mod session;

// Operation and request IDs are caller input. Only include a single safe token in
// diagnostics and shell examples. The underlying receipt key is unchanged.
pub(crate) fn diagnostic_id(input: Option<&str>) -> Option<&str> {
    input.filter(|id| {
        !id.is_empty()
            && id.len() <= 128
            && !id.starts_with('-')
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            && olem_firewall::redact_secrets(id).1 == 0
    })
}

#[cfg(test)]
#[path = "../../test-support/cache.rs"]
mod test_cache;

#[cfg(test)]
#[path = "../../test-support/project.rs"]
mod test_project;

pub use conflicts::{
    ConflictDisableAction, ConflictSeverity, DetectedConflict, disable_hard_conflicts,
    scan_host_conflicts,
};

pub use daemon::{DaemonClient, DaemonServer, DaemonSessionClient};
pub use engine::{CommitFaultBoundary, OlemEngine, VerifyStartOutcome};
pub use installer::{
    DetectedHostInfo, GlobalHostPaths, InstallOptions, InstallPolicy, InstallReport, OLEM_LOGO_SVG,
    PI_EXTENSION_FILENAME, PI_EXTENSION_MARKER, RulePolicy, codex_config_has_olem,
    codex_toml_extract_olem_cmd_args, codex_toml_olem_server, detect_host_statuses,
    detect_workspace_host_statuses, ensure_permanent_global_binary, extract_managed_block_mode,
    extract_managed_block_version, find_executable_in_path, find_olem_in_path, install_agy,
    install_claude, install_codex, install_codex_global,
    install_dsh, install_dsh_global, install_dsh_with_profile, install_pi,
    install_pi_global, is_dir_in_windows_user_path, is_ephemeral_exec_path, uninstall_agy,
    uninstall_agy_global, uninstall_claude, uninstall_claude_global, uninstall_codex,
    uninstall_codex_global, uninstall_dsh_global,
    uninstall_pi, uninstall_pi_global,
};
pub use jsonrpc::McpToolDef;
pub use mcp::{
    BinarySignature, DynamicDaemonRouter, OlemMcpServer, has_binary_changed,
    render_impact_u_shaped, render_impact_u_shaped_capped, run_stdio_mcp_with_options,
    tool_definitions_for_mode,
    tool_definitions_with_options, tool_definitions_with_sidecar,
};

#[cfg(test)]
fn write_calc_fixture(root: &std::path::Path) {
    use test_project::write_file;

    write_file(
        root.join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        root.join("src/lib.rs"),
        "pub mod calc;\npub fn entry(v: i32) -> i32 {\n    calc::compute(v)\n}\n",
    );
    write_file(
        root.join("src/calc.rs"),
        "pub fn compute(v: i32) -> i32 {\n    let doubled = v * 2;\n    doubled + 1\n}\n",
    );
}
