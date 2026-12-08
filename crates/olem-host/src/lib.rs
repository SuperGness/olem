pub mod daemon;
pub mod engine;
pub mod installer;
pub mod mcp;

pub use daemon::{DaemonClient, DaemonServer, DaemonSessionClient};
pub use engine::{CommitFaultBoundary, OlemEngine, VerifyStartOutcome};
pub use installer::{
    InstallOptions, InstallReport, install_agy, install_claude, install_codex, install_dsh,
    install_dsh_profile, uninstall_agy, uninstall_claude, uninstall_codex, uninstall_dsh,
    uninstall_dsh_profile,
};
pub use mcp::{
    BinarySignature, OlemMcpServer, has_binary_changed, m1_tool_definitions,
    render_impact_u_shaped, run_stdio_mcp, run_stdio_mcp_with_options, tool_definitions_for_mode,
    tool_definitions_with_sidecar,
};
