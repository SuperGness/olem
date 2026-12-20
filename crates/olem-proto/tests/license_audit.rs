use olem_proto::{audit_cargo_metadata, evaluate_license_expression, render_third_party_notices};
use std::path::PathBuf;
use std::process::Command;

#[test]
fn workspace_locked_dependency_license_audit_passes() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let ws_root = manifest_dir.parent().unwrap().parent().unwrap();
    let output = Command::new("cargo")
        .args(["metadata", "--format-version", "1", "--locked"])
        .current_dir(ws_root)
        .output()
        .expect("cargo metadata should run");
    assert!(
        output.status.success(),
        "cargo metadata failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let json = String::from_utf8(output.stdout).expect("valid utf-8 metadata");
    let report = audit_cargo_metadata(&json).expect("license audit should succeed");

    assert!(
        !report.uluru_present,
        "uluru (MPL-2.0) must not be present in gix minimal feature graph"
    );
    assert!(
        report.violations.is_empty(),
        "unexpected license violations: {:?}",
        report.violations
    );
    assert!(report.total_external_crates > 50);

    // Verify Cargo legacy '/' syntax handled on live fallible-iterator crate.
    let fallible = report
        .crates
        .iter()
        .find(|c| c.name == "fallible-iterator")
        .expect("fallible-iterator should be in locked dependency graph via rusqlite");
    assert!(fallible.used_legacy_slash);
    assert_eq!(fallible.raw_license, "MIT/Apache-2.0");
    assert_eq!(fallible.selected_license, "MIT");

    // Verify embedded SQLite C source recorded as Public Domain.
    let sqlite = report
        .embedded_components
        .iter()
        .find(|c| c.component.contains("SQLite"))
        .expect("SQLite embedded C component should be registered");
    assert_eq!(sqlite.selected_license, "Public Domain");

    // Verify self_cell -> Apache-2.0 policy pre-registration & evaluation.
    let self_cell = evaluate_license_expression("Apache-2.0 OR GPL-2.0-only").unwrap();
    assert_eq!(self_cell.selected_display(), "Apache-2.0");
    assert!(
        report
            .policy_pre_registrations
            .iter()
            .any(|p| p.name == "self_cell" && p.selected_license == "Apache-2.0")
    );

    let rendered = render_third_party_notices(&report);
    assert!(rendered.contains("fallible-iterator"));
    assert!(rendered.contains("Public Domain"));
    assert!(rendered.contains("self_cell"));
    assert!(rendered.contains("o200k_base"));
    assert!(rendered.contains("No (verified absent)"));
}
