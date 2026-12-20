use olem_graph::analyze_impact_shared;
use olem_proto::{
    EdgeKind, EdgeSource, ExportedSymbolSig, ImpactResponse, SemanticEdge, SemanticIndexSnapshot,
};
use std::sync::Arc;

fn snapshot() -> Arc<SemanticIndexSnapshot> {
    Arc::new(SemanticIndexSnapshot {
        worktree_id: "wt".into(),
        lang: "rust".into(),
        config_hash: String::new(),
        tree_stamp: String::new(),
        exports: vec![],
        edges: [
            ("src/a.rs", "A::run"),
            ("src2/a.rs", "A::run"),
            ("src/b.rs", "B::run"),
            ("", "A::run"),
            ("src/b.rs", "A.run."),
            ("src/c.rs", "stop"),
        ]
        .into_iter()
        .enumerate()
        .map(|(i, (file, symbol))| {
            SemanticEdge::new(
                ("client.rs", format!("caller{i}"), i + 1),
                (file, symbol, 1),
                EdgeKind::Calls,
                EdgeSource::SyntaxInferred,
                "",
            )
        })
        .collect(),
    })
}

fn lines(r: ImpactResponse) -> Vec<usize> {
    r.inferred_edges.iter().map(|e| e.from_line).collect()
}

#[test]
fn short_alias_cannot_expand_a_qualified_query_into_another_namespace() {
    use olem_proto::{CsrSemanticGraph, SegmentedSemanticGraph, impact_query::first_hop_callers};

    let dir = tempfile::tempdir().unwrap();
    let mut snap = snapshot();
    let edges = &mut Arc::make_mut(&mut snap).edges;
    for (edge, symbol) in edges.iter_mut().zip([
        "A::run",
        "alpha::A::run",
        "beta::A::run",
        "A.run.",
        "run",
        "alpha.A.run",
    ]) {
        edge.to_symbol = symbol.into();
        if !edge.to_file.is_empty() {
            edge.to_file = "services.rs".into();
        }
    }
    let query = ["alpha::A::run".into()];
    let expected = [1, 2, 4, 6];
    let result = analyze_impact_shared(
        dir.path(),
        std::slice::from_ref(&snap),
        &[],
        &query,
        &[],
        None,
        None,
    )
    .unwrap();
    assert_eq!(lines(result), expected);

    let graph = CsrSemanticGraph::from_snapshots([snap.as_ref()]);
    assert_eq!(
        first_hop_callers(&graph, &query, &[]),
        expected.map(|line| ("client.rs".into(), format!("caller{}", line - 1)))
    );
    let (segmented, _) = SegmentedSemanticGraph::build_and_encode_snapshot(&snap);
    let subset = segmented.query_impact_subgraph("wt", "rust", "", "", &query, &[], &[]);
    assert_eq!(
        subset.edges.iter().map(|e| e.from_line).collect::<Vec<_>>(),
        expected
    );
}

#[test]
fn batch_scope_keeps_unresolved_calls_and_excludes_sibling_directories() {
    let dir = tempfile::tempdir().unwrap();
    let snap = [snapshot()];
    let query = |paths: &[String]| {
        lines(
            analyze_impact_shared(
                dir.path(),
                &snap,
                &[],
                &["A::run".into(), "stop".into(), "stop".into()],
                paths,
                None,
                None,
            )
            .unwrap(),
        )
    };
    assert_eq!(query(&["./src/".into(), "src/".into()]), [1, 4, 5, 6]);
    assert_eq!(query(&[]), [1, 2, 4, 5, 6]);
}

#[test]
fn directory_only_includes_descendants_without_matching_sibling_prefixes() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(
        lines(
            analyze_impact_shared(
                dir.path(),
                &[snapshot()],
                &[],
                &[],
                &["src/".into()],
                None,
                None
            )
            .unwrap()
        ),
        [1, 3, 5, 6]
    );
}

#[test]
fn concurrent_queries_do_not_share_scope() {
    let dir = tempfile::tempdir().unwrap();
    let snap = [snapshot()];
    std::thread::scope(|scope| {
        for (file, expected) in [("src/a.rs", 1), ("src2/a.rs", 2)] {
            let root = dir.path();
            let shared = &snap;
            scope.spawn(move || {
                for _ in 0..4 {
                    assert_eq!(
                        lines(
                            analyze_impact_shared(
                                root,
                                shared,
                                &[],
                                &["A::run".into()],
                                &[file.into()],
                                None,
                                None
                            )
                            .unwrap()
                        ),
                        [expected, 4]
                    );
                }
            });
        }
    });
}

#[test]
fn signature_filter_ignores_substrings_in_paths_and_signature_text() {
    let dir = tempfile::tempdir().unwrap();
    let prev = ["a.rs", "data.rs", "z.rs"].map(|file| ExportedSymbolSig {
        file: file.into(),
        symbol: "foo".into(),
        kind: "fn".into(),
        signature: "fn foo() /* a.rs */".into(),
        sig_hash: "old".into(),
        line: 1,
    });
    let result =
        analyze_impact_shared(dir.path(), &[], &prev, &[], &["a.rs".into()], None, None).unwrap();
    assert_eq!(
        result.signature_changes,
        ["removed a.rs:foo `fn foo() /* a.rs */`"]
    );
}

#[test]
fn invalid_line_keeps_callers_and_reports_file_length() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("src")).unwrap();
    std::fs::write(dir.path().join("src/a.rs"), "fn run() {}\n").unwrap();
    let r = analyze_impact_shared(
        dir.path(),
        &[snapshot()],
        &[],
        &[],
        &["src/a.rs".into()],
        Some(usize::MAX),
        None,
    )
    .unwrap();
    assert_eq!(r.inferred_edges.len(), 1);
    assert!(r.slice.is_none());
    assert!(
        r.warnings
            .iter()
            .any(|w| w.contains("no backward slice for src/a.rs:") && w.contains("1 lines"))
    );
}

#[test]
fn reject_zero_line_before_analysis() {
    let dir = tempfile::tempdir().unwrap();
    let err = analyze_impact_shared(dir.path(), &[], &[], &[], &["a.rs".into()], Some(0), None)
        .unwrap_err();
    assert!(err.to_string().contains("line starts at 1"));
}

#[test]
fn suggested_commands_keep_each_test_name_in_one_argument() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("Cargo.toml"),
        "[package]\nname='quoted'\nversion='0.1.0'\nedition='2024'\n",
    )
    .unwrap();
    std::fs::create_dir(dir.path().join("tests")).unwrap();
    std::fs::write(dir.path().join("tests/a b.rs"), "#[test] fn check() {}\n").unwrap();
    std::fs::write(dir.path().join("pom.xml"), "").unwrap();
    let paths = ["tests/a b.rs".into(), "tests/Team'sTest.java".into()];
    let commands = || {
        analyze_impact_shared(dir.path(), &[], &[], &[], &paths, None, None)
            .unwrap()
            .suggested_checks
            .into_iter()
            .filter(|c| c.kind == "test")
            .filter_map(|c| c.command)
            .collect::<Vec<_>>()
    };
    let first = commands();
    if cfg!(windows) {
        assert!(first.contains(&"cargo test --test \"a b\"".into()));
        assert!(first.contains(&"mvn -B -o test -Dtest=\"Team'sTest\"".into()));
    } else {
        assert!(first.contains(&"cargo test --test 'a b'".into()));
        assert!(first.contains(&r"mvn -B -o test -Dtest='Team'\''sTest'".into()));
    }
    std::fs::remove_file(dir.path().join("pom.xml")).unwrap();
    std::fs::write(dir.path().join("build.gradle"), "").unwrap();
    let expected_gradle = if cfg!(windows) {
        "gradle --no-daemon --offline test --tests \"*Team'sTest\""
    } else {
        r"gradle --no-daemon --offline test --tests '*Team'\''sTest'"
    };
    assert!(commands().contains(&expected_gradle.into()));
}

#[test]
fn lexical_audit_keeps_an_unresolved_target_next_to_a_known_call() {
    let dir = tempfile::tempdir().unwrap();
    let mut snap = snapshot();
    let edges = &mut Arc::make_mut(&mut snap).edges;
    edges.truncate(1);
    edges[0].to_symbol = "confirmed".into();
    std::fs::write(
        dir.path().join("client.rs"),
        "fn main() { confirmed(); unknown_call(); }\n",
    )
    .unwrap();
    let result = analyze_impact_shared(
        dir.path(),
        &[snap],
        &[],
        &["confirmed".into(), "unknown_call".into()],
        &[],
        None,
        None,
    )
    .unwrap();
    assert_eq!(result.inferred_edges.len(), 1);
    assert_eq!(result.unresolved_lexical_hits.len(), 1);
    assert!(result.unresolved_lexical_hits[0].contains("client.rs:L1:"));
}

#[test]
fn lexical_audit_can_resume_after_a_quoted_unicode_name() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("client.rs"),
        "let label = \"余额\"; 余额();\n",
    )
    .unwrap();
    let result = analyze_impact_shared(
        dir.path(),
        &[],
        &[],
        &["余额".into()],
        &["client.rs".into()],
        None,
        None,
    )
    .unwrap();
    assert_eq!(result.unresolved_lexical_hits.len(), 1);
    assert!(!result.lexical_audit_incomplete);
}

#[cfg(unix)]
#[test]
fn lexical_audit_reports_an_unreadable_candidate_instead_of_claiming_coverage() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let hidden = dir.path().join("hidden.rs");
    std::fs::write(dir.path().join("client.rs"), "fn main() {}\n").unwrap();
    std::fs::write(&hidden, "pub fn request() { update_account(); }\n").unwrap();
    std::fs::set_permissions(&hidden, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::File::open(&hidden).is_ok() {
        return; // A privileged test process can still read this file.
    }
    let result = analyze_impact_shared(
        dir.path(),
        &[],
        &[],
        &["update_account".into()],
        &["client.rs".into()],
        None,
        None,
    )
    .unwrap();
    assert!(result.lexical_audit_incomplete);
    assert!(
        result
            .warnings
            .iter()
            .any(|w| w.contains("hidden.rs") && w.contains("lexical"))
    );
}

#[test]
fn gradle_kotlin_checks_name_the_manifest_that_will_run() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("build.gradle.kts"), "").unwrap();
    let result =
        analyze_impact_shared(dir.path(), &[], &[], &[], &["Main.java".into()], None, None)
            .unwrap();
    assert!(result.suggested_checks.iter().any(|c| {
        c.target == "build.gradle.kts"
            && c.command.as_deref() == Some("gradle --no-daemon --offline testClasses")
    }));
}

#[test]
fn invalid_package_manifest_does_not_silently_hide_test_runner_discovery() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("package.json"), "{bad json").unwrap();
    let result = analyze_impact_shared(
        dir.path(),
        &[],
        &[],
        &[],
        &["tests/widget.test.js".into()],
        None,
        None,
    )
    .unwrap();
    assert_eq!(
        result
            .warnings
            .iter()
            .filter(|w| w.contains("package.json"))
            .count(),
        1
    );
    assert!(
        result
            .suggested_checks
            .iter()
            .any(|c| c.kind == "test" && c.command.is_none())
    );
}

#[test]
fn nested_eslint_config_does_not_narrow_the_root_lint_command() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir_all(root.join("node_modules/.bin")).unwrap();
    std::fs::write(root.join("node_modules/.bin/eslint"), "").unwrap();
    std::fs::write(root.join("eslint.config.js"), "").unwrap();
    let report = analyze_impact_shared(
        root,
        &[],
        &[],
        &[],
        &["app/lib/eslint.config.js".into()],
        None,
        None,
    )
    .unwrap();
    let root_check = report
        .suggested_checks
        .iter()
        .find(|c| c.target == "eslint.config.js")
        .unwrap();
    assert_eq!(
        root_check.command.as_deref(),
        Some("./node_modules/.bin/eslint .")
    );
}
