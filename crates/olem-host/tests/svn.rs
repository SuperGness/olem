#[path = "../../test-support/cache.rs"]
mod test_cache;
#[path = "../../test-support/svn.rs"]
mod test_svn;

use olem_host::{OlemEngine, OlemMcpServer};
use olem_proto::{EdgeSource, ExploreRequest, ExploreResultItem, ImpactRequest};
use serde_json::{Value, json};
use std::{fs, path::Path, process::Command};
use test_svn::{Fixture, run};

fn change(root: &Path, n: usize) {
    fs::write(
        root.join("order.ts"),
        format!("export function price() {{ return {n} }}\n"),
    )
    .unwrap();
    fs::write(
        root.join("ledger.test.ts"),
        format!("test('ledger {n}', () => {{}})\n"),
    )
    .unwrap();
    fs::write(root.join(".env"), format!("PRIVATE_MARKER_{n}\n")).unwrap();
}

fn setup() -> Option<Fixture> {
    let mut f = Fixture::new()?;
    f.root = f.root.join("trunk 空");
    fs::create_dir(&f.root).unwrap();
    change(&f.root, 1);
    fs::write(
        f.root.join("old & file@2.ts"),
        "export function old_api() {}\n",
    )
    .unwrap();
    fs::write(f.root.join("empty"), "").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("order.ts", f.root.join("shortcut")).unwrap();
    run(f.root.parent().unwrap(), &["add", "trunk 空"]);
    run(&f.root, &["commit", "-m", "seed & start"]);
    run(&f.root, &["delete", "old & file@2.ts@"]);
    for n in 2..=3 {
        change(&f.root, n);
        run(&f.root, &["commit", "-m", &format!("update {n}")]);
    }
    Some(f)
}

async fn explore(server: &OlemMcpServer, request: Value) -> String {
    server
        .invoke_tool_json("olem_explore", request)
        .await
        .unwrap()
}

async fn query(server: &OlemMcpServer, args: &str) -> String {
    explore(server, json!({"queries":[{"kind":"svn","args":args}]})).await
}

#[tokio::test]
async fn svn_history_survives_restart_and_incremental_refresh_does_not_reread_old_revisions() {
    let Some(f) = setup() else { return };
    let root = &f.root;
    let server = OlemMcpServer::direct(OlemEngine::open(root).unwrap());
    let log = query(&server, "log -v -l 3 -- order.ts").await;
    for term in ["r3 |", "r2 |", "r1 |", "seed & start", "M ledger.test.ts"] {
        assert!(log.contains(term), "{log}");
    }
    assert!(!log.contains(".env") && !log.contains("trunk 空/"), "{log}");
    drop(server);
    let cache = olem_proto::discover_repo(root)
        .olem_data_dir()
        .join("svn-history.json");
    let saved = fs::read(&cache).unwrap();
    let offline = f.tmp.path().join("offline");
    fs::rename(&f.repo, &offline).unwrap();
    let engine = OlemEngine::open(root).unwrap();
    let server = OlemMcpServer::direct(engine.clone());
    let result = engine
        .impact(ImpactRequest {
            paths: vec!["order.ts".into()],
            ..Default::default()
        })
        .await
        .unwrap();
    let pair = result
        .co_changes
        .iter()
        .find(|c| c.co_file == "ledger.test.ts")
        .unwrap_or_else(|| panic!("{result:?}"));
    assert_eq!(
        (pair.support, pair.total_target_commits, pair.source),
        (3, 3, EdgeSource::SvnCoChange)
    );
    assert_eq!(pair.examples[0].commit, "r3");
    assert!(
        result
            .inferred_edges
            .iter()
            .any(|e| e.source == EdgeSource::SvnCoChange)
    );
    let tests: Value =
        serde_json::from_str(&olem_graph::related_tests(&result, true, None).unwrap()).unwrap();
    assert_eq!(tests["tests"][0]["path"], "ledger.test.ts", "{tests}");
    assert_eq!(tests["tests"][0]["rank"], "co_change", "{tests}");
    assert_eq!(tests["tests"][0]["evidence"][0]["support"], 3, "{tests}");
    let report = server
        .invoke_tool_json("olem_impact", json!({"paths":["ledger.test.ts"]}))
        .await
        .unwrap();
    assert!(
        report.contains("SVN Co-Changes") && !report.contains("Git Co-Changes"),
        "{report}"
    );
    assert_eq!(
        fs::read(&cache).unwrap(),
        saved,
        "warm analysis contacted the unavailable repository"
    );
    let stale = query(&server, "log --refresh -l1").await;
    assert!(
        stale.contains("using cache through r3") && stale.contains("update 3"),
        "{stale}"
    );
    fs::rename(offline, &f.repo).unwrap();
    // Rewrite a revprop on the temporary repository. A full history fetch would see the new message.
    let message = f.tmp.path().join("message");
    fs::write(&message, "changed old message").unwrap();
    assert!(
        Command::new("svnadmin")
            .arg("setlog")
            .arg(&f.repo)
            .args(["--bypass-hooks", "-r1"])
            .arg(message)
            .status()
            .unwrap()
            .success()
    );
    change(root, 4);
    run(root, &["commit", "-m", "fourth"]);
    let updated = query(&server, "log -r 4:1").await;
    assert!(
        updated.contains("fourth")
            && updated.contains("seed & start")
            && !updated.contains("refresh failed"),
        "{updated}"
    );
    assert_eq!(updated.matches("r3 |").count(), 1, "{updated}");
    let pairs = olem_graph::compute_cochanges(root, &["order.ts".into()]).unwrap();
    assert_eq!(pairs[0].support, 4);
    assert!(!root.join(".olem-data").exists());
}

#[tokio::test]
async fn svn_queries_history_search_outlines_and_sensitive_paths_share_the_pinned_revision() {
    let Some(f) = setup() else { return };
    change(&f.root, 99);
    let engine = OlemEngine::open(&f.root).unwrap();
    let server = OlemMcpServer::direct(engine.clone());
    let mixed = explore(
        &server,
        json!({"svn_rev":"2", "read_files":["order.ts", "old & file@2.ts"]}),
    )
    .await;
    assert!(
        mixed.contains("return 2")
            && mixed.contains("[Error]")
            && mixed.contains("old & file@2.ts"),
        "{mixed}"
    );
    let text = explore(&server, json!({
        "svn_rev":1,
        "queries":[{"kind":"lexical","pattern":"old_api"},{"kind":"files","pattern":"*"},
            {"kind":"regex","pattern":"return [0-9]+"},{"kind":"ast","pattern":"return $N","lang":"typescript"}],
        "read_files":["order.ts#price", "old & file@2.ts:1-1", ".env"],
        "outline_paths":["old & file@2.ts"]
    })).await;
    for term in [
        "SVN snapshot",
        "svn_rev=r1",
        "old_api",
        "1|export function price() { return 1 }",
        "1|export function old_api()",
        "Redacted sensitive paths",
    ] {
        assert!(text.contains(term), "{term} missing in {text}");
    }
    for term in [
        "return 99",
        "PRIVATE_MARKER",
        "shortcut",
        "git_ref=",
        ", rev=",
    ] {
        assert!(!text.contains(term), "{text}");
    }
    let outline = explore(
        &server,
        json!({"svn_rev":"r1", "outline_paths":["old & file@2.ts"]}),
    )
    .await;
    assert!(
        outline.contains("Outline old & file@2.ts") && outline.contains("old_api"),
        "{outline}"
    );
    let cat = query(&server, "cat -r1 -- 'old & file@2.ts'").await;
    assert!(cat.contains("old_api"), "{cat}");
    let diff = query(&server, "diff -c 2 -- order.ts").await;
    assert!(
        diff.contains("return 1") && diff.contains("return 2"),
        "{diff}"
    );
    let local = query(&server, "diff").await;
    assert!(
        local.contains("return 99") && !local.contains("PRIVATE_MARKER"),
        "{local}"
    );
    let scoped = query(&server, "diff -- order.ts").await;
    assert!(
        scoped.contains("return 99") && !scoped.contains("ledger.test.ts"),
        "{scoped}"
    );
    let status = query(&server, "status").await;
    assert!(status.contains("order.ts"), "{status}");
    let named = "新 file@1.ts";
    fs::write(f.root.join(named), "base\n").unwrap();
    run(&f.root, &["add", "新 file@1.ts@"]);
    fs::write(f.root.join(named), "edited\n").unwrap();
    for cmd in ["status -- '新 file@1.ts'", "diff -- '新 file@1.ts'"] {
        let output = query(&server, cmd).await;
        assert!(output.contains(named), "{output}");
    }
    let head = explore(
        &server,
        json!({"svn_rev":"HEAD", "read_files":["order.ts"]}),
    )
    .await;
    assert!(
        head.contains("svn_rev=r3") && head.contains("return 3") && !head.contains("return 99"),
        "{head}"
    );
    for args in [
        "commit",
        "cat -- ../other",
        "log -- file:///tmp/repo",
        "diff --diff-cmd echo",
        "cat -r2 -- .env",
        "diff -- ^/trunk",
        "log --config-dir /tmp",
    ] {
        let req: ExploreRequest =
            serde_json::from_value(json!({"queries":[{"kind":"svn","args":args}]})).unwrap();
        let resp = engine.explore(req).await.unwrap();
        assert!(
            matches!(resp.results[0], ExploreResultItem::Error { .. }),
            "{args}: {resp:?}"
        );
    }
    for args in [
        json!({"git_ref":"HEAD", "svn_rev":"HEAD"}),
        json!({"svn_rev":"1", "queries":[{"kind":"svn","args":"status"}]}),
    ] {
        let req: ExploreRequest = serde_json::from_value(args).unwrap();
        assert!(req.checked_outline_paths().is_err());
    }
}

#[tokio::test]
async fn svn_messages_are_redacted_before_persisting_history() {
    let Some(f) = Fixture::new() else { return };
    fs::write(f.root.join("a.rs"), "fn example() {}\n").unwrap();
    run(&f.root, &["add", "a.rs"]);
    let marker = "fixture-value-to-remove";
    let msg = format!("ordinary subject\ndb:\n  password: |\n    {marker}\n  port: 5432");
    run(&f.root, &["commit", "-m", &msg]);
    let server = OlemMcpServer::direct(OlemEngine::open(&f.root).unwrap());
    let log = query(&server, "log -l1").await;
    let path = olem_proto::discover_repo(&f.root)
        .olem_data_dir()
        .join("svn-history.json");
    let saved = fs::read_to_string(path).unwrap();
    for text in [log, saved] {
        assert!(text.contains("ordinary subject") && text.contains("port: 5432"));
        assert!(!text.contains(marker));
    }
}

#[tokio::test]
async fn svn_log_reads_the_last_complete_window_during_a_refresh() {
    let Some(f) = setup() else { return };
    let server = OlemMcpServer::direct(OlemEngine::open(&f.root).unwrap());
    assert!(query(&server, "log -l1").await.contains("update 3"));
    let dir = olem_proto::discover_repo(&f.root).olem_data_dir();
    let lock = olem_proto::try_lock_file(&dir.join("svn-history.lock"))
        .unwrap()
        .unwrap();
    let saved = fs::read(dir.join("svn-history.json")).unwrap();
    let log = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        query(&server, "log --refresh -l1"),
    )
    .await;
    drop(lock);
    let log = log.expect("query blocked on the refresh lock");
    assert!(
        log.contains("refresh in progress")
            && log.contains("using cache through r3")
            && log.contains("update 3"),
        "{log}"
    );
    assert_eq!(fs::read(dir.join("svn-history.json")).unwrap(), saved);
    assert!(
        !query(&server, "log -l1")
            .await
            .contains("refresh in progress")
    );
}

#[tokio::test]
async fn svn_does_not_report_a_missing_target_as_clean_or_silently_replace_a_revision() {
    let Some(f) = setup() else { return };
    let engine = OlemEngine::open(&f.root).unwrap();
    for (args, expected) in [
        ("status -- absent/child", "W155010"),
        ("log -r 1 --revision=3", "one revision"),
        ("cat -r1 -r2 -- order.ts", "one revision"),
        ("diff --change=1 -c2", "one revision"),
        ("diff -c1 -r2", "one revision"),
        ("diff -c0", "positive"),
        ("log -l1 --limit=3", "one limit"),
    ] {
        let req = serde_json::from_value(json!({"queries":[{"kind":"svn", "args":args}]})).unwrap();
        let result = engine.explore(req).await.unwrap();
        assert!(
            matches!(&result.results[0], ExploreResultItem::Error { message, query_index: 0 } if message.contains(expected)),
            "{args}: {result:?}"
        );
    }
}

#[tokio::test]
async fn svn_refresh_does_not_join_unrelated_histories_at_the_same_url() {
    let Some(f) = setup() else { return };
    let root = &f.root;
    let server = OlemMcpServer::direct(OlemEngine::open(root).unwrap());
    let targets = ["order.ts".to_owned()];
    assert_eq!(
        olem_graph::compute_cochanges(root, &targets).unwrap()[0].support,
        3
    );
    let wc = root.parent().unwrap();
    let url = olem_proto::svn::WorkingCopy::open(wc).unwrap().url;
    run(wc, &["copy", "trunk 空", "replacement"]);
    run(wc, &["commit", "-m", "branch", "replacement"]);
    run(wc, &["delete", &format!("{url}/trunk 空"), "-m", "remove"]);
    run(
        wc,
        &[
            "copy",
            &format!("{url}/replacement"),
            &format!("{url}/trunk 空"),
            "-m",
            "replace",
        ],
    );
    run(wc, &["update"]);
    let log = query(&server, "log --refresh -v").await;
    assert!(
        log.contains("replace") && !log.contains("update 3"),
        "{log}"
    );
    assert!(
        olem_graph::compute_cochanges(root, &targets)
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn svn_large_commit_counts_files_before_filtering_the_checkout_and_protected_paths() {
    let Some(f) = Fixture::new() else { return };
    let project = f.root.join("project");
    fs::create_dir(&project).unwrap();
    for i in 1..=3 {
        change(&project, i);
        for n in 0..28 {
            fs::write(f.root.join(format!("outside-{n}")), i.to_string()).unwrap();
        }
        if i == 1 {
            run(&f.root, &["add", "--force", "."]);
        }
        run(&f.root, &["commit", "-m", &format!("bulk {i}")]);
    }
    let server = OlemMcpServer::direct(OlemEngine::open(&project).unwrap());
    let log = query(&server, "log -v -- order.ts").await;
    assert!(
        log.contains("bulk 3") && log.contains("ledger.test.ts"),
        "{log}"
    );
    assert!(!log.contains("outside-") && !log.contains(".env"), "{log}");
    let pairs = olem_graph::compute_cochanges(&project, &["order.ts".into()]).unwrap();
    assert!(
        pairs.is_empty(),
        "31 files changed in each commit: {pairs:?}"
    );
}

#[tokio::test]
async fn svn_log_filters_deleted_files_when_the_range_extends_beyond_the_cache() {
    let Some(f) = Fixture::new() else { return };
    fs::write(f.root.join("gone.ts"), "export const value = 1;\n").unwrap();
    run(&f.root, &["add", "gone.ts"]);
    run(&f.root, &["commit", "-m", "created"]);
    let server = OlemMcpServer::direct(OlemEngine::open(&f.root).unwrap());
    assert!(query(&server, "log").await.contains("created"));
    let wc = olem_proto::svn::WorkingCopy::open(&f.root).unwrap();
    run(
        &f.root,
        &[
            "delete",
            &format!("{}/gone.ts", wc.url),
            "-m",
            "removed remotely",
        ],
    );
    let log = query(&server, "log -v -r 1:2 -- gone.ts").await;
    assert!(
        log.contains("D gone.ts") && log.contains("A gone.ts"),
        "{log}"
    );
    assert!(log.find("created").unwrap() < log.find("removed remotely").unwrap());
    assert!(
        query(&server, "log --refresh")
            .await
            .contains("removed remotely")
    );
}

#[tokio::test]
async fn svn_verification_includes_versioned_fixtures_while_offline() {
    let Some(f) = Fixture::new() else { return };
    let project = f.root.join("project");
    fs::create_dir(&project).unwrap();
    fs::write(project.join(".gitignore"), "*.log\n").unwrap();
    let fixture = project.join("expected.log");
    fs::write(&fixture, "before").unwrap();
    run(&f.root, &["add", "project"]);
    run(&f.root, &["commit", "-m", "fixtures"]);
    fs::rename(&f.repo, f.tmp.path().join("offline")).unwrap();
    let id = || olem_verify::compute_input_snapshot_id(&project, &[]).unwrap();
    let before = id();
    fs::write(project.join("untracked.log"), "noise").unwrap();
    assert_eq!(before, id());
    fs::write(fixture, "after").unwrap();
    assert_ne!(before, id());
    let request = olem_proto::VerifyRequest {
        commands: vec!["python3 -c \"from pathlib import Path; assert Path('expected.log').read_text() == 'after' and not Path('untracked.log').exists()\"".into()],
        ..Default::default()
    };
    let result = olem_verify::run_verify(&project, &request, None)
        .await
        .unwrap();
    assert!(result.passed, "{}", result.output);
}

#[cfg(unix)]
#[tokio::test]
async fn svn_verification_preserves_versioned_links_below_ignored_directories() {
    use std::os::unix::fs::symlink;
    let Some(f) = Fixture::new() else { return };
    let root = &f.root;
    fs::create_dir(root.join("fixtures")).unwrap();
    fs::write(root.join(".gitignore"), "fixtures/\n").unwrap();
    fs::write(root.join("data"), "content").unwrap();
    symlink("../data", root.join("fixtures/current")).unwrap();
    symlink("../missing", root.join("fixtures/dangling")).unwrap();
    symlink("../../outside", root.join("fixtures/outside")).unwrap();
    fs::write(f.tmp.path().join("outside"), "not copied").unwrap();
    run(root, &["add", "--force", "."]);
    run(root, &["commit", "-m", "links"]);
    let request = olem_proto::VerifyRequest {
        commands: vec!["test \"$(readlink fixtures/current)\" = '../data' && test \"$(readlink fixtures/dangling)\" = '../missing' && test \"$(readlink fixtures/outside)\" = '../../outside'".into()],
        ..Default::default()
    };
    let result = olem_verify::run_verify(root, &request, None).await.unwrap();
    assert!(result.passed, "{}", result.output);
    assert_eq!(
        result.input_snapshot_id,
        olem_verify::compute_input_snapshot_id(root, &[]).unwrap()
    );
}

#[tokio::test]
async fn svn_mutations_prioritize_the_requested_hunk_despite_a_large_unrelated_diff() {
    let Some(f) = Fixture::new() else { return };
    let root = &f.root;
    let path = "calc @v.py";
    let source = (1..=5)
        .map(|i| format!("def apply_{i}(x): return x + {i}\n"))
        .collect::<String>();
    fs::write(root.join(path), &source).unwrap();
    fs::write(root.join("unrelated.txt"), "base\n").unwrap();
    run(root, &["add", "--force", "."]);
    run(root, &["commit", "-m", "seed"]);
    fs::write(root.join(path), source.replace("+ 5", "+ 6")).unwrap();
    fs::write(root.join("new.py"), "# unversioned\n").unwrap();
    // The full diff exceeds the process limit. Only line 5 in the selected file changed.
    fs::write(root.join("unrelated.txt"), vec![b'x'; 16 * 1024 * 1024]).unwrap();
    let request = olem_proto::VerifyRequest {
        changed_files: vec![path.into(), "new.py".into()],
        commands: vec!["echo baseline".into()],
        mutate: Some(true),
        ..Default::default()
    };
    let result = olem_verify::run_verify(root, &request, None).await.unwrap();
    assert!(result.passed, "{}", result.output);
    let report = result.mutation_report.unwrap();
    let first = &report.results[0];
    assert_eq!((first.path.as_str(), first.line), (path, 5));
}

#[test]
fn svn_affected_plan_uses_local_edits_and_respects_explicit_files() {
    use olem_proto::VerifyRequest;
    let Some(f) = Fixture::new() else { return };
    let root = &f.root;
    fs::write(root.join("pytest.ini"), "[pytest]\n").unwrap();
    for name in ["price", "ship"] {
        fs::write(root.join(format!("{name}.py")), "value = 1\n").unwrap();
        fs::write(
            root.join(format!("test_{name}.py")),
            format!("def test_{name}(): pass\n"),
        )
        .unwrap();
    }
    run(root, &["add", "--force", "."]);
    run(root, &["commit", "-m", "seed"]);
    fs::rename(&f.repo, f.tmp.path().join("offline")).unwrap();
    let plan = |files: &[&str]| {
        olem_verify::compute_verify_plan_id(
            root,
            root,
            &VerifyRequest {
                changed_files: files.iter().map(|p| p.to_string()).collect(),
                ..Default::default()
            },
        )
        .unwrap()
    };
    let all = plan(&[]);
    fs::write(root.join("price.py"), "value = 2\n").unwrap();
    assert_eq!(plan(&[]), plan(&["price.py"]));
    assert_ne!(plan(&[]), plan(&["ship.py"]));
    assert_ne!(plan(&[]), all);
}

#[tokio::test]
async fn svn_page_is_pinned_when_head_moves() {
    let Some(f) = Fixture::new() else { return };
    let file = f.root.join("large.txt");
    fs::write(
        &file,
        (1..=600)
            .map(|i| format!("historical row {i}\n"))
            .collect::<String>(),
    )
    .unwrap();
    run(&f.root, &["add", "large.txt"]);
    run(&f.root, &["commit", "-m", "long"]);
    let engine = OlemEngine::open(&f.root).unwrap();
    let req = ExploreRequest {
        svn_rev: Some("HEAD".into()),
        read_files: vec!["large.txt:1-550".into()],
        max_inline_bytes: Some(2048),
        ..Default::default()
    };
    let first = engine.explore(req).await.unwrap();
    assert_eq!(first.svn_rev.as_deref(), Some("r1"));
    let request = first
        .results
        .iter()
        .find_map(|r| {
            let ExploreResultItem::Note { text } = r else {
                return None;
            };
            let (_, tail) = text.split_once("continue with {")?;
            serde_json::Deserializer::from_str(&format!("{{{tail}"))
                .into_iter::<ExploreRequest>()
                .next()
                .unwrap()
                .ok()
        })
        .unwrap_or_else(|| panic!("{first:?}"));
    assert_eq!(request.svn_rev.as_deref(), Some("r1"));
    assert!(request.git_ref.is_none());
    fs::write(&file, "replacement").unwrap();
    run(&f.root, &["commit", "-m", "short"]);
    // A continuation can reuse the immutable manifest and the document even offline.
    fs::rename(&f.repo, f.tmp.path().join("offline")).unwrap();
    let next = engine.explore(request).await.unwrap();
    assert!(next.results.iter().any(|r| matches!(r, ExploreResultItem::Slices{slices} if slices[0].content.contains("historical row") && slices[0].rev.is_none())));
}
