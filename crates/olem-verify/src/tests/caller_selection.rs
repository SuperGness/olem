//! End-to-end checks for automatic selection without a complete call graph.
use super::*;

mod dispatch;
mod long_paths;
mod runtime;

const PY: &str = "def shared(x): return x + 1\n";
const TS: &str = "export function shared(x: number) { return x + 1; }\n";

fn request(path: &str) -> VerifyRequest {
    VerifyRequest {
        mode: Some(olem_proto::OlemMode::Full),
        changed_files: vec![path.into()],
        commands: vec!["echo baseline".into()],
        ..Default::default()
    }
}

async fn selected(root: &Path, path: &str) -> Option<usize> {
    let result = run_verify(root, &request(path), None).await.unwrap();
    assert!(result.passed, "{result:?}");
    result.mutation_report.map(|report| {
        assert_eq!(report.triggered_by, "high_impact");
        assert_eq!(report.total_mutants, 1, "{report:?}");
        assert_eq!(report.results[0].path, path);
        report.results[0].line
    })
}

#[tokio::test]
async fn full_requires_real_invocations_for_constants_aliases_and_callbacks() {
    let ws = tempdir().unwrap();
    let root = ws.path();
    write_project_files(
        root,
        &[
            ("calc.py", PY),
            ("a.py", "import calc\ngetattr(calc, 'shared')(2)\n"),
            ("b.py", "import calc\nfn = calc.shared\nfn(2)\n"),
            (
                "c.py",
                "import calc\ndef call(fn): return fn(2)\ncall(calc.shared)\n",
            ),
            ("calc.ts", TS),
            (
                "a.ts",
                "import * as calc from './calc'; const method = 'shared'; calc[method](2);",
            ),
            (
                "b.ts",
                "import {shared} from './calc'; const fn = shared; fn(2);",
            ),
            (
                "c.js",
                "import {shared} from './calc'; function call(fn){return fn(2)} call(shared);",
            ),
        ],
    );
    for path in ["calc.py", "calc.ts"] {
        assert_eq!(selected(root, path).await, Some(1), "{path}");
    }
    write_project_files(
        root,
        &[
            (
                "a.py",
                "import calc\ngetattr(calc, method)(2)\nref = calc.shared\n",
            ),
            (
                "a.ts",
                "import * as calc from './calc'; const method = 'shared'; function f(method){calc[method](2)}",
            ),
        ],
    );
    for path in ["calc.py", "calc.ts"] {
        assert_eq!(selected(root, path).await, None, "{path}");
    }
}

#[tokio::test]
async fn full_follows_renamed_and_star_reexports_without_counting_forwarders() {
    let ws = tempdir().unwrap();
    let root = ws.path();
    let call = "import {price} from './api'; price(2);";
    write_project_files(
        root,
        &[
            ("calc.ts", TS),
            ("middle.ts", "export {shared as routed} from './calc';"),
            ("payment.ts", "export * from './middle';"),
            (
                "api/index.ts",
                "export {routed as price} from '../payment';",
            ),
            ("a.ts", call),
            ("b.tsx", call),
            ("c.js", call),
            ("test_only.ts", call),
        ],
    );
    assert_eq!(selected(root, "calc.ts").await, Some(1));
    fs::write(
        root.join("c.js"),
        "import {price} from './api'; const ref = price;",
    )
    .unwrap();
    assert_eq!(selected(root, "calc.ts").await, None);
    fs::write(root.join("c.js"), call).unwrap();
    fs::write(
        root.join("payment.ts"),
        "export {price as routed} from './api';",
    )
    .unwrap();
    assert_eq!(selected(root, "calc.ts").await, None);
    fs::write(
        root.join("payment.ts"),
        "import {routed as fn} from './middle'; export function routed(x){return fn(x)}",
    )
    .unwrap();
    assert_eq!(
        selected(root, "calc.ts").await,
        None,
        "three callers of a wrapper only call shared once"
    );
}

#[tokio::test]
async fn full_links_package_reexports_with_renamed_imports() {
    let ws = tempdir().unwrap();
    let root = ws.path();
    let call = "from api import price\nprice(2)\n";
    write_project_files(
        root,
        &[
            ("calc.py", PY),
            ("middle/__init__.py", "from calc import shared as routed\n"),
            ("api/__init__.py", "from middle import routed as price\n"),
            ("a.py", call),
            ("b.py", call),
            ("c.py", call),
        ],
    );
    assert_eq!(selected(root, "calc.py").await, Some(1));
    fs::remove_file(root.join("middle/__init__.py")).unwrap();
    assert_eq!(selected(root, "calc.py").await, None);
}

#[tokio::test]
async fn full_resumes_after_the_byte_limit_and_discards_obsolete_calls() {
    let ws = tempdir().unwrap();
    let root = ws.path();
    fs::write(root.join("calc.py"), PY).unwrap();
    let pad = "z".repeat(800 * 1024);
    for i in 0..3 {
        fs::write(
            root.join(format!("user{i}.py")),
            format!("import calc\ncalc.shared(2)\n# {i} {pad}\n"),
        )
        .unwrap();
    }
    assert_eq!(selected(root, "calc.py").await, None);
    let io = Arc::new(olem_proto::DiskIoBucket::default());
    let hit = olem_proto::with_request_disk_io(io.clone(), selected(root, "calc.py")).await;
    assert_eq!(hit, Some(1));
    assert!(
        io.snapshot().read_bytes < 1024 * 1024,
        "{:?}",
        io.snapshot()
    );
    assert_eq!(selected(root, "calc.py").await, Some(1));
    fs::write(
        root.join("user0.py"),
        format!("import calc\nref = calc.shared\n# 0 {pad}\n"),
    )
    .unwrap();
    for _ in 0..2 {
        assert_eq!(selected(root, "calc.py").await, None);
    }
}

#[tokio::test]
async fn full_resumes_after_the_file_limit_even_without_early_hits() {
    let ws = tempdir().unwrap();
    let root = ws.path();
    fs::write(root.join("calc.py"), PY).unwrap();
    for i in 0..64 {
        fs::write(root.join(format!("a{i}.py")), "print('calc.shared(2)')\n").unwrap();
    }
    for i in 0..3 {
        fs::write(
            root.join(format!("z{i}.py")),
            "import calc\ncalc.shared(2)\n",
        )
        .unwrap();
    }
    assert_eq!(selected(root, "calc.py").await, None);
    assert_eq!(selected(root, "calc.py").await, Some(1));
}

#[tokio::test]
async fn full_preserves_real_lines_in_an_oversized_target_and_caller() {
    let ws = tempdir().unwrap();
    let root = ws.path();
    let pad = "# notes for readers\n".repeat(120_000);
    let call = "from calc import shared\nshared(2)\n";
    let source = format!("{pad}{PY}");
    write_project_files(
        root,
        &[
            ("calc.py", &source),
            ("a.py", call),
            ("b.py", call),
            ("c.py", &format!("{call}{pad}")),
        ],
    );
    assert_eq!(selected(root, "calc.py").await, Some(120_001));
    assert_eq!(fs::read_to_string(root.join("calc.py")).unwrap(), source);
}

fn commit_fixture(root: &Path) {
    for args in [
        &["init", "-q"][..],
        &["add", "."],
        &[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.com",
            "commit",
            "-qm",
            "base",
        ],
    ] {
        assert!(crate::test_git::run(root, args).success());
    }
}

#[tokio::test]
async fn full_uses_git_hunks_inside_a_large_program_and_preserves_the_original() {
    let ws = tempdir().unwrap();
    let root = ws.path();
    let padding = format!("value = '{}'\n", "x".repeat(1950)).repeat(600);
    let source = format!("{padding}{PY}def local(x): return x - 1\n{padding}");
    let call = "from calc import shared\nshared(2)\n";
    write_project_files(
        root,
        &[
            ("calc.py", &source),
            ("a.py", call),
            ("b.py", call),
            ("c.py", call),
        ],
    );
    commit_fixture(root);
    let path = root.join("calc.py");
    fs::write(&path, source.replace("x - 1", "x - 2")).unwrap();
    assert_eq!(selected(root, "calc.py").await, None);
    let changed = source.replace("x + 1", "x + 2");
    fs::write(&path, &changed).unwrap();
    assert_eq!(selected(root, "calc.py").await, Some(601));
    assert_eq!(fs::read_to_string(&path).unwrap(), changed);
}

#[tokio::test]
async fn oversized_declarations_keep_their_method_owner_and_arrow_binding() {
    let ws = tempdir().unwrap();
    let root = ws.path();
    let padding = format!("value = '{}'\n", "x".repeat(1950)).repeat(600);
    let py = format!(
        "{padding}class Cart:\n    def total(self, x): return x + 1\nclass Local:\n    def total(self, x): return x - 1\n{padding}"
    );
    let ts = format!(
        "{padding}export const shared = (x: number) => x + 1;\nexport class Cart {{ total(x: number) {{ return x - 1; }} }}\n{padding}"
    );
    let use_py = "from calc import Cart\ndef f(c: Cart): return c.total(2)\n";
    let use_ts =
        "import {Cart, shared} from './calc'; function f(c: Cart) { return c.total(shared(2)); }";
    write_project_files(
        root,
        &[
            ("calc.py", &py),
            ("one.py", use_py),
            ("two.py", use_py),
            ("three.py", use_py),
            ("calc.ts", &ts),
            ("one.ts", use_ts),
            ("two.ts", use_ts),
            ("three.ts", use_ts),
        ],
    );
    commit_fixture(root);
    for (path, source, before, line) in [
        ("calc.py", &py, "x + 1", Some(602)),
        ("calc.py", &py, "x - 1", None),
        ("calc.ts", &ts, "x + 1", Some(601)),
        ("calc.ts", &ts, "x - 1", Some(602)),
    ] {
        fs::write(root.join(path), source.replace(before, "x + 3")).unwrap();
        assert_eq!(selected(root, path).await, line, "{path} {before}");
    }
}

#[tokio::test]
async fn full_checks_deferred_definitions_on_the_next_run() {
    let ws = tempdir().unwrap();
    let root = ws.path();
    let pad = "x".repeat(1100 * 1024);
    let call = "import calc\ncalc.shared(2)\n";
    write_project_files(
        root,
        &[
            ("a.py", &format!("def other(x): return x - 1\n# {pad}\n")),
            ("calc.py", &format!("{PY}# {pad}\n")),
            ("one.py", call),
            ("two.py", call),
            ("three.py", call),
        ],
    );
    let mut req = request("a.py");
    req.changed_files.push("calc.py".into());
    for _ in 0..3 {
        let response = run_verify(root, &req, None).await.unwrap();
        assert!(response.passed);
        assert_eq!(response.mutation_report.unwrap().results[0].path, "calc.py");
    }
    for name in ["one.py", "two.py", "three.py"] {
        fs::write(root.join(name), format!("{call}import a\na.other(3)\n")).unwrap();
    }
    for count in [1, 2, 2] {
        let result = run_verify(root, &req, None).await.unwrap();
        let report = result.mutation_report.unwrap();
        assert_eq!(report.total_mutants, count);
        if count == 2 {
            assert!(report.results.iter().any(|r| r.path == "calc.py"));
            assert!(report.results.iter().any(|r| r.path == "a.py"));
        }
    }
}

#[tokio::test]
async fn full_combines_live_indexed_callers_with_a_new_large_caller() {
    let ws = tempdir().unwrap();
    let root = &fs::canonicalize(ws.path()).unwrap();
    let call = format!(
        "import calc\ncalc.shared(2)\n# {}\n",
        "x".repeat(800 * 1024)
    );
    write_project_files(
        root,
        &[
            ("calc.py", PY),
            ("a.py", &call),
            ("b.py", &call),
            ("before.py", &call),
        ],
    );
    let repo = discover_repo(root);
    let db = tempdir().unwrap();
    let path = db.path().join("index.sqlite");
    let writer = StoreHandle::open(&path).unwrap();
    let graph = olem_graph::index_python_worktree(root, &repo.worktree_id).unwrap();
    writer.save_semantic_index(graph).await.unwrap();
    fs::remove_file(root.join("before.py")).unwrap();
    let reader = StoreHandle::open(&path).unwrap();
    for (i, store) in [&reader, &writer].into_iter().enumerate() {
        fs::write(root.join("new.py"), format!("{call}# {i}\n")).unwrap();
        let response = run_verify(root, &request("calc.py"), Some(store))
            .await
            .unwrap();
        assert_eq!(response.mutation_report.unwrap().total_mutants, 1);
        fs::write(
            root.join("new.py"),
            format!("from calc import shared\nref = shared\n# {i}\n"),
        )
        .unwrap();
        let response = run_verify(root, &request("calc.py"), Some(store))
            .await
            .unwrap();
        assert!(response.mutation_report.is_none(), "{response:?}");
    }
    assert!(reader.cached_call_graphs(&repo.worktree_id).is_empty());
    reader.shutdown().await;
    writer.shutdown().await;
}

#[tokio::test]
async fn full_follows_separate_imports_and_exports() {
    let ws = tempdir().unwrap();
    let root = ws.path();
    let ts = "import price from './api'; price(2);";
    let py = "from api import price\nprice(2)\n";
    let rs = "fn apply() { crate::api::price(2); }";
    write_project_files(
        root,
        &[
            ("calc.ts", TS),
            (
                "middle.ts",
                "import {shared as get} from './calc'; export {get as routed};",
            ),
            (
                "api.ts",
                "import {routed} from './middle'; export default routed;",
            ),
            ("a.ts", ts),
            ("b.ts", ts),
            ("c.ts", ts),
            ("calc.py", PY),
            ("middle.py", "from calc import shared as routed\n"),
            ("api.py", "from middle import routed as price\n"),
            ("a.py", py),
            ("b.py", py),
            ("c.py", py),
            ("src/calc.rs", "pub fn shared(x: i32) -> i32 { x + 1 }"),
            ("src/middle.rs", "pub use crate::calc::shared as routed;"),
            ("src/api.rs", "pub use crate::middle::routed as price;"),
            ("src/a.rs", rs),
            ("src/b.rs", rs),
            ("src/c.rs", rs),
        ],
    );
    for path in ["src/calc.rs", "calc.ts", "calc.py"] {
        assert_eq!(selected(root, path).await, Some(1), "{path}");
    }
    write_project_files(
        root,
        &[
            (
                "middle.ts",
                "import {shared} from './calc'; export const routed = shared; export function helper() {}",
            ),
            (
                "api.ts",
                "import {routed} from './middle'; export default routed; export function other() {}",
            ),
            (
                "middle.py",
                "from calc import shared as routed\ndef helper(): pass\n",
            ),
            (
                "api.py",
                "from middle import routed as price\ndef other(): pass\n",
            ),
        ],
    );
    for path in ["calc.ts", "calc.py"] {
        assert_eq!(
            selected(root, path).await,
            Some(1),
            "{path} with unrelated functions"
        );
    }
}

#[tokio::test]
async fn unused_import_aliases_do_not_displace_small_direct_callers() {
    let ws = tempdir().unwrap();
    let root = ws.path();
    let alias = format!(
        "from calc import shared as ref\ndef helper(): return ref\n# {}\n",
        "x".repeat(511 * 1024)
    );
    let call = format!("import calc\ncalc.shared(2)\n# {}\n", "x".repeat(4096));
    write_project_files(
        root,
        &[
            ("calc.py", PY),
            ("one.py", &call),
            ("two.py", &call),
            ("three.py", &call),
        ],
    );
    for i in 0..6 {
        fs::write(root.join(format!("unused{i}.py")), &alias).unwrap();
    }
    assert_eq!(selected(root, "calc.py").await, Some(1));
}

#[tokio::test]
async fn full_makes_progress_across_languages_sharing_one_budget() {
    let ws = tempdir().unwrap();
    let root = ws.path();
    let py = format!("print('calc.shared(2)')\n# {}\n", "x".repeat(650 * 1024));
    let ts = format!(
        "import {{shared}} from './calc'; shared(2);\n// {}\n",
        "x".repeat(80 * 1024)
    );
    write_project_files(
        root,
        &[
            ("calc.py", PY),
            ("a.py", &py),
            ("b.py", &py),
            ("c.py", &py),
            ("calc.ts", TS),
            ("a.ts", &ts),
            ("b.ts", &ts),
            ("c.ts", &ts),
        ],
    );
    let mut req = request("calc.py");
    req.changed_files.push("calc.ts".into());
    let first = run_verify(root, &req, None).await.unwrap();
    assert!(first.passed);
    let second = run_verify(root, &req, None).await.unwrap();
    assert_eq!(second.mutation_report.unwrap().results[0].path, "calc.ts");

    // The remaining budget fits all three clients but not the module that
    // identifies their target. Retry the clients with the missing module.
    let bridge = format!(
        "export {{shared as price}} from './calc';\n// {}\n",
        "x".repeat(200 * 1024)
    );
    let use_api = "import {price} from './api'; price(2);";
    write_project_files(
        root,
        &[
            ("api.ts", &bridge),
            ("a.ts", use_api),
            ("b.ts", use_api),
            ("c.ts", use_api),
        ],
    );
    assert!(run_verify(root, &req, None).await.unwrap().passed);
    let resumed = run_verify(root, &req, None).await.unwrap();
    assert_eq!(resumed.mutation_report.unwrap().results[0].path, "calc.ts");
}

#[tokio::test]
async fn a_compact_target_does_not_displace_a_smaller_change() {
    let ws = tempdir().unwrap();
    let root = ws.path();
    let call = "import calc\ncalc.shared(2)\n";
    let large = format!(
        "{}def local(x): return x + 1\n",
        "# generated notes\n".repeat(125_000)
    );
    write_project_files(
        root,
        &[
            ("large.py", &large),
            ("calc.py", PY),
            ("a.py", call),
            ("b.py", call),
            ("c.py", call),
        ],
    );
    let mut req = request("large.py");
    req.changed_files.push("calc.py".into());
    let first = run_verify(root, &req, None).await.unwrap();
    assert_eq!(first.mutation_report.unwrap().results[0].path, "calc.py");
}

#[tokio::test]
async fn an_unreadable_candidate_cannot_block_later_batches() {
    let ws = tempdir().unwrap();
    let root = ws.path();
    let too_large = format!(
        "data = '{}'\nimport calc\ncalc.shared(2)\n",
        "x".repeat(2 * 1024 * 1024)
    );
    write_project_files(root, &[("calc.py", PY), ("large.py", &too_large)]);
    for i in 0..64 {
        fs::write(root.join(format!("a{i}.py")), "print('calc.shared')\n").unwrap();
    }
    for i in 0..3 {
        fs::write(
            root.join(format!("z{i}.py")),
            "import calc\nfn = calc.shared\nfn(2)\n",
        )
        .unwrap();
    }
    selected(root, "calc.py").await;
    assert_eq!(selected(root, "calc.py").await, Some(1));

    // Each file is individually within the limit. The large candidate can
    // never fit alongside the definition and must not pin the resume point.
    fs::write(
        root.join("calc.py"),
        format!("{PY}# {}\n", "x".repeat(512 * 1024)),
    )
    .unwrap();
    fs::write(
        root.join("large.py"),
        format!("print('calc.shared(2)')\n# {}\n", "x".repeat(1800 * 1024)),
    )
    .unwrap();
    selected(root, "calc.py").await;
    assert_eq!(selected(root, "calc.py").await, Some(1));
}
