use olem_graph::{
    CandidateForwarder, resolve_candidate_calls, rust_full_index_run_count,
    semantic_pool_install_count,
};
use olem_proto::{EdgeKind, EdgeSource};
use std::fs;
use std::path::Path;

fn assert_calls(root: &Path, files: &[(&str, &str)], expected: &[(&str, &str, &str)]) {
    let edges = resolve_candidate_calls(root, files, &[]).unwrap().edges;
    let mut actual = Vec::new();
    for e in &edges {
        assert_eq!(e.kind, EdgeKind::Calls);
        assert_eq!(e.source, EdgeSource::SyntaxInferred);
        assert_ne!(e.from_file, e.to_file);
        actual.push((
            e.from_file.as_str(),
            e.to_file.as_str(),
            e.to_symbol.as_str(),
        ));
    }
    actual.sort_unstable();
    assert_eq!(actual, expected, "{edges:#?}");
}

#[path = "candidate_calls/dispatch.rs"]
mod dispatch;

#[test]
fn split_default_export_preserves_locations_and_unrelated_parse_errors() {
    use olem_proto::GrammarId;
    for grammar in [GrammarId::TypeScript, GrammarId::Tsx, GrammarId::JavaScript] {
        let source = "export\r\n  default function shared(x) { return x + 1; }";
        let tree = olem_graph::parse_candidate_tree(grammar, source).unwrap();
        assert!(!tree.root_node().has_error(), "{grammar:?}");
        let spans = olem_graph::outline::collect_symbol_spans_with_tree(grammar, source, &tree);
        assert_eq!(spans[0].start_line, 2);
        assert_eq!(spans[0].start_byte, source.find("function").unwrap());
        let invalid = source.replace("x + 1", "x +");
        assert!(
            olem_graph::parse_candidate_tree(grammar, &invalid)
                .unwrap()
                .root_node()
                .has_error()
        );
    }
}

#[test]
fn candidate_calls_skip_only_broken_sources_without_dropping_clean_edges() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::write(root.join("go.mod"), "module shop\n").unwrap();

    assert_calls(
        root,
        &[
            ("src/owner.rs", "pub fn pay() {}"),
            ("src/path.rs", "fn f() {crate::owner::pay()}"),
            ("src/broken.rs", "pub fn broken("),
        ],
        &[("src/path.rs", "src/owner.rs", "pay")],
    );
    assert_calls(
        root,
        &[
            ("owner.py", "def pay(): pass\n"),
            ("a.py", "from owner import pay as run\ndef f(): run()\n"),
            ("broken.py", "def broken(:\n    pass\n"),
        ],
        &[("a.py", "owner.py", "pay")],
    );
    assert_calls(
        root,
        &[
            ("bank/api.go", "package bank\nfunc Pay() {}"),
            (
                "use.go",
                "package shop\nimport b \"shop/bank\"\nfunc Uses(){b.Pay()}",
            ),
            ("broken.go", "package shop\nfunc Broken( {\n"),
        ],
        &[("use.go", "bank/api.go", "Pay")],
    );
    assert_calls(
        root,
        &[
            (
                "Bank.java",
                "package bank; public class Bank {public static void pay(){}}",
            ),
            (
                "Use.java",
                "package shop; import bank.Bank; class Use {void f(){Bank.pay();}}",
            ),
            ("Broken.java", "class Broken { void bad( }\n"),
        ],
        &[("Use.java", "Bank.java", "Bank::pay")],
    );
}

#[test]
fn python_uses_only_supplied_text_and_resolves_imported_aliases() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::write(root.join("owner.py"), "def wrong(): pass").unwrap();
    fs::write(root.join("outside.py"), "from owner import pay\npay()\n").unwrap();
    assert_calls(
        root,
        &[
            ("owner.py", "def pay(): pass\ndef local(): pay()\n"),
            ("other.py", "def pay(): pass\n"),
            ("a.py", "from owner import pay as run\ndef f(): run()\n"),
            ("b.py", "import other as p\ndef f(): p.pay()\n"),
            (
                "notes.py",
                "from owner import pay\n# pay()\ns = 'pay()'\nx = pay\n",
            ),
            (
                "bad.py",
                "from missing import pay\ndef f(x): x.pay(); pay()\n",
            ),
            ("unknown.py", "from owner import ghost\nghost()\n"),
            ("factory.py", "from owner import pay\nfactory().pay()\n"),
            ("test_a.py", "from owner import pay\npay()\n"),
        ],
        &[("a.py", "owner.py", "pay"), ("b.py", "other.py", "pay")],
    );
}

#[test]
fn python_lambdas_resolve_outer_names_and_respect_shadowing() {
    let dir = tempfile::tempdir().unwrap();
    assert_calls(
        dir.path(),
        &[
            ("owner.py", "def identity(x): return x\n"),
            ("builtin.py", "convert = lambda x: float(x)\n"),
            (
                "module.py",
                "from owner import identity\nconvert = lambda x: identity(x)\n",
            ),
            (
                "nested.py",
                "from owner import identity\ndef make():\n    alias = identity\n    return lambda x: lambda: alias(x)\n",
            ),
            (
                "shadow.py",
                "from owner import identity\nmake = lambda identity: lambda x: identity(x)\n",
            ),
        ],
        &[
            ("module.py", "owner.py", "identity"),
            ("nested.py", "owner.py", "identity"),
        ],
    );
}

#[test]
fn python_resolves_only_bound_and_invoked_callables() {
    let dir = tempfile::tempdir().unwrap();
    assert_calls(
        dir.path(),
        &[
            (
                "owner.py",
                "def pay(): pass\nclass Card:\n    def run(self): pass\n",
            ),
            ("other.py", "def pay(): pass\n"),
            ("a.py", "import owner\ngetattr(owner, 'pay')()\n"),
            (
                "b.py",
                "import owner as bank\nkey = 'pay'\ndef f():\n    call = getattr(bank, key)\n    call()\n",
            ),
            (
                "c.py",
                "from owner import pay\nrun = pay\ndef f(pay): run()\n",
            ),
            (
                "d.py",
                "from owner import Card\ndef f(card: Card):\n    run = card.run\n    run()\n",
            ),
            (
                "e.py",
                "import owner\ndef invoke(x, fn): return fn(x)\ninvoke(2, owner.pay)\n",
            ),
            (
                "f.py",
                "import owner\ndef invoke(fn):\n    alias = fn\n    alias()\ninvoke(getattr(owner, 'pay'))\n",
            ),
            ("g.py", "import owner\n[owner.pay() for item in rows]\n"),
            (
                "nested.py",
                "import owner\n[owner.pay() for owner in rows]\nfn = lambda owner: owner.pay()\n",
            ),
            (
                "deferred.py",
                "import owner\nasync def later(fn): fn()\ndef gen(fn): yield fn()\nlater(owner.pay)\ngen(owner.pay)\n",
            ),
            (
                "shadow.py",
                "import owner\nkey = 'pay'\ncall = owner.pay\ndef f(key, call):\n    getattr(owner, key)()\n    call()\ndef g(owner): owner.pay()\n",
            ),
            (
                "reassigned.py",
                "import owner\nfn = owner.pay\nfn = other\nfn()\nkey = 'pay'\nif changed: key = unknown\ngetattr(owner, key)()\n",
            ),
            (
                "unknown.py",
                "import owner\ngetattr(owner, name)()\ngetattr(owner, 'pay')\ndef f(getattr): getattr(owner, 'pay')()\n",
            ),
            (
                "ambiguous.py",
                "import owner as bank\nimport other as bank\ngetattr(bank, 'pay')()\n",
            ),
            (
                "pass_only.py",
                "import owner\ndef keep(fn): return fn\ndef later(fn):\n    def nested(): fn()\ndef replace(fn):\n    fn = unknown\n    fn()\nkeep(owner.pay)\nlater(owner.pay)\nreplace(owner.pay)\n",
            ),
        ],
        &[
            ("a.py", "owner.py", "pay"),
            ("b.py", "owner.py", "pay"),
            ("c.py", "owner.py", "pay"),
            ("d.py", "owner.py", "Card::run"),
            ("e.py", "owner.py", "pay"),
            ("f.py", "owner.py", "pay"),
            ("g.py", "owner.py", "pay"),
        ],
    );
}

#[test]
fn rust_links_paths_and_typed_receivers_without_indexing_or_guessing() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::create_dir(root.join("unrelated")).unwrap();
    fs::write(root.join("unrelated/Cargo.toml"), [0xff]).unwrap();
    let full = rust_full_index_run_count();
    let installs = semantic_pool_install_count();
    assert_calls(
        root,
        &[
            (
                "src/owner.rs",
                "pub fn pay() {} pub struct Card; impl Card {pub fn charge(&self) {}}",
            ),
            (
                "src/use_it.rs",
                "use crate::owner::{pay as run, Card}; fn f(x: Card) {run(); x.charge();}",
            ),
            ("src/path.rs", "fn f() {crate::owner::pay()}"),
            (
                "src/no.rs",
                "use crate::missing::pay; fn f(x: Other) {pay(); x.charge(); Other::charge();}",
            ),
            (
                "src/no_import.rs",
                "fn nope() {pay()} // crate::owner::pay()",
            ),
            (
                "src/only_import.rs",
                "use crate::owner::pay; #[cfg(test)] mod tests { fn f() {crate::owner::pay()} }",
            ),
            ("tests/test.rs", "fn t() {crate::owner::pay()}"),
        ],
        &[
            ("src/path.rs", "src/owner.rs", "pay"),
            ("src/use_it.rs", "src/owner.rs", "Card::charge"),
            ("src/use_it.rs", "src/owner.rs", "pay"),
        ],
    );
    assert_eq!(rust_full_index_run_count(), full);
    assert_eq!(semantic_pool_install_count(), installs);
}

#[test]
fn rust_manifest_maps_a_renamed_dependency_without_parsing_its_crate_root() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("lib/src")).unwrap();
    fs::create_dir_all(root.join("app")).unwrap();
    fs::write(
        root.join("lib/Cargo.toml"),
        "[package]\nname='bank'\nversion='1.0.0'\n",
    )
    .unwrap();
    fs::write(root.join("lib/src/lib.rs"), "pub mod credit;\n").unwrap();
    fs::write(root.join("app/Cargo.toml"), "[package]\nname='app'\nversion='1.0.0'\n[dependencies]\nwallet={package='bank',path='../lib'}\n").unwrap();
    assert_calls(
        root,
        &[
            ("lib/src/credit.rs", "pub fn pay() {}"),
            ("app/src/main.rs", "fn main() {wallet::credit::pay();}"),
        ],
        &[("app/src/main.rs", "lib/src/credit.rs", "pay")],
    );
}

#[test]
fn typescript_follows_exports_and_rejects_references_callbacks_and_missing_exports() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::write(
        root.join("tsconfig.json"),
        r#"{"compilerOptions":{"paths":{"@bank/*":["src/*"]}}}"#,
    )
    .unwrap();
    assert_calls(
        root,
        &[
            (
                "src/owner.ts",
                "export function pay() {} function hidden() {}",
            ),
            ("src/other.ts", "export function pay() {}"),
            ("src/barrel.ts", "export {pay} from './owner'"),
            (
                "src/use.tsx",
                "import {pay as run} from '@bank/barrel'; export function f() {run()}",
            ),
            (
                "src/other.js",
                "import * as p from './other.ts'; function f() {p.pay()}",
            ),
            (
                "src/no.ts",
                "import {pay, hidden} from './owner'; function f(x: Other) {x.pay(); [1].map(pay); hidden();} // pay()",
            ),
            (
                "src/note.ts",
                "import { pay } from './owner'; const charge = pay;",
            ),
            (
                "src/a.test.tsx",
                "import {pay} from './owner'; function t() {pay()}",
            ),
        ],
        &[
            ("src/other.js", "src/other.ts", "pay"),
            ("src/use.tsx", "src/owner.ts", "pay"),
        ],
    );
}

#[test]
fn separate_import_and_export_statements_keep_the_original_definition() {
    let dir = tempfile::tempdir().unwrap();
    assert_calls(
        dir.path(),
        &[
            ("calc.ts", "export function pay() {} function hidden() {}"),
            (
                "middle.ts",
                "import {pay as fee} from './calc'; export {fee as total};",
            ),
            (
                "api.ts",
                "import {total} from './middle'; export default total;",
            ),
            ("user.ts", "import price from './api'; price();"),
            ("missing.ts", "export {hidden as price} from './calc';"),
            ("bad.ts", "import {price} from './missing'; price();"),
            ("a.ts", "export * from './calc'; export * from './other';"),
            ("other.ts", "export function pay() {}"),
            ("ambiguous.ts", "import {pay} from './a'; pay();"),
        ],
        &[("user.ts", "calc.ts", "pay")],
    );
    assert_calls(
        dir.path(),
        &[
            ("calc.py", "def pay(): pass\n"),
            ("middle.py", "from calc import pay as fee\n"),
            ("api.py", "from middle import fee as total\n"),
            ("user.py", "from api import total\ntotal()\n"),
            ("shadow.py", "from calc import pay as fee\nfee = other\n"),
            ("bad.py", "from shadow import fee\nfee()\n"),
        ],
        &[("user.py", "calc.py", "pay")],
    );
}

#[test]
fn forwarded_callbacks_must_reach_a_parameter_call_at_the_right_position() {
    let dir = tempfile::tempdir().unwrap();
    assert_calls(
        dir.path(),
        &[
            ("calc.py", "def pay(x): return x\n"),
            (
                "yes.py",
                "import calc\ndef invoke(x, fn): return fn(x)\ndef route(cb): return invoke(2, cb)\ndef outer(cb): return route(cb)\nouter(calc.pay)\n",
            ),
            (
                "no.py",
                "import calc\ndef invoke(x, fn): return fn(x)\ndef route(cb): return invoke(cb, print)\nroute(calc.pay)\n",
            ),
            (
                "cycle.py",
                "import calc\ndef bounce(cb): return bounce(cb)\nbounce(calc.pay)\n",
            ),
        ],
        &[("yes.py", "calc.py", "pay")],
    );
    assert_calls(
        dir.path(),
        &[
            ("calc.ts", "export function pay(x: number) { return x; }"),
            (
                "yes.ts",
                "import {pay} from './calc'; function invoke(x, fn){return fn(x)} const route = cb => invoke(2, cb); function outer(fn){return route(fn)} outer(pay);",
            ),
            (
                "no.ts",
                "import {pay} from './calc'; function invoke(x, fn){return fn(x)} function route(cb){return invoke(cb, print)} route(pay);",
            ),
            (
                "cycle.ts",
                "import {pay} from './calc'; function bounce(cb){return bounce(cb)} bounce(pay);",
            ),
        ],
        &[("yes.ts", "calc.ts", "pay")],
    );
}

#[test]
fn long_local_aliases_resolve_only_stable_bindings() {
    let dir = tempfile::tempdir().unwrap();
    let mut py = String::from("from calc import pay as f0\n");
    let mut ts = String::from("import {pay as f0} from './calc';\n");
    for i in 1..=48 {
        py.push_str(&format!("f{i} = f{}\n", i - 1));
        ts.push_str(&format!("const f{i} = f{};\n", i - 1));
    }
    py.push_str("f48()\n");
    ts.push_str("f48();\n");
    assert_calls(
        dir.path(),
        &[
            ("calc.py", "def pay(): pass\n"),
            ("good.py", &py),
            ("bad.py", &py.replace("f13 = f12", "f13 = f35")),
        ],
        &[("good.py", "calc.py", "pay")],
    );
    assert_calls(
        dir.path(),
        &[
            ("calc.ts", "export function pay() {}"),
            ("good.ts", &ts),
            ("bad.ts", &ts.replace("f13 = f12", "f13 = f35")),
        ],
        &[("good.ts", "calc.ts", "pay")],
    );
}

#[test]
fn long_callback_chains_only_follow_the_invoked_position() {
    let dir = tempfile::tempdir().unwrap();
    for depth in [5, 16] {
        let mut py = String::from("from calc import pay, skip\ndef hop0(x, fn): return fn()\n");
        let mut outer_first = String::from("from calc import pay, skip\n");
        let mut ts = String::from(
            "import {pay, skip} from './calc'; function hop0(x, fn) { if (x) return hop0(false, fn); return fn() }\n",
        );
        for i in 1..=depth {
            let prev = i - 1;
            py.push_str(&format!("def hop{i}(x, fn): return hop{prev}(x, fn)\n"));
            outer_first.push_str(&format!("def hop{prev}(fn): return hop{i}(fn)\n"));
            ts.push_str(&format!(
                "function hop{i}(x, fn) {{return hop{prev}(x, fn)}}\n"
            ));
        }
        py.push_str(&format!(
            "def reset(fn):\n    fn = print\n    hop{depth}(0, fn)\nreset(skip)\nhop{depth}(skip, pay)\nhop{depth}(*args, skip)\n",
        ));
        outer_first.push_str(&format!(
            "def hop{depth}(fn):\n    if condition: return hop0(fn)\n    return fn()\nhop0(pay)\n",
        ));
        ts.push_str(&format!(
            "function reset(fn) {{fn = print; hop{depth}(0, fn)}} reset(skip); hop{depth}(skip, pay); hop{depth}(...args, skip);",
        ));
        assert_calls(
            dir.path(),
            &[
                ("calc.py", "def pay(): pass\ndef skip(): pass\n"),
                ("use.py", &py),
                ("outer.py", &outer_first),
                (
                    "early.py",
                    "from calc import skip\ndef outer(fn): return inner(fn)\nouter(skip)\ndef inner(fn): return fn()\n",
                ),
            ],
            &[("outer.py", "calc.py", "pay"), ("use.py", "calc.py", "pay")],
        );
        assert_calls(
            dir.path(),
            &[
                (
                    "calc.ts",
                    "export function pay() {} export function skip() {}",
                ),
                ("use.ts", &ts),
            ],
            &[("use.ts", "calc.ts", "pay")],
        );
    }
}

#[test]
fn compact_forwarders_preserve_long_chains_without_source_or_calls() {
    let dir = tempfile::tempdir().unwrap();
    let comment = "private-comment".repeat(2200);
    for extension in ["py", "ts"] {
        let mut forwarders = Vec::new();
        for i in 1..=72 {
            let prev = i - 1;
            let path = format!("pkg/m{i}.{extension}");
            let text = if extension == "py" {
                format!("# {comment}\nfrom .m{prev} import price{prev} as price{i}\n")
            } else {
                format!("// {comment}\nexport {{price{prev} as price{i}}} from './m{prev}';")
            };
            let summary = CandidateForwarder::capture(&path, &text).unwrap();
            assert_eq!(summary.path(), path);
            forwarders.push(summary);
        }
        let encoded = serde_json::to_string(&forwarders).unwrap();
        assert!(!encoded.contains("private-comment"));
        let summaries: Vec<CandidateForwarder> = serde_json::from_str(&encoded).unwrap();
        let sources = if extension == "py" {
            [
                ("pkg/m0.py", "def price0(): pass\n"),
                ("notes.py", "from pkg.m72 import price72\n"),
                ("use.py", "from pkg.m72 import price72\nprice72()\n"),
            ]
        } else {
            [
                ("pkg/m0.ts", "export function price0() {}"),
                ("notes.ts", "import {price72} from './pkg/m72';"),
                ("use.ts", "import {price72} from './pkg/m72'; price72();"),
            ]
        };
        let resolve = |modules: &[CandidateForwarder]| {
            resolve_candidate_calls(dir.path(), &sources, modules)
                .unwrap()
                .edges
        };
        let edges = resolve(&summaries);
        assert_eq!(edges.len(), 1, "{edges:#?}");
        assert_eq!(edges[0].from_file, sources[2].0);
        assert_eq!(edges[0].to_file, sources[0].0);
        assert_eq!(edges[0].to_symbol, "price0");
        assert!(resolve(&summaries[1..]).is_empty());
    }
}

#[test]
fn summaries_follow_only_unambiguous_reexports() {
    let dir = tempfile::tempdir().unwrap();
    let summaries = [
        ("api.js", "export * from './calc'"),
        (
            "alias.ts",
            "import {pay as fee} from './api'; export default fee;",
        ),
        ("both.ts", "export * from './api'; export * from './other';"),
        (
            "partial.ts",
            "export * from './api'; export * from './missing';",
        ),
        ("cycle.ts", "export * from './cycle';"),
        ("shadow.ts", "export * from './calc';"),
    ]
    .map(|(path, text)| CandidateForwarder::capture(path, text).unwrap());
    let edges = resolve_candidate_calls(
        dir.path(),
        &[
            ("calc.ts", "export function pay() {}"),
            ("other.ts", "export function pay() {}"),
            ("shadow.ts", "function pay() {}"),
            ("use.ts", "import price from './alias'; price();"),
            ("bad.ts", "import {pay} from './both'; pay();"),
            ("unknown.ts", "import {pay} from './partial'; pay();"),
            ("loop.ts", "import {pay} from './cycle'; pay();"),
            ("hidden.ts", "import {pay} from './shadow'; pay();"),
        ],
        &summaries,
    )
    .unwrap()
    .edges;
    assert_eq!(edges.len(), 1, "{edges:#?}");
    assert_eq!(edges[0].from_file, "use.ts");
    assert_eq!(edges[0].to_file, "calc.ts");
    assert_eq!(edges[0].to_symbol, "pay");

    let summaries = [
        ("api.py", "from calc import pay\n"),
        ("src/api.py", "from other import pay\n"),
        ("a.py", "from b import pay\n"),
        ("b.py", "from a import pay\n"),
    ]
    .map(|(path, text)| CandidateForwarder::capture(path, text).unwrap());
    let edges = resolve_candidate_calls(
        dir.path(),
        &[
            ("calc.py", "def pay(): pass\n"),
            ("other.py", "def pay(): pass\n"),
            ("bad.py", "from api import pay\npay()\n"),
            ("loop.py", "from a import pay\npay()\n"),
        ],
        &summaries,
    )
    .unwrap()
    .edges;
    assert!(edges.is_empty(), "{edges:#?}");
}

#[test]
fn summaries_exclude_executable_ambiguous_and_type_only_modules() {
    for (path, text) in [
        ("api.py", "from calc import pay\npay()\n"),
        ("api.py", "from calc import pay\nfrom other import pay\n"),
        ("api.py", "from calc import pay\nfrom other import *\n"),
        ("api.py", "from calc import pay\npay = other\n"),
        ("api.py", "from calc import pay\npay = 1\n"),
        ("api.py", "from calc import pay\nlabel = f'{pay()}'\n"),
        (
            "api.ts",
            "export {pay} from './calc'; const version = sideEffect();",
        ),
        ("api.ts", "export {pay} from './calc'; work();"),
        (
            "api.ts",
            "export {pay} from './calc'; export default work();",
        ),
        (
            "api.ts",
            "export {pay} from './calc'; export {pay} from './other';",
        ),
        ("api.ts", "export type {pay} from './calc';"),
        ("api.ts", "export {type pay} from './calc';"),
        ("api.ts", "export * as foo from './calc';"),
        ("api.ts", "export {pay from './calc';"),
        ("../api.ts", "export * from './calc';"),
        ("api.test.ts", "export * from './calc';"),
    ] {
        assert!(CandidateForwarder::capture(path, text).is_none(), "{text}");
    }
}

#[test]
fn mixed_forwarders_cross_file_and_byte_budgets_without_retaining_bodies() {
    let dir = tempfile::tempdir().unwrap();
    for (depth, bytes) in [(70, 0), (18, 128 * 1024)] {
        let padding = "x".repeat(bytes);
        for ext in ["py", "js"] {
            let mut summaries = Vec::new();
            for i in 1..=depth {
                let prev = i - 1;
                let path = format!("route{i}.{ext}");
                let source = if ext == "py" {
                    format!(
                        "from route{prev} import price{prev} as price{i}\ndef local(y):\n    note = 'private-body{padding}'\n    return y\n"
                    )
                } else {
                    format!(
                        "export {{price{prev} as price{i}}} from './route{prev}.js'; function local(y) {{const note = 'private-body{padding}'; return y;}}"
                    )
                };
                let (summary, needs_source) = CandidateForwarder::analyze(&path, &source).unwrap();
                assert!(needs_source);
                summaries.push(summary);
            }
            let encoded = serde_json::to_string(&summaries).unwrap();
            assert!(!encoded.contains("private-body"));
            assert!(encoded.len() < 256 * depth);
            let summaries: Vec<CandidateForwarder> = serde_json::from_str(&encoded).unwrap();
            let (origin, client) = if ext == "py" {
                (
                    "def price0(): pass\n",
                    format!("from route{depth} import price{depth}\nprice{depth}()\n"),
                )
            } else {
                (
                    "export function price0() {}",
                    format!("import {{price{depth}}} from './route{depth}.js'; price{depth}();"),
                )
            };
            let origin_path = format!("route0.{ext}");
            let clients = ["a", "b", "c"].map(|name| format!("{name}.{ext}"));
            let mut sources = vec![(origin_path.as_str(), origin)];
            sources.extend(clients.iter().map(|name| (name.as_str(), client.as_str())));
            let edges = resolve_candidate_calls(dir.path(), &sources, &summaries)
                .unwrap()
                .edges;
            assert_eq!(edges.len(), 3, "{depth} {ext}");
            for path in clients {
                assert!(edges.iter().any(|e| e.from_file == path
                    && e.to_file == origin_path
                    && e.to_symbol == "price0"));
            }
        }
    }
}

#[test]
fn mixed_summaries_keep_independent_routes_and_need_source_for_local_calls() {
    let dir = tempfile::tempdir().unwrap();
    for (origin, module, client) in [
        (
            ("calc.py", "def pay(): pass\ndef skip(): pass\n"),
            (
                "api.py",
                "from calc import pay as fee, skip\nskip = other\ndef local(fee):\n    fee = 1\nfee()\n",
            ),
            ("use.py", "from api import fee, skip\nfee()\nskip()\n"),
        ),
        (
            (
                "calc.ts",
                "export function pay() {} export function skip() {}",
            ),
            (
                "api.ts",
                "import {pay as fee, skip} from './calc'; export {fee, skip}; skip = other; function local(fee) {fee = 1} fee();",
            ),
            ("use.ts", "import {fee, skip} from './api'; fee(); skip();"),
        ),
    ] {
        assert!(CandidateForwarder::capture(module.0, module.1).is_none());
        let (summary, needs_source) = CandidateForwarder::analyze(module.0, module.1).unwrap();
        assert!(needs_source);
        let summaries = [summary];
        let edges = resolve_candidate_calls(dir.path(), &[origin, client], &summaries)
            .unwrap()
            .edges;
        assert_eq!(edges.len(), 1, "{edges:#?}");
        assert_eq!(edges[0].from_file, client.0);
        assert_eq!(edges[0].to_symbol, "pay");
        let result =
            resolve_candidate_calls(dir.path(), &[origin, module, client], &summaries).unwrap();
        assert_eq!(result.mixed_callers, [module.0].into_iter().collect());
        let edges = result.edges;
        let from: Vec<_> = edges
            .iter()
            .filter(|e| e.to_file == origin.0 && e.to_symbol == "pay")
            .map(|e| e.from_file.as_str())
            .collect();
        assert_eq!(from, [module.0, client.0]);
    }
}

#[test]
fn type_imports_can_resolve_receivers_but_cannot_be_called_as_values() {
    let ws = tempfile::tempdir().unwrap();
    assert_calls(
        ws.path(),
        &[
            (
                "owner.ts",
                "export class Card { run() {} } export function pay() {}",
            ),
            (
                "typed.ts",
                "import type { Card, pay } from './owner'; function f(card: Card) {card.run()} pay();",
            ),
            (
                "inline.ts",
                "import {type pay as fee, type Card} from './owner'; function f(card: Card) {card.run()} fee();",
            ),
            ("api.ts", "export {pay as type} from './owner';"),
            ("name.ts", "import {type as charge} from './api'; charge();"),
        ],
        &[
            ("inline.ts", "owner.ts", "Card.run"),
            ("name.ts", "owner.ts", "pay"),
            ("typed.ts", "owner.ts", "Card.run"),
        ],
    );
}

#[test]
fn typescript_mixed_type_exports_preserve_only_value_routes() {
    let ws = tempfile::tempdir().unwrap();
    let origin = (
        "calc.ts",
        "export function pay() {} export function skip() {}",
    );
    let client = ("user.ts", "import {fee,skip} from './api'; fee(); skip();");
    for source in [
        "export type {skip} from './calc'; export {pay as fee} from './calc';",
        "export {type skip, pay as fee} from './calc'; function local() {}",
        "import type {skip} from './calc'; import {pay} from './calc'; export {pay as fee}; export type {skip};",
        "import {type skip, pay} from './calc'; export {type skip, pay as fee};",
        "import './init'; import * as extra from './helpers'; export {pay as fee} from './calc'; export default extra.init();",
    ] {
        let api = ("api.ts", source);
        let (summary, _) =
            CandidateForwarder::analyze(api.0, api.1).unwrap_or_else(|| panic!("{source}"));
        let summaries = [summary];
        for files in [&[origin, client][..], &[origin, api, client][..]] {
            let edges = resolve_candidate_calls(ws.path(), files, &summaries)
                .unwrap()
                .edges;
            assert_eq!(edges.len(), 1, "{source}: {edges:?}");
            assert_eq!(edges[0].to_symbol, "pay");
        }
    }
}

#[test]
fn mixed_star_exports_do_not_restore_shadowed_or_ambiguous_names() {
    let dir = tempfile::tempdir().unwrap();
    let (api, needs_source) = CandidateForwarder::analyze(
        "api.ts",
        "export * from './calc'; export * from './other'; export function local() {return 1}",
    )
    .unwrap();
    assert!(needs_source);
    let encoded = serde_json::to_string(&api).unwrap();
    assert!(!encoded.contains("return 1"));
    let edges = resolve_candidate_calls(
        dir.path(),
        &[
            (
                "calc.ts",
                "export function pay() {} export function local() {} export function both() {}",
            ),
            ("other.ts", "export function both() {}"),
            (
                "use.ts",
                "import {pay, local, both} from './api'; pay(); local(); both();",
            ),
        ],
        &[serde_json::from_str(&encoded).unwrap()],
    )
    .unwrap()
    .edges;
    assert_eq!(edges.len(), 1, "{edges:#?}");
    assert_eq!(edges[0].to_symbol, "pay");
}

#[test]
fn python_mixed_module_writes_cannot_restore_an_import_on_the_source_path() {
    let ws = tempfile::tempdir().unwrap();
    let origin = ("calc.py", "def pay(): pass\ndef keep(): pass\n");
    let user = ("user.py", "from api import fee\nfee()\n");
    for change in [
        "def swap():\n    global fee\n    fee = other\nswap()",
        "from other import *",
        "exec(code)",
        "globals()['fee'] = unknown",
        "setattr(sys.modules[__name__], key, unknown)",
    ] {
        let source = format!("from calc import pay as fee\n{change}\n");
        assert_calls(ws.path(), &[origin, ("api.py", &source), user], &[]);
    }
    let valid =
        "from calc import pay as fee, keep\ndef swap():\n    global fee\n    fee = other\nswap()\n";
    assert_calls(
        ws.path(),
        &[
            origin,
            ("api.py", valid),
            ("other.py", "from api import keep\nkeep()\n"),
        ],
        &[("other.py", "calc.py", "keep")],
    );
}

#[test]
fn mixed_summaries_do_not_guess_through_rebinding_or_dynamic_changes() {
    for extra in [
        "def fee(): pass",
        "class fee: pass",
        "if condition: fee = other",
        "def mutate():\n    global fee\n    fee = other",
        "from other import fee",
        "from other import *",
        "del fee",
        "exec(code)",
        "globals()['fee'] = unknown",
        "setattr(sys.modules[__name__], key, unknown)",
    ] {
        let source = format!("from calc import pay as fee\n{extra}\n");
        assert!(
            CandidateForwarder::analyze("api.py", &source).is_none(),
            "{extra}"
        );
    }
    for extra in [
        "function fee() {}",
        "export function fee() {}",
        "export {pay as fee} from './other';",
        "fee = other;",
        "function mutate() {fee = other}",
        "eval(code);",
        "module.exports[key] = other;",
        "Object.assign(exports, values);",
    ] {
        for declaration in [
            "export {pay as fee} from './calc';",
            "import {pay} from './calc'; export {pay as fee};",
        ] {
            let source = format!("{declaration} {extra}");
            assert!(
                CandidateForwarder::analyze("api.ts", &source).is_none(),
                "{source}"
            );
        }
    }
    for (path, text) in [
        ("api.py", "from calc import pay\n__all__ = ['pay']\n"),
        ("api.ts", "export {pay} from './calc'; const version = 1;"),
    ] {
        let (_, needs_source) = CandidateForwarder::analyze(path, text).unwrap();
        assert!(!needs_source);
        assert!(CandidateForwarder::capture(path, text).is_some());
    }
}

#[test]
fn typescript_resolves_only_bound_and_invoked_callables() {
    let dir = tempfile::tempdir().unwrap();
    assert_calls(
        dir.path(),
        &[
            (
                "owner.ts",
                "export function pay() {} export class Card { run() {} }",
            ),
            ("other.ts", "export function pay() {}"),
            (
                "a.ts",
                "import * as bank from './owner'; const key = 'pay' as const; bank[key]();",
            ),
            (
                "b.js",
                "import * as bank from './owner'; const key = 'pay'; function f() { const run = bank[key]; run() }",
            ),
            (
                "c.tsx",
                "import {pay} from './owner'; const run = pay; function f(pay) { run() }",
            ),
            (
                "d.ts",
                "import {Card} from './owner'; function f(card: Card) { const run = card.run; run() }",
            ),
            (
                "e.js",
                "import * as bank from './owner'; function invoke(x, fn) { return fn(x) } invoke(2, bank.pay);",
            ),
            (
                "f.ts",
                "import {pay} from './owner'; const invoke = fn => fn(2); invoke(pay);",
            ),
            (
                "g.js",
                "const bank = require('./owner'); function invoke(fn) { const call = fn; call() } invoke(bank[`pay`]);",
            ),
            (
                "spread.js",
                "import {pay} from './owner'; function invoke(x, fn) {fn()} invoke(...args, pay);",
            ),
            (
                "shadow.ts",
                "import * as bank from './owner'; const key = 'pay'; const call = bank.pay; function f(key, call) { bank[key](); call() } function g(bank) { bank.pay() }",
            ),
            (
                "block.js",
                "import {pay} from './owner'; const run = pay; { const run = other; run() } const skip = pay => pay();",
            ),
            (
                "reassigned.ts",
                "import * as bank from './owner'; let fn = bank.pay; fn = other; fn(); let key = 'pay'; if (changed) key = unknown; bank[key]();",
            ),
            (
                "unknown.ts",
                "import * as bank from './owner'; const fn = bank.pay; bank[name](); take(fn);",
            ),
            (
                "ambiguous.ts",
                "import * as bank from './owner'; import * as bank from './other'; const key = 'pay'; bank[key]();",
            ),
            (
                "pass_only.js",
                "import {pay} from './owner'; function keep(fn) {return fn} function later(fn) {return () => fn()} function replace(fn) {fn = other; fn()} keep(pay); later(pay); replace(pay); [1].map(pay);",
            ),
        ],
        &[
            ("a.ts", "owner.ts", "pay"),
            ("b.js", "owner.ts", "pay"),
            ("c.tsx", "owner.ts", "pay"),
            ("d.ts", "owner.ts", "Card.run"),
            ("e.js", "owner.ts", "pay"),
            ("f.ts", "owner.ts", "pay"),
            ("g.js", "owner.ts", "pay"),
        ],
    );
}

#[test]
fn syntax_backends_require_a_matching_module_namespace_or_declaration() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::write(root.join("go.mod"), "module shop\n").unwrap();
    assert_calls(
        root,
        &[
            ("bank/api.go", "package bank\nfunc Pay() {}"),
            (
                "use.go",
                "package shop\nimport b \"shop/bank\"\nfunc Uses(){b.Pay()}",
            ),
            ("other.go", "package shop\nfunc No(){Pay()}"),
            ("bank/other.go", "package bank\nfunc No(){factory().Pay()}"),
        ],
        &[("use.go", "bank/api.go", "Pay")],
    );
    assert_calls(
        root,
        &[
            (
                "Bank.java",
                "package bank; public class Bank {public static void pay(){}}",
            ),
            (
                "Use.java",
                "package shop; import bank.Bank; class Use {void f(){Bank.pay();}}",
            ),
            ("else/Bank.java", "class Bank {static void pay(){}}"),
            (
                "Wrong.java",
                "package wrong; class Wrong {void f(){Bank.pay();}}",
            ),
        ],
        &[("Use.java", "Bank.java", "Bank::pay")],
    );
    assert_calls(
        root,
        &[
            ("owner.php", "<?php namespace Bank; function pay() {}"),
            (
                "use.php",
                "<?php namespace Shop; use function Bank\\pay as run; function f(){run();}",
            ),
            ("wrong.php", "<?php namespace Wrong; function f(){pay();}"),
        ],
        &[("use.php", "owner.php", "pay")],
    );
    assert_calls(
        root,
        &[
            ("api.h", "int pay(void);"),
            ("owner.c", "#include \"api.h\"\nint pay(void){return 1;}"),
            ("use.c", "#include \"api.h\"\nint use(void){return pay();}"),
            ("wrong.c", "int unrelated(void){return pay();}"),
        ],
        &[("use.c", "owner.c", "pay")],
    );
    assert_calls(
        root,
        &[
            ("bank.gd", "class_name Bank\nstatic func pay():\n    pass\n"),
            ("use.gd", "func use():\n    Bank.pay()\n"),
            ("wrong.gd", "func use():\n    Other.pay()\n"),
        ],
        &[("use.gd", "bank.gd", "pay")],
    );
}
