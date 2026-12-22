use super::*;

fn reexports(root: &Path, count: usize, padding: usize, python: bool) {
    let (ext, source, comment) = if python {
        ("py", PY, "#")
    } else {
        ("ts", TS, "//")
    };
    fs::write(root.join(format!("calc.{ext}")), source).unwrap();
    let mut origin = "calc".to_owned();
    let mut name = "shared".to_owned();
    let pad = "x".repeat(padding);
    for i in 1..=count {
        let next = format!("route{i}");
        let alias = format!("price{i}");
        let statement = if python {
            format!("from {origin} import {name} as {alias}")
        } else {
            format!("export {{{name} as {alias}}} from './{origin}';")
        };
        fs::write(
            root.join(format!("{next}.{ext}")),
            format!("{statement}\n{comment} {pad}\n"),
        )
        .unwrap();
        origin = next;
        name = alias;
    }
    let call = if python {
        format!("from {origin} import {name}\n{name}(1)\n")
    } else {
        format!("import {{{name}}} from './{origin}'; {name}(1);\n")
    };
    for i in 0..3 {
        fs::write(root.join(format!("user{i}.{ext}")), &call).unwrap();
    }
}

#[tokio::test]
async fn resumes_named_routes_through_mixed_modules_and_keeps_real_calls() {
    for (python, depth, padding) in [
        (true, 70, 0),
        (false, 70, 0),
        (true, 18, 128 * 1024),
        (false, 18, 128 * 1024),
    ] {
        let ws = tempdir().unwrap();
        let root = ws.path();
        let ext = if python { "py" } else { "ts" };
        let target = format!("calc.{ext}");
        reexports(root, depth, padding, python);
        for i in 1..=depth {
            let path = root.join(format!("route{i}.{ext}"));
            let mut source = fs::read_to_string(&path).unwrap();
            source.push_str(if python {
                "def local(y): return y + 145\n"
            } else {
                "function local(y) {return y + 145;}\n"
            });
            if i == 1 {
                // The first module supplies a real caller as well as a route.
                source.push_str(if python {
                    "price1(2)\n"
                } else {
                    "import {shared} from './calc'; shared(2);\n"
                });
            }
            fs::write(path, source).unwrap();
        }
        fs::remove_file(root.join(format!("user2.{ext}"))).unwrap();
        assert_eq!(selected(root, &target).await, None);
        let repo = discover_repo(&olem_proto::normalize_canon_path(root));
        let saved = fs::read_to_string(
            CacheArea::Snapshot
                .entry(&repo)
                .join(".caller-progress.json"),
        )
        .unwrap();
        assert!(!saved.contains("y + 145") && !saved.contains("xxxxxxxxxxxx"));
        let io = Arc::new(olem_proto::DiskIoBucket::default());
        assert_eq!(
            olem_proto::with_request_disk_io(io.clone(), selected(root, &target)).await,
            Some(1),
            "{target} {depth}"
        );
        assert!(
            io.snapshot().read_files <= 12 && io.snapshot().read_bytes < 512 * 1024,
            "{:?}",
            io.snapshot()
        );
        fs::remove_file(root.join(format!("user1.{ext}"))).unwrap();
        for _ in 0..3 {
            assert_eq!(selected(root, &target).await, None);
        }
    }
}

#[tokio::test]
async fn typescript_type_exports_do_not_interrupt_a_value_chain_across_batches() {
    let ws = tempdir().unwrap();
    let root = ws.path();
    reexports(root, 70, 0, false);
    for i in 1..=70 {
        let file = root.join(format!("route{i}.ts"));
        let original = fs::read_to_string(&file).unwrap();
        fs::write(file, format!("export type {{Options}} from './types';\n{original}function local(x: number) {{return x;}}\n")).unwrap();
    }
    fs::write(
        root.join("types.ts"),
        "export type Options = {enabled: boolean};",
    )
    .unwrap();
    assert_eq!(selected(root, "calc.ts").await, None);
    assert_eq!(selected(root, "calc.ts").await, Some(1));
    fs::write(
        root.join("route4.ts"),
        "export type {price3 as price4} from './route3';\n",
    )
    .unwrap();
    for _ in 0..2 {
        assert_eq!(selected(root, "calc.ts").await, None);
    }
}

#[tokio::test]
async fn a_mixed_module_can_call_through_a_route_completed_in_a_later_batch() {
    for (ext, mixed, reference) in [
        (
            "py",
            "from calc import shared as copy\nfrom route70 import price70\nprice70(2)\n",
            "from bridge import copy\n",
        ),
        (
            "ts",
            "export {shared as copy} from './calc'; import {price70} from './route70'; price70(2);",
            "import {copy} from './bridge';",
        ),
    ] {
        let ws = tempdir().unwrap();
        let root = ws.path();
        reexports(root, 70, 0, ext == "py");
        let target = format!("calc.{ext}");
        fs::remove_file(root.join(format!("user2.{ext}"))).unwrap();
        fs::write(root.join(format!("bridge.{ext}")), mixed).unwrap();
        fs::write(root.join(format!("catalog.{ext}")), reference).unwrap();
        assert_eq!(selected(root, &target).await, None);
        let io = Arc::new(olem_proto::DiskIoBucket::default());
        assert_eq!(
            olem_proto::with_request_disk_io(io.clone(), selected(root, &target)).await,
            Some(1),
            "{ext}"
        );
        assert!(io.snapshot().read_files <= 12, "{:?}", io.snapshot());
    }
}

#[tokio::test]
async fn mixed_python_modules_can_forward_unchanged_names_before_and_after_a_rename() {
    for rename in [false, true] {
        let ws = tempdir().unwrap();
        let root = ws.path();
        fs::write(root.join("calc.py"), PY).unwrap();
        let mut origin = "calc".to_owned();
        let mut name = "shared";
        for i in 1..=70 {
            let module = format!("route{i}");
            let imported = if rename && i == 5 {
                "shared as price"
            } else {
                name
            };
            fs::write(
                root.join(format!("{module}.py")),
                format!("from {origin} import {imported}\ndef local(x): return x\n"),
            )
            .unwrap();
            if rename && i == 5 {
                name = "price";
            }
            origin = module;
        }
        for i in 0..3 {
            fs::write(
                root.join(format!("user{i}.py")),
                format!("from {origin} import {name}\n{name}(1)\n"),
            )
            .unwrap();
        }
        assert_eq!(selected(root, "calc.py").await, None);
        assert_eq!(selected(root, "calc.py").await, Some(1), "{name}");
        fs::write(
            root.join("route4.py"),
            "from route3 import shared\ndef shared(x): return x\n",
        )
        .unwrap();
        for _ in 0..2 {
            assert_eq!(selected(root, "calc.py").await, None);
        }
    }
}

#[tokio::test]
async fn huge_outer_changes_after_a_nested_function_are_distinct_from_inner_edits() {
    for (ext, header, nested, tail, client) in [
        (
            "py",
            "def shared(x):",
            "    def local(t):\n        return t - 3",
            "    return x + 1\n",
            "from calc import shared\nshared(2)\n",
        ),
        (
            "ts",
            "export function shared(x: number) {",
            "    const local = (t: number) => {\n        return t - 3;\n    };",
            "    return x + 1;\n}\n",
            "import {shared} from './calc'; shared(2);\n",
        ),
    ] {
        let ws = tempdir().unwrap();
        let root = ws.path();
        let target = format!("calc.{ext}");
        let pad = format!("    data = '{}'\n", "x".repeat(1950)).repeat(1150);
        let source = format!("{header}\n{nested}\n{pad}{tail}");
        fs::write(root.join(&target), &source).unwrap();
        for i in 0..3 {
            fs::write(root.join(format!("user{i}.{ext}")), client).unwrap();
        }
        commit_fixture(root);
        fs::write(root.join(&target), source.replace("t - 3", "t + 3")).unwrap();
        assert_eq!(selected(root, &target).await, None, "{target}");
        fs::write(root.join(&target), source.replace("x + 1", "x + 2")).unwrap();
        assert_eq!(
            selected(root, &target).await,
            Some(
                source
                    .lines()
                    .position(|row| row.contains("x + 1"))
                    .unwrap()
                    + 1
            ),
            "{target}"
        );
    }
}

#[tokio::test]
async fn referenced_python_clients_keep_their_first_pass_direct_call_priority() {
    let ws = tempdir().unwrap();
    let root = ws.path();
    fs::write(root.join("calc.py"), PY).unwrap();
    let mut imports = String::new();
    for i in 0..70 {
        let module = format!("route{i:02}");
        fs::write(
            root.join(format!("{module}.py")),
            "from calc import shared as price\n",
        )
        .unwrap();
        imports.push_str(&format!("import {module}\n"));
    }
    for i in 0..3 {
        let module = format!("view{i}");
        fs::write(
            root.join(format!("{module}.py")),
            "from calc import shared\nshared(2)\n",
        )
        .unwrap();
        imports.push_str(&format!("import {module}\n"));
    }
    fs::write(root.join("catalog.py"), imports).unwrap();
    assert_eq!(selected(root, "calc.py").await, Some(1));
}

#[tokio::test]
async fn executable_modules_do_not_starve_later_direct_callers() {
    let ws = tempdir().unwrap();
    let root = ws.path();
    fs::write(root.join("calc.py"), PY).unwrap();
    let mut imports = String::new();
    for i in 0..67 {
        let module = format!("route{i:02}");
        let call = if i < 64 { "log(1)" } else { "price(2)" };
        fs::write(
            root.join(format!("{module}.py")),
            format!("from calc import shared as price\n{call}\n"),
        )
        .unwrap();
        imports.push_str(&format!("import {module}\n"));
    }
    fs::write(root.join("catalog.py"), imports).unwrap();
    assert_eq!(selected(root, "calc.py").await, None);
    let io = Arc::new(olem_proto::DiskIoBucket::default());
    assert_eq!(
        olem_proto::with_request_disk_io(io.clone(), selected(root, "calc.py")).await,
        Some(1)
    );
    assert!(io.snapshot().read_files <= 5, "{:?}", io.snapshot());
}

#[tokio::test]
async fn resumes_modules_with_literal_metadata_but_rejects_rebinding() {
    for (ext, metadata) in [
        ("py", "version = 1\n__all__ = ['price']\n"),
        ("ts", "const version = 1;\n"),
    ] {
        let ws = tempdir().unwrap();
        let root = ws.path();
        reexports(root, 65, 0, ext == "py");
        for i in 1..=65 {
            let path = root.join(format!("route{i}.{ext}"));
            let source = fs::read_to_string(&path).unwrap();
            fs::write(
                path,
                format!(
                    "{source}{}",
                    metadata.replace("price", &format!("price{i}"))
                ),
            )
            .unwrap();
        }
        let target = format!("calc.{ext}");
        assert_eq!(selected(root, &target).await, None);
        assert_eq!(selected(root, &target).await, Some(1), "{ext}");
        if ext == "py" {
            fs::write(
                root.join("route7.py"),
                "from route6 import price6 as price7\nprice7 = 0\n",
            )
            .unwrap();
            for _ in 0..2 {
                assert_eq!(selected(root, &target).await, None);
            }
        }
    }
}

#[tokio::test]
async fn follows_deep_renames_in_one_pass_when_they_fit() {
    for python in [true, false] {
        let ws = tempdir().unwrap();
        let root = ws.path();
        reexports(root, 16, 0, python);
        let target = if python { "calc.py" } else { "calc.ts" };
        assert_eq!(selected(root, target).await, Some(1), "{target}");
        let repo = discover_repo(&olem_proto::normalize_canon_path(root));
        assert!(
            !CacheArea::Snapshot
                .entry(&repo)
                .join(".caller-progress.json")
                .exists()
        );
        let (file, cycle) = if python {
            ("route9.py", "from route12 import price12 as price9\n")
        } else {
            (
                "route9.ts",
                "export {price12 as price9} from './route12';\n",
            )
        };
        fs::write(root.join(file), cycle).unwrap();
        assert_eq!(selected(root, target).await, None);
    }
}

#[tokio::test]
async fn resumes_pure_forwarders_after_either_limit_and_rechecks_edits() {
    for (python, count, pad) in [(true, 72, 0), (false, 18, 128 * 1024)] {
        let ws = tempdir().unwrap();
        let root = ws.path();
        reexports(root, count, pad, python);
        let target = if python { "calc.py" } else { "calc.ts" };
        assert_eq!(selected(root, target).await, None);
        let repo = discover_repo(&olem_proto::normalize_canon_path(root));
        let cache = CacheArea::Snapshot
            .entry(&repo)
            .join(".caller-progress.json");
        let json = fs::read_to_string(&cache).unwrap();
        assert!(!json.contains("xxxxxxxxxxxxxxxx"));
        let io = Arc::new(olem_proto::DiskIoBucket::default());
        assert_eq!(
            olem_proto::with_request_disk_io(io.clone(), selected(root, target)).await,
            Some(1),
            "{target}"
        );
        assert!(
            io.snapshot().read_files < 20 && io.snapshot().read_bytes < 512 * 1024,
            "{:?}",
            io.snapshot()
        );
        assert_eq!(selected(root, target).await, Some(1));
        let (file, broken) = if python {
            ("route2.py", "from missing import fee as price2\n")
        } else {
            ("route2.ts", "export {fee as price2} from './missing';\n")
        };
        fs::write(root.join(file), broken).unwrap();
        for _ in 0..2 {
            assert_eq!(selected(root, target).await, None);
        }
    }
}

#[tokio::test]
async fn long_chains_leave_room_for_direct_calls_and_retry_large_clients() {
    let ws = tempdir().unwrap();
    let root = ws.path();
    reexports(root, 80, 0, true);
    for i in 0..3 {
        fs::write(
            root.join(format!("direct{i}.py")),
            "from calc import shared\nshared(2)\n",
        )
        .unwrap();
    }
    assert_eq!(selected(root, "calc.py").await, Some(1));

    let ws = tempdir().unwrap();
    let root = ws.path();
    reexports(root, 14, 128 * 1024, true);
    for i in 0..3 {
        fs::write(
            root.join(format!("user{i}.py")),
            format!(
                "from route14 import price14\nprice14(1)\n# {}\n",
                "x".repeat(350 * 1024)
            ),
        )
        .unwrap();
    }
    assert_eq!(selected(root, "calc.py").await, None);
    assert_eq!(selected(root, "calc.py").await, Some(1));
}

#[tokio::test]
async fn long_parenthesized_imports_are_not_mistaken_for_executable_files() {
    let ws = tempdir().unwrap();
    let root = ws.path();
    reexports(root, 20, 0, true);
    for i in 1..=20 {
        let path = root.join(format!("route{i}.py"));
        let source = fs::read_to_string(&path)
            .unwrap()
            .replace(" import ", " import (\n    ")
            .replace("\n# ", ",\n)\n# ");
        fs::write(path, source).unwrap();
    }
    assert_eq!(selected(root, "calc.py").await, Some(1));
}

#[tokio::test]
async fn follows_long_local_callback_routes_only_at_invoked_positions() {
    let ws = tempdir().unwrap();
    let root = ws.path();
    let mut py = String::from("import calc\ndef call0(fn): return fn(2)\n");
    let mut ts = String::from("import {shared} from './calc'; const call0 = fn => fn(2);\n");
    for i in 1..=16 {
        py.push_str(&format!("def call{i}(fn): return call{}(fn)\n", i - 1));
        ts.push_str(&format!("const call{i} = fn => call{}(fn);\n", i - 1));
    }
    py.push_str("call16(calc.shared)\n");
    ts.push_str("call16(shared);\n");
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
    for target in ["calc.ts", "calc.py"] {
        assert_eq!(selected(root, target).await, Some(1));
    }
    fs::write(root.join("c.py"), py.replace("return fn(2)", "return fn")).unwrap();
    fs::write(root.join("c.ts"), ts.replace("=> fn(2)", "=> fn")).unwrap();
    for target in ["calc.ts", "calc.py"] {
        assert_eq!(selected(root, target).await, None);
    }
}

#[tokio::test]
async fn huge_multiline_declarations_keep_the_original_condition_line() {
    for (ext, header, tail, call) in [
        (
            "py",
            "def shared(\n    x: int,\n) -> int:",
            "    if x > 0:\n        return x\n    return 0\n",
            "from calc import shared\nshared(2)\n",
        ),
        (
            "ts",
            "export function shared(\n    x: number,\n): number {",
            "    if (x > 0) {\n        return x;\n    }\n    return 0;\n}\n",
            "import {shared} from './calc'; shared(2);\n",
        ),
    ] {
        let ws = tempdir().unwrap();
        let root = ws.path();
        let target = format!("calc.{ext}");
        let base = format!(
            "{header}\n    data = '{}'\n{tail}",
            "x".repeat(2 * 1024 * 1024)
        );
        fs::write(root.join(&target), &base).unwrap();
        for i in 0..3 {
            fs::write(root.join(format!("user{i}.{ext}")), call).unwrap();
        }
        commit_fixture(root);
        fs::write(root.join(&target), base.replace("x > 0", "x >= 0")).unwrap();
        assert_eq!(selected(root, &target).await, Some(5), "{target}");
    }
}

#[tokio::test]
async fn huge_bodies_use_original_hunks_and_reject_shadowed_declarations() {
    for python in [true, false] {
        let ws = tempdir().unwrap();
        let root = ws.path();
        let (ext, header, body, ret, end, call) = if python {
            (
                "py",
                "def shared(x):",
                "    data = ",
                "    return x + 1",
                "",
                "from calc import shared\nshared(2)\n",
            )
        } else {
            (
                "ts",
                "export function shared(x: number) {",
                "    data = ",
                "    return x + 1;",
                "}\n",
                "import {shared} from './calc'; shared(2);\n",
            )
        };
        let target = format!("calc.{ext}");
        let file = root.join(&target);
        let padding = format!("{body}'{}'\n", "x".repeat(1950)).repeat(575);
        let base = format!("{header}\n{padding}    x = x - 1\n{padding}{ret}\n{end}");
        fs::write(&file, &base).unwrap();
        for i in 0..3 {
            fs::write(root.join(format!("u{i}.{ext}")), call).unwrap();
        }
        commit_fixture(root);
        for (old, line) in [("x - 1", 577), ("x + 1", 1153)] {
            let edited = base.replace(old, "x + 2");
            fs::write(&file, &edited).unwrap();
            assert_eq!(selected(root, &target).await, Some(line), "{target}");
            // Restoring a mutant changes the snapshot inode. Verify that the
            // normal integrity check rehashes it, then measure a clean reuse.
            let mut plain = request(&target);
            plain.mutate = Some(false);
            let restored = run_verify(root, &plain, None).await.unwrap();
            assert_eq!(
                restored.phase_timings.unwrap().rehashed_bytes,
                edited.len() as u64
            );
            let io = Arc::new(olem_proto::DiskIoBucket::default());
            assert_eq!(
                olem_proto::with_request_disk_io(io.clone(), selected(root, &target)).await,
                Some(line)
            );
            assert!(io.snapshot().read_bytes < 300 * 1024, "{:?}", io.snapshot());
            assert_eq!(fs::read_to_string(&file).unwrap(), edited);
        }
        if python {
            let shadowed = format!("{base}\ndef shared(x): return x - 3\n");
            fs::write(&file, &shadowed).unwrap();
            assert!(crate::test_git::run(root, &["add", "calc.py"]).success());
            assert!(
                crate::test_git::run(
                    root,
                    &[
                        "-c",
                        "user.name=Test",
                        "-c",
                        "user.email=test@example.com",
                        "commit",
                        "-qm",
                        "second definition"
                    ]
                )
                .success()
            );
            fs::write(&file, shadowed.replace("x + 1", "x + 5")).unwrap();
            assert_eq!(selected(root, &target).await, None);
        }
    }
}
