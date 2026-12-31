//! Wave 2 before/after microbenchmark suite for `olem-graph`.
//! Run: `cargo run --release --locked -p olem-graph --example bench_wave2`
use olem_graph::trigram::clear_trigram_caches;
use olem_graph::{
    ImpactInput, analyze_impact, compute_all_semantic_stamps, compute_cochanges,
    compute_rust_stamps, execute_explore, index_go_worktree, index_python_worktree,
    index_rust_worktree, invalidate_walk_cache_for_root, parse_tree, try_index_rust_worktree_delta,
};
use olem_proto::{
    EdgeKind, EdgeSource, ExploreQuery, ExploreRequest, GrammarId, SemanticEdge,
    SemanticIndexSnapshot,
};
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

fn median_us(mut samples: Vec<Duration>) -> f64 {
    samples.sort_unstable();
    samples[samples.len() / 2].as_secs_f64() * 1_000_000.0
}

fn build_synthetic_repo(root: &Path) -> anyhow::Result<Vec<String>> {
    let mut outline_paths = Vec::new();
    // 600 files total (>= TRIGRAM_MIN_FILES = 512): Rust, TypeScript, Go, Python
    for i in 0..240 {
        let dir = root.join(format!("crates/mod_{}/src", i / 20));
        fs::create_dir_all(&dir)?;
        let rel = format!("crates/mod_{}/src/file_{i}.rs", i / 20);
        let needle = if i % 40 == 0 {
            "pub fn target_needle_alpha(x: usize) -> usize { x.saturating_add(1) }"
        } else {
            "pub fn helper_work_unit(x: usize) -> usize { x.wrapping_mul(3) }"
        };
        let mut body = String::with_capacity(3200);
        body.push_str("use std::collections::HashMap;\n\n");
        body.push_str(needle);
        body.push('\n');
        for k in 0..24 {
            body.push_str(&format!(
                "pub fn compute_item_{i}_{k}(input: i64) -> i64 {{\n    let step = input + {k};\n    let scaled = step * 2;\n    scaled - 1\n}}\n\n"
            ));
        }
        fs::write(root.join(&rel), body)?;
        if outline_paths.len() < 40 {
            outline_paths.push(rel);
        }
    }
    for i in 0..180 {
        let dir = root.join(format!("web/pkg_{}/src", i / 30));
        fs::create_dir_all(&dir)?;
        if i % 30 == 0 {
            let pkg_root = root.join(format!("web/pkg_{}", i / 30));
            fs::write(
                pkg_root.join("tsconfig.json"),
                r#"{"compilerOptions":{"strict":true}}"#,
            )?;
            fs::write(
                pkg_root.join("package.json"),
                r#"{"name":"pkg","devDependencies":{"eslint":"^9.0.0","vitest":"^2.0.0"},"scripts":{"lint":"eslint src"}}"#,
            )?;
            fs::write(pkg_root.join("eslint.config.mjs"), "export default [];\n")?;
        }
        let rel = format!("web/pkg_{}/src/comp_{i}.ts", i / 30);
        let extra = if i % 45 == 0 {
            "export function regex_beta_token_42(v: number): number { return v + 42; }\n"
        } else {
            ""
        };
        let mut body = String::with_capacity(2048);
        body.push_str(extra);
        for k in 0..16 {
            body.push_str(&format!(
                "export function renderWidget_{i}_{k}(label: string): string {{ return label.trim(); }}\n"
            ));
        }
        fs::write(root.join(&rel), body)?;
    }
    fs::write(root.join("go.mod"), "module example.com/bench\n\ngo 1.22\n")?;
    for i in 0..90 {
        let dir = root.join(format!("go_svc/pkg_{}", i / 15));
        fs::create_dir_all(&dir)?;
        let rel = format!("go_svc/pkg_{}/handler_{i}.go", i / 15);
        let body = format!(
            "package pkg_{p}\n\ntype Service{i} struct {{ Count int }}\n\nfunc (s *Service{i}) Handle{i}(v int) int {{\n\treturn v + s.Count\n}}\n\nfunc Run{i}(v int) int {{\n\ts := &Service{i}{{Count: {i}}}\n\treturn s.Handle{i}(v)\n}}\n",
            p = i / 15
        );
        fs::write(root.join(&rel), body)?;
    }
    fs::write(root.join("pyproject.toml"), "[project]\nname = \"bench\"\n")?;
    for i in 0..90 {
        let dir = root.join(format!("py_pkg/sub_{}", i / 15));
        fs::create_dir_all(&dir)?;
        fs::write(dir.join("__init__.py"), "")?;
        let rel = format!("py_pkg/sub_{}/mod_{i}.py", i / 15);
        let body = format!(
            "class Worker{i}:\n    def process(self, x: int) -> int:\n        return x + {i}\n\ndef entry_{i}(v: int) -> int:\n    w = Worker{i}()\n    return w.process(v)\n"
        );
        fs::write(root.join(&rel), body)?;
    }
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"synthetic\"\nversion = \"0.1.0\"\n",
    )?;
    Ok(outline_paths)
}

fn build_cochange_repo(root: &Path) -> anyhow::Result<()> {
    let git = |args: &[&str]| -> anyhow::Result<()> {
        let st = Command::new("git")
            .args(args)
            .current_dir(root)
            .env("GIT_AUTHOR_NAME", "Bench")
            .env("GIT_AUTHOR_EMAIL", "bench@example.com")
            .env("GIT_COMMITTER_NAME", "Bench")
            .env("GIT_COMMITTER_EMAIL", "bench@example.com")
            .output()?;
        anyhow::ensure!(st.status.success(), "git {:?} failed", args);
        Ok(())
    };
    git(&["init", "-q"])?;
    fs::create_dir_all(root.join("crates/core/src"))?;
    fs::create_dir_all(root.join("crates/api/src"))?;
    for f in 0..20 {
        fs::write(
            root.join(format!("crates/core/src/f_{f}.rs")),
            format!("pub const V: usize = {f};\n"),
        )?;
    }
    git(&["add", "."])?;
    git(&["commit", "-q", "-m", "init"])?;
    for c in 0..80 {
        if c % 5 == 0 {
            fs::write(
                root.join("crates/core/src/target_a.rs"),
                format!("pub fn a() -> usize {{ {c} }}\n"),
            )?;
            fs::write(
                root.join("crates/core/src/target_b.rs"),
                format!("pub fn b() -> usize {{ {c} }}\n"),
            )?;
            fs::write(
                root.join("crates/api/src/partner.rs"),
                format!("pub fn p() -> usize {{ {c} }}\n"),
            )?;
        } else {
            let idx = c % 20;
            fs::write(
                root.join(format!("crates/core/src/f_{idx}.rs")),
                format!("pub const V: usize = {};\n", c + 100),
            )?;
        }
        git(&["add", "."])?;
        git(&["commit", "-q", "-m", &format!("c{c}")])?;
    }
    Ok(())
}

fn main() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let outline_paths = build_synthetic_repo(dir.path())?;

    // 1. parse_tree x 500
    let sample_rs = fs::read_to_string(dir.path().join(&outline_paths[0]))?;
    let mut pt_samples = Vec::new();
    for r in 0..9 {
        let t0 = Instant::now();
        for _ in 0..200 {
            let tree = parse_tree(GrammarId::Rust, &sample_rs).unwrap();
            std::hint::black_box(tree.root_node().child_count());
        }
        if r >= 2 {
            pt_samples.push(t0.elapsed());
        }
    }
    println!("parse_tree_200_us={:.1}", median_us(pt_samples));

    // 2. Mixed batch search (Lexical + Regex + AST): Cold vs Warm
    let batch_req = ExploreRequest {
        queries: vec![
            ExploreQuery::Lexical {
                pattern: "target_needle_alpha".into(),
                path: None,
                glob: None,
                case_sensitive: Some(true),
                word: None,
                output_mode: None,
                max_results: Some(20),
            },
            ExploreQuery::Regex {
                pattern: r"regex_beta_token_\d+".into(),
                path: None,
                glob: None,
                case_sensitive: Some(true),
                word: None,
                output_mode: None,
                max_results: Some(20),
            },
            ExploreQuery::Ast {
                pattern: "pub fn target_needle_alpha($X: usize) -> usize { $$$BODY }".into(),
                lang: Some("rust".into()),
                path: None,
                glob: None,
                max_results: Some(20),
            },
        ],
        ..Default::default()
    };

    let mut cold_samples = Vec::new();
    for r in 0..7 {
        clear_trigram_caches();
        invalidate_walk_cache_for_root(dir.path());
        let _ = fs::remove_dir_all(dir.path().join(".git/olem"));
        let t0 = Instant::now();
        let resp = execute_explore(dir.path(), &batch_req)?;
        let dt = t0.elapsed();
        assert_eq!(resp.results.len(), 3);
        if r >= 2 {
            cold_samples.push(dt);
        }
    }
    println!("explore_batch_cold_us={:.1}", median_us(cold_samples));

    let mut warm_samples = Vec::new();
    for r in 0..15 {
        let t0 = Instant::now();
        let resp = execute_explore(dir.path(), &batch_req)?;
        let dt = t0.elapsed();
        assert_eq!(resp.results.len(), 3);
        if r >= 3 {
            warm_samples.push(dt);
        }
    }
    println!("explore_batch_warm_us={:.1}", median_us(warm_samples));

    // 3. 40-file outline batch (repeated calls)
    let outline_req = ExploreRequest {
        outline_paths: outline_paths.clone(),
        ..Default::default()
    };
    let mut outline_samples = Vec::new();
    for r in 0..11 {
        let t0 = Instant::now();
        let resp = execute_explore(dir.path(), &outline_req)?;
        let dt = t0.elapsed();
        assert_eq!(resp.results.len(), 1);
        if r >= 2 {
            outline_samples.push(dt);
        }
    }
    println!("outline_40_warm_us={:.1}", median_us(outline_samples));

    // 4. All semantic stamps + Go & Python warm indexing
    let mut stamp_samples = Vec::new();
    for r in 0..9 {
        invalidate_walk_cache_for_root(dir.path());
        let t0 = Instant::now();
        let st = compute_all_semantic_stamps(dir.path());
        let dt = t0.elapsed();
        std::hint::black_box(&st.rust);
        if r >= 2 {
            stamp_samples.push(dt);
        }
    }
    println!("all_semantic_stamps_us={:.1}", median_us(stamp_samples));

    // Prime Rust, Go & Python once, then mutate 1 file each round to test incremental re-index
    fs::create_dir_all(dir.path().join("src"))?;
    fs::write(dir.path().join("src/lib.rs"), "pub fn bench_root() {}\n")?;
    let base_rust = index_rust_worktree(dir.path(), "wt")?;
    let expected_rust_cfg = base_rust.config_hash.clone();
    let mut previous_rust_tree = base_rust.tree_stamp.clone();
    let _ = index_go_worktree(dir.path(), "wt")?;
    let _ = index_python_worktree(dir.path(), "wt")?;
    let mut rust_warm = Vec::new();
    let mut rust_with_stamps = Vec::new();
    let mut go_warm = Vec::new();
    let mut py_warm = Vec::new();
    for r in 0..9 {
        let dirty_rust = "crates/mod_5/src/file_100.rs";
        fs::write(
            dir.path().join(dirty_rust),
            format!("pub fn target_0() -> usize {{ {r} }}\n"),
        )?;
        invalidate_walk_cache_for_root(dir.path());
        let t_with_stamps = Instant::now();
        let (rust_cfg, new_rust_tree) = compute_rust_stamps(dir.path());
        let t_rust = Instant::now();
        let delta = try_index_rust_worktree_delta(
            dir.path(),
            "wt",
            &expected_rust_cfg,
            &previous_rust_tree,
            &new_rust_tree,
        )?
        .ok_or_else(|| anyhow::anyhow!("Rust incremental delta was unavailable"))?;
        let dt_rust = t_rust.elapsed();
        let dt_with_stamps = t_with_stamps.elapsed();
        assert_eq!(rust_cfg, expected_rust_cfg);
        assert_ne!(new_rust_tree, previous_rust_tree);
        assert!(delta.dirty_files.iter().any(|file| file == dirty_rust));
        previous_rust_tree = new_rust_tree;

        fs::write(
            dir.path().join("go_svc/pkg_0/handler_0.go"),
            format!(
                "package pkg_0\n\ntype Service0 struct {{ Count int }}\nfunc (s *Service0) Handle0(v int) int {{ return v + {r} }}\n"
            ),
        )?;
        invalidate_walk_cache_for_root(dir.path());
        let t0 = Instant::now();
        let snap = index_go_worktree(dir.path(), "wt")?;
        let dt_go = t0.elapsed();
        assert!(!snap.exports.is_empty());

        fs::write(
            dir.path().join("py_pkg/sub_0/mod_0.py"),
            format!("def entry_0(v: int) -> int:\n    return v + {r}\n"),
        )?;
        invalidate_walk_cache_for_root(dir.path());
        let t1 = Instant::now();
        let snap_py = index_python_worktree(dir.path(), "wt")?;
        let dt_py = t1.elapsed();
        assert!(!snap_py.exports.is_empty());
        if r >= 2 {
            rust_warm.push(dt_rust);
            rust_with_stamps.push(dt_with_stamps);
            go_warm.push(dt_go);
            py_warm.push(dt_py);
        }
    }
    println!("index_rust_1file_dirty_us={:.1}", median_us(rust_warm));
    println!(
        "index_rust_1file_dirty_with_stamps_us={:.1}",
        median_us(rust_with_stamps)
    );
    println!("index_go_1file_dirty_us={:.1}", median_us(go_warm));
    println!("index_py_1file_dirty_us={:.1}", median_us(py_warm));

    // 5. Impact analysis with multi-project TS/Rust edges + backward slice
    let mut edges = Vec::new();
    for i in 0..40 {
        edges.push(SemanticEdge::new(
            (
                format!("web/pkg_{}/src/comp_{i}.ts", i / 30),
                format!("renderWidget_{i}_0"),
                1,
            ),
            (outline_paths[0].clone(), "compute_item_0_0", 6),
            EdgeKind::Calls,
            EdgeSource::SyntaxInferred,
            "",
        ));
    }
    let snap = SemanticIndexSnapshot {
        parse_issue: None,
        worktree_id: "wt".into(),
        lang: "rust".into(),
        config_hash: "c".into(),
        tree_stamp: "t".into(),
        edges,
        exports: Vec::new(),
    };
    let mut impact_samples = Vec::new();
    for r in 0..9 {
        let t0 = Instant::now();
        let res = analyze_impact(ImpactInput {
            worktree_root: dir.path(),
            snapshots: std::slice::from_ref(&snap),
            symbols: &["compute_item_0_0".to_string()],
            paths: std::slice::from_ref(&outline_paths[0]),
            line: Some(8),
            var: Some("scaled"),
            prev_exports: &[],
        })?;
        let dt = t0.elapsed();
        assert!(res.slice.is_some());
        if r >= 2 {
            impact_samples.push(dt);
        }
    }
    println!("analyze_impact_us={:.1}", median_us(impact_samples));

    // 6. Co-change mining over 80-commit git history
    let cc_dir = tempfile::tempdir()?;
    build_cochange_repo(cc_dir.path())?;
    let targets = vec![
        "crates/core/src/target_a.rs".to_string(),
        "crates/core/src/target_b.rs".to_string(),
    ];
    let cold_start = Instant::now();
    let cold_result = compute_cochanges(cc_dir.path(), &targets)?;
    let cold_us = cold_start.elapsed().as_secs_f64() * 1_000_000.0;
    assert!(!cold_result.is_empty());
    let mut cc_samples = Vec::new();
    for r in 0..9 {
        let t0 = Instant::now();
        let res = compute_cochanges(cc_dir.path(), &targets)?;
        let dt = t0.elapsed();
        assert!(!res.is_empty());
        if r >= 2 {
            cc_samples.push(dt);
        }
    }
    println!(
        "cochange_80_commits_cold_us={cold_us:.1}\ncochange_80_commits_hot_us={:.1}",
        median_us(cc_samples)
    );

    // 7. Mixed batch (lexical + regex + git status) vs sum of solo (search) + solo (git) on 600-file repo
    let _ = Command::new("git")
        .args(["init", "-q"])
        .current_dir(dir.path())
        .output();
    let search_only_req = ExploreRequest {
        queries: vec![batch_req.queries[0].clone(), batch_req.queries[1].clone()],
        ..Default::default()
    };
    let git_only_req = ExploreRequest {
        queries: vec![ExploreQuery::Git {
            args: "status --short".into(),
        }],
        ..Default::default()
    };
    let combined_git_req = ExploreRequest {
        queries: vec![
            batch_req.queries[0].clone(),
            batch_req.queries[1].clone(),
            git_only_req.queries[0].clone(),
        ],
        ..Default::default()
    };
    let mut serial_sum_samples = Vec::new();
    let mut parallel_batch_samples = Vec::new();
    for r in 0..9 {
        clear_trigram_caches();
        invalidate_walk_cache_for_root(dir.path());
        let ts = Instant::now();
        let _ = execute_explore(dir.path(), &search_only_req)?;
        let _ = execute_explore(dir.path(), &git_only_req)?;
        let dt_serial = ts.elapsed();

        clear_trigram_caches();
        invalidate_walk_cache_for_root(dir.path());
        let tp = Instant::now();
        let resp = execute_explore(dir.path(), &combined_git_req)?;
        let dt_par = tp.elapsed();
        assert_eq!(resp.results.len(), 3);
        if r >= 2 {
            serial_sum_samples.push(dt_serial);
            parallel_batch_samples.push(dt_par);
        }
    }
    println!(
        "git_plus_search_serial_sum_us={:.1}\ngit_plus_search_parallel_batch_us={:.1}",
        median_us(serial_sum_samples),
        median_us(parallel_batch_samples)
    );
    Ok(())
}
