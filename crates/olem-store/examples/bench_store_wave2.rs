//! Wave 2 before/after microbenchmark suite for `olem-store`.
//! Run: `cargo run --release --locked -p olem-store --example bench_store_wave2`
use olem_proto::{
    EdgeKind, EdgeSource, ExportedSymbolSig, SemanticDeltaUpdate, SemanticEdge,
    SemanticIndexSnapshot,
};
use olem_store::{StoreHandle, query_spill_readonly};
use std::time::{Duration, Instant};

fn median_us(mut samples: Vec<Duration>) -> f64 {
    samples.sort_unstable();
    samples[samples.len() / 2].as_secs_f64() * 1_000_000.0
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("bench.sqlite");
    let store = StoreHandle::open(&db_path)?;

    // 1. KV put + get
    for i in 0..200 {
        store
            .kv_put(format!("key_{i}"), format!("value_payload_{i}"))
            .await?;
    }
    let mut kv_get_samples = Vec::new();
    for r in 0..9 {
        let t0 = Instant::now();
        for i in 0..500 {
            let v = store.kv_get(format!("key_{}", i % 200)).await?;
            assert!(v.is_some());
        }
        if r >= 2 {
            kv_get_samples.push(t0.elapsed());
        }
    }
    println!("kv_get_500_us={:.1}", median_us(kv_get_samples));

    // 2. Telemetry fire-and-forget burst + writer drain barrier
    let mut tel_samples = Vec::new();
    for r in 0..9 {
        let t0 = Instant::now();
        for i in 0..200 {
            store.record_telemetry_nowait(
                "wt-bench",
                "olem_explore",
                1024,
                512,
                256,
                0,
                format!("ev_{i}"),
            );
        }
        // Barrier on writer queue
        store.kv_put("barrier", "1").await?;
        if r >= 2 {
            tel_samples.push(t0.elapsed());
        }
    }
    println!("telemetry_burst_200_us={:.1}", median_us(tel_samples));

    // 3. Spill FTS5 readonly queries
    let mut big_spill = String::new();
    for i in 0..60 {
        big_spill.push_str(&format!(
            "error[E0425]: cannot find value `missing_symbol_{i}` in module `engine::core`\n"
        ));
        for k in 0..16 {
            big_spill.push_str(&format!(
                "  --> crates/engine/src/part_{i}.rs:{k}:5 diagnostic context line payload\n"
            ));
        }
    }
    let spill_meta = store.spill_put("verify", big_spill).await?;
    let mut spill_ro_samples = Vec::new();
    for r in 0..9 {
        let t0 = Instant::now();
        for _ in 0..100 {
            let page = query_spill_readonly(
                &db_path,
                &spill_meta.spill_id,
                Some("missing_symbol_12"),
                0,
                5,
            )?;
            assert!(!page.chunks.is_empty());
        }
        if r >= 2 {
            spill_ro_samples.push(t0.elapsed());
        }
    }
    println!(
        "spill_readonly_fts_100_us={:.1}",
        median_us(spill_ro_samples)
    );

    // 4. AST cache throttled maintain over 600 blobs
    let blobs: Vec<(String, String, Vec<u8>)> = (0..600)
        .map(|i| (format!("hash_{i:06}"), "rust".to_string(), vec![b'x'; 512]))
        .collect();
    store.ast_put_batch(blobs).await?;
    let _ = store.ast_maintain(5_000).await?; // prime maintenance timestamp
    let mut ast_maint_samples = Vec::new();
    for r in 0..9 {
        let t0 = Instant::now();
        for _ in 0..50 {
            let st = store.ast_maintain(5_000).await?;
            assert!(st.total_rows >= 600);
        }
        if r >= 2 {
            ast_maint_samples.push(t0.elapsed());
        }
    }
    println!(
        "ast_maintain_cached_50_us={:.1}",
        median_us(ast_maint_samples)
    );

    // 5. Semantic CSR impact_subgraph + apply_semantic_delta
    let mut edges = Vec::with_capacity(3000);
    let mut exports = Vec::with_capacity(500);
    for i in 0..500 {
        let file = format!("src/mod_{}.rs", i / 5);
        let sym = format!("func_{i}");
        exports.push(ExportedSymbolSig {
            file: file.clone(),
            symbol: sym.clone(),
            kind: "fn".into(),
            signature: format!("pub fn {sym}()"),
            sig_hash: format!("h_{i}"),
            line: (i % 5) * 10 + 1,
        });
        for k in 0..6 {
            let target = (i + k + 1) % 500;
            edges.push(SemanticEdge {
                from_file: file.clone(),
                from_symbol: sym.clone(),
                from_line: (i % 5) * 10 + 2 + k,
                to_file: format!("src/mod_{}.rs", target / 5),
                to_symbol: format!("func_{target}"),
                to_line: 1,
                kind: EdgeKind::Calls,
                source: EdgeSource::SyntaxInferred,
                detail: String::new(),
            });
        }
    }
    store
        .save_semantic_index(SemanticIndexSnapshot {
            worktree_id: "wt-bench".into(),
            lang: "rust".into(),
            config_hash: "cfg1".into(),
            tree_stamp: "tree_0".into(),
            edges,
            exports,
        })
        .await?;

    let mut sub_samples = Vec::new();
    for r in 0..9 {
        let t0 = Instant::now();
        for i in 0..50 {
            let sub = store
                .query_semantic_impact_subgraph(
                    "wt-bench",
                    "rust",
                    vec![format!("func_{}", i * 7)],
                    vec![],
                    vec![],
                )
                .await?;
            assert!(sub.is_some());
        }
        if r >= 2 {
            sub_samples.push(t0.elapsed());
        }
    }
    println!("impact_subgraph_50_us={:.1}", median_us(sub_samples));

    let mut cur_stamp = "tree_0".to_string();
    let mut delta_samples = Vec::new();
    for r in 0..9 {
        let next_stamp = format!("tree_{}", r + 1);
        let t0 = Instant::now();
        let prev = store
            .apply_semantic_delta(SemanticDeltaUpdate {
                worktree_id: "wt-bench".into(),
                lang: "rust".into(),
                config_hash: "cfg1".into(),
                prev_tree_stamp: cur_stamp.clone(),
                tree_stamp: next_stamp.clone(),
                dirty_files: vec!["src/mod_0.rs".into()],
                removed_files: vec![],
                edges: vec![SemanticEdge {
                    from_file: "src/mod_0.rs".into(),
                    from_symbol: "func_0".into(),
                    from_line: 3,
                    to_file: "src/mod_1.rs".into(),
                    to_symbol: "func_5".into(),
                    to_line: 1,
                    kind: EdgeKind::Calls,
                    source: EdgeSource::SyntaxInferred,
                    detail: String::new(),
                }],
                exports: vec![ExportedSymbolSig {
                    file: "src/mod_0.rs".into(),
                    symbol: "func_0".into(),
                    kind: "fn".into(),
                    signature: "pub fn func_0()".into(),
                    sig_hash: "h_0".into(),
                    line: 1,
                }],
            })
            .await?;
        let dt = t0.elapsed();
        assert!(prev.is_some());
        cur_stamp = next_stamp;
        if r >= 2 {
            delta_samples.push(dt);
        }
    }
    println!("apply_semantic_delta_us={:.1}", median_us(delta_samples));

    store.shutdown().await;
    Ok(())
}
