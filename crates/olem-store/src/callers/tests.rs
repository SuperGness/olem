use super::*;
use olem_proto::{ExportedSymbolSig, SemanticDeltaUpdate, SemanticEdge, SemanticIndexSnapshot};
use rusqlite::Connection;

#[path = "../../../test-support/semantic.rs"]
mod test_semantic;
use test_semantic::{mk_export, rust_delta, rust_snapshot};

const CORE: &str = "src/core.rs";
const NAME: &str = "Core.run";

fn call(from: &str, target: &str) -> SemanticEdge {
    SemanticEdge::new(
        (from, "caller", 5),
        (target, NAME, 1),
        EdgeKind::Calls,
        EdgeSource::SyntaxInferred,
        "call",
    )
}

fn snapshot(files: &[&str]) -> SemanticIndexSnapshot {
    SemanticIndexSnapshot {
        edges: files.iter().map(|from| call(from, CORE)).collect(),
        ..rust_snapshot("base")
    }
}

async fn read(store: &StoreHandle) -> Result<HashMap<String, SymbolCallers>> {
    let summaries = store
        .stored_file_callers(
            "wt".into(),
            vec![r".\src\core.rs".into(), "other.rs".into()],
        )
        .await?;
    Ok(summaries
        .into_iter()
        .map(|(path, summary)| {
            assert!(summary.updated_at_ms > 0);
            (path, summary.symbols)
        })
        .collect())
}

#[tokio::test]
async fn cold_lookup_merges_languages_without_reading_or_caching_graphs() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let db = dir.path().join("cold.sqlite");
    let store = StoreHandle::open(&db)?;
    let mut index = snapshot(&[r".\src\a.rs", "b.rs", "c.rs", "tests/d.rs", CORE]);
    index.edges.extend([
        SemanticEdge {
            from_line: 20,
            ..call("src/a.rs", CORE)
        },
        SemanticEdge {
            source: EdgeSource::DynamicCandidate,
            ..call("dynamic.rs", CORE)
        },
        SemanticEdge {
            source: EdgeSource::GitCoChange,
            ..call("cochange.rs", CORE)
        },
        SemanticEdge {
            kind: EdgeKind::References,
            ..call("reference.rs", CORE)
        },
        SemanticEdge {
            to_symbol: "Other.run".into(),
            ..call("alias.rs", CORE)
        },
    ]);
    store.save_semantic_index(index).await?;
    store
        .save_semantic_index(SemanticIndexSnapshot {
            lang: "scip".into(),
            ..snapshot(&["b.rs", "c.rs", "extra.rs"])
        })
        .await?;
    store
        .save_semantic_index(SemanticIndexSnapshot {
            worktree_id: "another".into(),
            ..snapshot(&["q.rs", "r.rs", "s.rs"])
        })
        .await?;
    store.shutdown().await;

    let store = StoreHandle::open(&db)?;
    assert!(store.cached_call_graphs("wt").is_empty());
    let result = read(&store).await?;
    assert_eq!(result.len(), 1);
    assert_eq!(result[CORE].len(), 1);
    assert_eq!(
        result[CORE][NAME],
        ["b.rs", "c.rs", "extra.rs", "src/a.rs", "tests/d.rs"]
    );
    assert!(store.cached_call_graphs("wt").is_empty());
    let perf = store.performance_snapshot();
    assert_eq!(perf.reader_queries, 1);
    assert_eq!(perf.writer_jobs, 0);
    assert_eq!(perf.csr_cache_hits + perf.csr_cache_misses, 0);
    assert_eq!(perf.csr_decode_us, 0);
    store.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn delta_updates_both_targets_atomically_and_full_save_clears_stale_rows() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let db = dir.path().join("delta.sqlite");
    let store = StoreHandle::open(&db)?;
    let mut index = snapshot(&["a.rs", "b.rs", "c.rs", "d.rs", "e.rs"]);
    index
        .edges
        .extend([call("x.rs", "other.rs"), call("y.rs", "other.rs")]);
    store.save_semantic_index(index).await?;
    let before = read(&store).await?;
    assert_eq!(before.len(), 1);
    let delta = SemanticDeltaUpdate {
        dirty_files: vec!["a.rs".into()],
        removed_files: vec!["b.rs".into()],
        edges: vec![call("a.rs", "other.rs")],
        ..rust_delta("base", "updated")
    };
    let conn = Connection::open(&db)?;
    conn.execute_batch(
        "CREATE TRIGGER reject_summary BEFORE UPDATE ON semantic_file_callers
         BEGIN SELECT RAISE(ABORT, 'rejected summary'); END;",
    )?;
    assert!(store.apply_semantic_delta(delta.clone()).await.is_err());
    assert_eq!(read(&store).await?, before);
    let header = store
        .semantic_snapshot_headers("wt")
        .await?
        .remove("rust")
        .unwrap();
    assert_eq!(header.1, "base");
    conn.execute_batch("DROP TRIGGER reject_summary;")?;
    assert!(store.apply_semantic_delta(delta).await?.is_some());
    let updated = read(&store).await?;
    assert_eq!(updated[CORE][NAME], ["c.rs", "d.rs", "e.rs"]);
    assert_eq!(updated["other.rs"][NAME], ["a.rs", "x.rs", "y.rs"]);

    let empty_source = SemanticDeltaUpdate {
        dirty_files: vec!["c.rs".into()],
        exports: vec![mk_export("c.rs", "caller", 1)],
        ..rust_delta("updated", "removed")
    };
    assert!(store.apply_semantic_delta(empty_source).await?.is_some());
    assert!(!read(&store).await?.contains_key(CORE));
    store.save_semantic_index(rust_snapshot("reset")).await?;
    assert!(read(&store).await?.is_empty());
    store.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn existing_index_without_summaries_stays_cold_until_saved() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let db = dir.path().join("existing.sqlite");
    let store = StoreHandle::open(&db)?;
    let index = snapshot(&["a.rs", "b.rs", "c.rs"]);
    store.save_semantic_index(index.clone()).await?;
    store.shutdown().await;
    Connection::open(&db)?.execute_batch("DROP TABLE semantic_file_callers;")?;

    let store = StoreHandle::open(&db)?;
    assert!(read(&store).await?.is_empty());
    assert_eq!(store.performance_snapshot().csr_cache_misses, 0);
    store.save_semantic_index(index).await?;
    assert_eq!(read(&store).await?[CORE][NAME].len(), 3);
    store.shutdown().await;
    Ok(())
}
