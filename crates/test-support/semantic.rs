use super::{ExportedSymbolSig, SemanticDeltaUpdate, SemanticIndexSnapshot};

pub fn rust_snapshot(stamp: &str) -> SemanticIndexSnapshot {
    SemanticIndexSnapshot {
        parse_issue: None,
        worktree_id: "wt".into(),
        lang: "rust".into(),
        config_hash: "cfg".into(),
        tree_stamp: stamp.into(),
        edges: vec![],
        exports: vec![],
    }
}

pub fn rust_delta(previous: impl Into<String>, stamp: impl Into<String>) -> SemanticDeltaUpdate {
    SemanticDeltaUpdate {
        worktree_id: "wt".into(),
        lang: "rust".into(),
        config_hash: "cfg".into(),
        prev_tree_stamp: previous.into(),
        tree_stamp: stamp.into(),
        dirty_files: vec![],
        removed_files: vec![],
        edges: vec![],
        exports: vec![],
    }
}

pub fn mk_export(file: &str, sym: &str, line: usize) -> ExportedSymbolSig {
    ExportedSymbolSig {
        file: file.into(),
        symbol: sym.into(),
        kind: "fn".into(),
        signature: format!("pub fn {sym}()"),
        sig_hash: format!("h_{sym}"),
        line,
    }
}
