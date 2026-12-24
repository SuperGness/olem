use super::SnapshotFile;
use crate::{ExploreQuery, Lock};
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock};

const MAX_TREES: usize = 64;
const MAX_TREE_BYTES: usize = 16 * 1024 * 1024;

/// Git accepts a union of literal paths. A single repository-wide query makes
/// the union cover the entire commit. Invalid paths are reported per query.
pub fn request_paths<'a>(
    queries: &[ExploreQuery],
    attachments: impl Iterator<Item = &'a str>,
) -> Vec<String> {
    let mut paths = Vec::new();
    for query in queries {
        let path = match query {
            ExploreQuery::Lexical { path, .. }
            | ExploreQuery::Regex { path, .. }
            | ExploreQuery::Ast { path, .. }
            | ExploreQuery::Files { path, .. } => path,
            ExploreQuery::Outline { .. }
            | ExploreQuery::Git { .. }
            | ExploreQuery::Svn { .. }
            | ExploreQuery::Spill { .. } => continue,
        };
        let Some(path) = path else { return Vec::new() };
        if let Ok(path) = super::normalize_path(path) {
            paths.push(path);
        }
    }
    paths.extend(attachments.filter_map(|p| super::normalize_path(p).ok()));
    paths
}

/// The same union has the same cache key regardless of query order. Avoid
/// copying a large directory repeatedly when its children were also requested.
pub(super) fn compact_paths(paths: &[String]) -> anyhow::Result<Vec<String>> {
    let paths = paths
        .iter()
        .map(|p| super::normalize_path(p))
        .collect::<anyhow::Result<std::collections::BTreeSet<_>>>()?;
    if paths.contains("") {
        return Ok(Vec::new());
    }
    Ok(paths
        .iter()
        .filter(|p| !p.match_indices('/').any(|(i, _)| paths.contains(&p[..i])))
        .cloned()
        .collect())
}

/// A file name and its children are mutually exclusive in a Git tree. Sorted
/// entries let narrow searches use an existing full manifest without walking it.
pub(super) fn under<'a>(files: &'a [SnapshotFile], path: &str) -> &'a [SnapshotFile] {
    if path.is_empty() {
        return files;
    }
    if let Ok(i) = files.binary_search_by(|entry| entry.path.as_str().cmp(path)) {
        return &files[i..=i];
    }
    let prefix = format!("{path}/");
    let start = files.partition_point(|entry| entry.path < prefix);
    let len = files[start..].partition_point(|entry| entry.path.starts_with(&prefix));
    &files[start..start + len]
}

struct Entry {
    root: PathBuf,
    commit: String,
    paths: Vec<String>,
    files: Arc<[SnapshotFile]>,
    bytes: usize,
}

#[derive(Default)]
struct TreeCache {
    recent: VecDeque<Entry>,
    bytes: usize,
}

impl TreeCache {
    fn get(&mut self, root: &Path, commit: &str, paths: &[String]) -> Option<Arc<[SnapshotFile]>> {
        let index = self
            .recent
            .iter()
            .position(|e| e.root == root && e.commit == commit && e.paths == paths)?;
        let entry = self.recent.remove(index).unwrap();
        let files = Arc::clone(&entry.files);
        self.recent.push_front(entry);
        Some(files)
    }

    fn insert(&mut self, entry: Entry) {
        if entry.bytes > MAX_TREE_BYTES
            || self.get(&entry.root, &entry.commit, &entry.paths).is_some()
        {
            return;
        }
        while self.recent.len() >= MAX_TREES || self.bytes + entry.bytes > MAX_TREE_BYTES {
            self.bytes -= self.recent.pop_back().unwrap().bytes;
        }
        self.bytes += entry.bytes;
        self.recent.push_front(entry);
    }
}

// Only immutable manifests are shared. Always resolve named refs before looking
// here, and never hold this lock while loading or copying a subtree.
static CACHE: LazyLock<Lock<TreeCache>> = LazyLock::new(Default::default);

pub(super) fn load(
    root: &Path,
    commit: &str,
    paths: &[String],
    list: impl FnOnce() -> anyhow::Result<Vec<SnapshotFile>>,
) -> anyhow::Result<Arc<[SnapshotFile]>> {
    let full = {
        let mut cache = CACHE.lock();
        if let Some(files) = cache.get(root, commit, paths) {
            return Ok(files);
        }
        cache.get(root, commit, &[])
    };
    let files: Arc<[SnapshotFile]> = if let Some(full) = full {
        let mut selected = paths
            .iter()
            .flat_map(|path| under(&full, path))
            .cloned()
            .collect::<Vec<_>>();
        selected.sort_unstable_by(|a, b| a.path.cmp(&b.path));
        selected.dedup_by(|a, b| a.path == b.path);
        selected.into()
    } else {
        list()?.into()
    };
    let bytes = std::mem::size_of::<Entry>()
        + root.as_os_str().len()
        + commit.len()
        + std::mem::size_of_val(paths)
        + paths.iter().map(String::len).sum::<usize>()
        + std::mem::size_of_val(files.as_ref())
        + files
            .iter()
            .map(|f| f.path.capacity() + f.oid.capacity())
            .sum::<usize>();
    CACHE.lock().insert(Entry {
        root: root.to_owned(),
        commit: commit.to_owned(),
        paths: paths.to_vec(),
        files: Arc::clone(&files),
        bytes,
    });
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nested_and_duplicate_scopes_only_select_each_directory_once() {
        let input = [
            "src/lib.rs",
            "src-old",
            "./src",
            "src/util",
            "src",
            "src/config.json",
        ]
        .map(str::to_owned);
        assert_eq!(compact_paths(&input).unwrap(), ["src", "src-old"]);
        assert!(
            compact_paths(&["src".into(), ".".into()])
                .unwrap()
                .is_empty()
        );
        assert!(compact_paths(&["../escape".into()]).is_err());
    }

    #[test]
    fn tree_cache_evicts_by_bytes_and_count_and_keeps_recent_entries() {
        let mut cache = TreeCache::default();
        let root = Path::new("repo");
        let entry = |id: usize, bytes: usize| Entry {
            root: root.into(),
            commit: id.to_string(),
            paths: Vec::new(),
            files: Arc::from([]),
            bytes,
        };
        for n in 0..MAX_TREES {
            cache.insert(entry(n, 1));
        }
        assert!(cache.get(root, "0", &[]).is_some());
        cache.insert(entry(MAX_TREES, 1));
        assert!(cache.get(root, "1", &[]).is_none());
        assert_eq!(cache.recent.len(), MAX_TREES);
        assert!(cache.get(root, "0", &[]).is_some());
        assert!(cache.get(Path::new("other"), "0", &[]).is_none());
        cache.insert(entry(1000, MAX_TREE_BYTES - 1));
        assert_eq!(cache.bytes, MAX_TREE_BYTES);
        assert_eq!(cache.recent.len(), 2);
        assert!(cache.get(root, "0", &[]).is_some());
        cache.insert(entry(1001, MAX_TREE_BYTES + 1));
        assert_eq!(cache.bytes, MAX_TREE_BYTES);
        assert!(cache.get(root, "1001", &[]).is_none());
    }
}
