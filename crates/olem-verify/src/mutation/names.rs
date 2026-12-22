//! Per-source Bloom filters for narrowing a caller search. A hit is never
//! evidence of a call. It only decides which files merit syntax analysis.
mod large;

use anyhow::{Context, Result};
use rayon::prelude::*;
use std::collections::{HashMap, HashSet};
use std::io::{self, Read, Write};
use std::path::Path;

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct NameFilter {
    bits: Box<[u64]>,
    pub(super) call_syntax: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    large: Option<Box<large::Summary>>,
}

pub(super) const MAX_SOURCE_BYTES: u64 = 2 * 1024 * 1024;
pub(super) const MAX_FRAGMENT_BYTES: u64 = 256 * 1024;
pub(super) type Source = (String, Option<Vec<(usize, usize)>>);

// A changed condition can open a block without including its closing brace.
// This only completes the parser input. The original source owns all edits.
pub(super) fn missing_braces(bytes: &[u8]) -> usize {
    let opens = memchr::memchr_iter(b'{', bytes).count();
    let closes = memchr::memchr_iter(b'}', bytes).count();
    opens.saturating_sub(closes)
}

// A stable rolling identifier hash so tokens split across read buffers match
// the same lookup in a subsequent process. Case folding also covers PHP calls.
const OFFSET: u32 = 0x811c_9dc5;

#[inline]
const fn extend(hash: u32, byte: u8) -> u32 {
    (hash ^ byte.to_ascii_lowercase() as u32).wrapping_mul(0x0100_0193)
}

pub(super) const fn key(name: &str) -> u32 {
    let mut hash = OFFSET;
    let mut i = 0;
    while i < name.len() {
        hash = extend(hash, name.as_bytes()[i]);
        i += 1;
    }
    hash
}

// The streaming scanner compares these keys for every identifier.
const USE: u32 = key("use");
const PUB: u32 = key("pub");
const EXPORT: u32 = key("export");

impl NameFilter {
    pub(crate) fn is_empty(&self) -> bool {
        self.bits.is_empty()
    }

    fn positions(&self, hash: u32) -> [usize; 3] {
        let mask = self.bits.len() * 64 - 1;
        let start = hash as usize;
        let step = (hash >> 16) as usize | 1;
        [
            start & mask,
            start.wrapping_add(step) & mask,
            start.wrapping_add(2 * step) & mask,
        ]
    }

    pub(super) fn may_contain(&self, key: u32) -> bool {
        self.is_empty()
            || self
                .positions(key)
                .into_iter()
                .all(|bit| self.bits[bit / 64] & (1 << (bit % 64)) != 0)
    }

    fn insert(&mut self, hash: u32) {
        for bit in self.positions(hash) {
            self.bits[bit / 64] |= 1 << (bit % 64);
        }
    }

    pub(super) fn may_call(&self, hash: u32) -> bool {
        self.may_contain(extend(hash, b'('))
    }

    pub(crate) fn read(mut file: impl Read, len: u64) -> io::Result<(String, Self)> {
        let mut writer = FilterWriter::new(len);
        let bytes = if len > MAX_SOURCE_BYTES {
            large::index(file, &mut writer)?
        } else {
            io::copy(&mut file, &mut writer)?
        };
        olem_proto::record_disk_read(bytes);
        writer.end_token();
        Ok((writer.hash.finalize().to_hex().to_string(), writer.filter))
    }

    pub(super) fn uses_fragments(&self) -> bool {
        self.large
            .as_ref()
            .is_some_and(|summary| summary.uses_fragments())
    }

    pub(super) fn large_read_size(&self, path: &str, target: bool) -> Option<u64> {
        self.large.as_ref()?.read_size(Path::new(path), target)
    }

    pub(super) fn read_large(
        &self,
        path: &Path,
        available: &mut u64,
        changed: Option<&[(usize, usize)]>,
    ) -> io::Result<Option<Source>> {
        let Some(summary) = &self.large else {
            return Ok(None);
        };
        summary.read(path, available, changed)
    }
}

struct FilterWriter {
    hash: blake3::Hasher,
    filter: NameFilter,
    token: u32,
    previous: u32,
    in_token: bool,
}

impl FilterWriter {
    fn new(len: u64) -> Self {
        // 32 bytes for small files, capped at 4 KiB for large generated sources.
        let words = len.div_ceil(96).clamp(4, 512).next_power_of_two() as usize;
        Self {
            hash: blake3::Hasher::new(),
            filter: NameFilter {
                bits: vec![0; words].into_boxed_slice(),
                call_syntax: false,
                large: None,
            },
            token: OFFSET,
            previous: 0,
            in_token: false,
        }
    }

    fn end_token(&mut self) {
        if self.in_token {
            self.filter.insert(self.token);
            if self.token == USE && self.previous == PUB {
                self.filter.insert(key("pub use"));
            }
            self.previous = self.token;
            self.token = OFFSET;
            self.in_token = false;
        }
    }
}

impl Write for FilterWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.hash.update(bytes);
        // Priority hints only. Aliases, generics and whitespace can separate a
        // call from its original name, so a missing hint never excludes a file.
        if !self.filter.call_syntax && bytes.contains(&b'(') {
            self.filter.call_syntax = bytes.split(|&b| b == b'\n').any(|line| {
                let code = line.trim_ascii_start();
                !code.starts_with(b"#") && !code.starts_with(b"//") && code.contains(&b'(')
            });
        }
        if bytes.contains(&b'[') {
            self.filter.insert(key("["));
        }
        for &byte in bytes {
            if byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$' | 128..) {
                self.token = extend(self.token, byte);
                self.in_token = true;
            } else {
                if byte == b'(' && self.in_token {
                    self.filter.insert(extend(self.token, b'('));
                }
                self.end_token();
                // Re-export hints survive whitespace and split input buffers.
                if matches!(byte, b'{' | b'*') && self.previous == EXPORT {
                    self.filter.insert(key("export{"));
                }
            }
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(super) type Filters = HashMap<String, NameFilter>;

// Keep the regular snapshot manifest unchanged. Only a source lookup pays for
// reading or updating these filters. Matching by existing content hash makes
// old entries harmless across renames, different modes and cancelled runs.
pub(super) fn for_sources(
    root: &Path,
    cache: Option<&Path>,
    hashes: &crate::FileHashes,
    families: &HashSet<&str>,
) -> Filters {
    let mut filters = match cache.map(crate::read_manifest::<Filters>).transpose() {
        Ok(saved) => saved.flatten().unwrap_or_default(),
        Err(error) => {
            olem_proto::log_daemon_event("warn", "mutation_name_cache_read", &format!("{error:#}"));
            Filters::new()
        }
    };
    let mut missing = HashMap::new();
    let before = filters.len();
    for (path, file) in hashes {
        if filters.contains_key(&file.hash) {
            continue;
        }
        if !file.names.is_empty() {
            missing.remove(&file.hash);
            filters.insert(file.hash.clone(), file.names.clone());
        } else if families.contains(olem_graph::candidate_call_family(path).as_str())
            && super::is_automatic_source(path)
        {
            missing
                .entry(&file.hash)
                .or_insert((path, file.identity.len));
        }
    }
    // Reused snapshots from earlier releases or Lite may not have filters yet.
    // Backfill each distinct body once, without re-copying the snapshot.
    let io = olem_proto::current_disk_io_bucket();
    let recovered: Vec<_> = missing
        .into_par_iter()
        .filter_map(|(expected, (path, len))| {
            let _guard = olem_proto::attach_disk_io_bucket(io.clone());
            let read = || -> Result<_> {
                let (file, _) = olem_proto::encoding::open_regular_file(&root.join(path))?;
                let (digest, filter) = NameFilter::read(file.take(len.saturating_add(1)), len)?;
                Ok((digest == *expected).then_some((digest, filter)))
            };
            match read().with_context(|| format!("reading reused caller source {path:?}")) {
                Ok(found) => found,
                Err(error) => {
                    olem_proto::log_daemon_event(
                        "warn",
                        "mutation_name_cache_fill",
                        &format!("{error:#}"),
                    );
                    None
                }
            }
        })
        .collect();
    filters.extend(recovered);
    if let Some(path) = cache
        && (filters.len() != before || filters.len() > hashes.len())
    {
        let live: HashSet<_> = hashes.values().map(|file| file.hash.as_str()).collect();
        filters.retain(|hash, _| live.contains(hash.as_str()));
        if let Err(error) = olem_proto::write_json_atomic(path, &filters) {
            olem_proto::log_daemon_event(
                "warn",
                "mutation_name_cache_write",
                &format!("{path:?}: {error:#}"),
            );
        }
    }
    filters
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers_survive_buffer_boundaries_manifest_roundtrip_and_eof() {
        let source = "from calc import compute_total as due\nprint(due(订单))\n$last".as_bytes();
        let mut writer = FilterWriter::new(source.len() as u64);
        for part in source.chunks(2) {
            writer.write_all(part).unwrap();
        }
        writer.end_token();
        let json = serde_json::to_string(&writer.filter).unwrap();
        assert!(!json.contains("large"));
        let filter: NameFilter = serde_json::from_str(&json).unwrap();
        assert_eq!(writer.hash.finalize(), blake3::hash(source));
        for name in ["compute_total", "Due", "订单", "$last"] {
            assert!(filter.may_contain(key(name)), "{name}");
        }
        assert!(!filter.may_contain(key("unrelated")));
        assert!(filter.call_syntax && filter.may_call(key("due")));
        assert!(!filter.may_call(key("compute_total")));
    }
}
