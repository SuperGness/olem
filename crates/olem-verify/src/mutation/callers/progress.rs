//! Optional progress for searches that cannot fit in a single verification.
//! Use the existing snapshot identity, which covers source, module paths and
//! project configuration. Never reuse a cursor for a different set of targets.
use super::{CallerCache, FileHashes, HIGH_IMPACT_CALLERS, MAX_SOURCE_BYTES, Target, Trigger};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::ops::Range;

#[derive(Default, Serialize, Deserialize)]
struct Proof {
    export: String,
    fragments: bool,
    paths: HashSet<String>,
}

#[derive(Default, Serialize, Deserialize)]
pub(super) struct Batch {
    symbols: HashMap<String, HashSet<String>>,
    pub next: Option<usize>,
    pub next_module: usize,
    pub forwarders: Vec<olem_graph::CandidateForwarder>,
    pub recheck: HashSet<String>,
    calls: HashMap<String, HashMap<String, Proof>>,
    #[serde(skip)]
    pub dirty: bool,
}

impl Batch {
    pub fn persistent(&self) -> bool {
        !self.symbols.is_empty()
    }

    // Use the local definition for counting, but pass a real public name to
    // mutation planning. An export can shadow a different local declaration.
    pub fn record(&mut self, target: &Target<'_>, export: &str, from: &str) {
        let local = target.aliases.get(export).map_or(export, String::as_str);
        if !target
            .symbols
            .contains(local.rsplit(['.', ':']).next().unwrap())
        {
            return;
        }
        let proof = self
            .calls
            .entry(target.path.into())
            .or_default()
            .entry(local.replace('.', "::"))
            .or_insert_with(|| Proof {
                export: export.replace('.', "::"),
                fragments: target.fragments,
                paths: HashSet::new(),
            });
        if proof.paths.len() < HIGH_IMPACT_CALLERS {
            self.dirty |= proof.paths.insert(from.into());
        }
    }

    pub fn covers(&self, targets: &[Target<'_>], path: Option<&str>) -> bool {
        targets.iter().all(|target| {
            let Some(proofs) = self.calls.get(target.path) else {
                return false;
            };
            target.symbols.iter().all(|name| {
                proofs.get(name).is_some_and(|p| {
                    p.paths.len() >= HIGH_IMPACT_CALLERS
                        || path.is_some_and(|s| p.paths.contains(s))
                })
            })
        })
    }

    pub fn copy_partial(&self, partial: &mut HashMap<String, super::SymbolCallers>) {
        for (file, symbols) in &self.calls {
            for (name, proof) in symbols {
                if proof.paths.len() < HIGH_IMPACT_CALLERS {
                    partial
                        .entry(file.clone())
                        .or_default()
                        .insert(name.clone(), proof.paths.clone());
                }
            }
        }
    }

    pub fn apply(&self, reasons: &mut HashMap<String, Trigger>, hashes: &FileHashes) {
        for (file, symbols) in &self.calls {
            for (name, proof) in symbols
                .iter()
                .filter(|(_, p)| p.paths.len() >= HIGH_IMPACT_CALLERS)
            {
                let trigger = reasons
                    .entry(file.clone())
                    .or_insert_with(|| Trigger::shared(HashSet::new()));
                if proof.fragments {
                    trigger.infer(
                        &hashes[file].hash,
                        name,
                        super::super::Origin::Fragment {
                            export: proof.export.clone(),
                        },
                    );
                } else if let Trigger::HighImpact(impact) = trigger {
                    impact.exports.insert(proof.export.clone());
                }
            }
        }
    }
}

#[derive(Serialize, Deserialize)]
struct History {
    snapshot: String,
    targets: Vec<String>,
    next_target: usize,
    batches: HashMap<String, Batch>,
}

pub(super) struct Progress<'a> {
    cache: Option<&'a CallerCache>,
    targets: &'a [String],
    history: Option<History>,
    moved: bool,
}

impl<'a> Progress<'a> {
    pub fn new(cache: Option<&'a CallerCache>, targets: &'a [String]) -> Self {
        Self {
            cache,
            targets,
            history: None,
            moved: false,
        }
    }

    fn load(&mut self) -> Option<&mut History> {
        let cache = self.cache?;
        Some(self.history.get_or_insert_with(|| {
            let path = cache.dir.join(".caller-progress.json");
            match crate::read_manifest::<History>(&path) {
                Ok(Some(h)) if h.snapshot == cache.snapshot && h.targets == self.targets => {
                    return h;
                }
                Err(error) => olem_proto::log_daemon_event(
                    "warn",
                    "mutation_progress_read",
                    &format!("{error:#}"),
                ),
                _ => {}
            }
            History {
                snapshot: cache.snapshot.clone(),
                targets: self.targets.to_vec(),
                next_target: 0,
                batches: HashMap::new(),
            }
        }))
    }

    pub fn target_range(
        &mut self,
        hashes: &FileHashes,
        filters: Option<&super::names::Filters>,
    ) -> Range<usize> {
        let paths = self.targets;
        let all = 0..paths.len();
        let cost = |path: &String| {
            let file = &hashes[path];
            if file.identity.len <= MAX_SOURCE_BYTES {
                file.identity.len
            } else {
                filters
                    .and_then(|f| f.get(&file.hash))
                    .and_then(|f| f.large_read_size(path, true))
                    .unwrap_or(0)
            }
        };
        if paths.len() < 2 || paths.iter().map(cost).sum::<u64>() < MAX_SOURCE_BYTES {
            return all;
        }
        // If definitions alone exceed the budget, leave room for their callers
        // and start the next verification at the first deferred definition.
        self.moved = true;
        let Some(history) = self.load() else {
            return all;
        };
        let start = history.next_target % paths.len();
        let mut end = start + 1;
        let mut size = cost(&paths[start]);
        while end < paths.len() {
            size += cost(&paths[end]);
            if size > MAX_SOURCE_BYTES / 2 {
                break;
            }
            end += 1;
        }
        history.next_target = end % paths.len();
        start..end
    }

    pub fn resume(&mut self) {
        self.load();
    }

    pub fn batch(&mut self, targets: &[Target<'_>]) -> Option<&mut Batch> {
        let history = self.history.as_mut()?;
        let batch = history.batches.entry(targets[0].path.into()).or_default();
        // Git's base can change even if the files themselves stay identical.
        if batch.symbols.len() != targets.len()
            || targets
                .iter()
                .any(|t| batch.symbols.get(t.path) != Some(&t.symbols))
        {
            *batch = Batch {
                symbols: targets
                    .iter()
                    .map(|t| (t.path.into(), t.symbols.clone()))
                    .collect(),
                dirty: true,
                ..Default::default()
            };
        }
        Some(batch)
    }

    pub fn finish(self, reasons: &mut HashMap<String, Trigger>, hashes: &FileHashes) {
        if let (Some(cache), Some(history)) = (self.cache, self.history) {
            for batch in history.batches.values() {
                batch.apply(reasons, hashes);
            }
            if !self.moved && !history.batches.values().any(|b| b.dirty) {
                return;
            }
            let path = cache.dir.join(".caller-progress.json");
            if let Err(error) = olem_proto::write_json_atomic(&path, &history) {
                olem_proto::log_daemon_event(
                    "warn",
                    "mutation_progress_write",
                    &format!("{path:?}: {error:#}"),
                );
            }
        }
    }
}
