//! Optional runtime evidence. Never start a profiler or scan for reports.
//! Observations belong to one successful baseline and never enter caller caches.
use super::{HIGH_IMPACT_CALLERS, Origin, Selection, SymbolCallers, Trigger, is_automatic_source};
use crate::rules::safe_relative_path;
use crate::{FileHashes, FrozenSnapshot};
use anyhow::{Context, Result, ensure};
use olem_proto::file_meta::{FileMetaIdentity, file_stamp_from_meta};
use olem_proto::git::{parse_file_uri_or_path, slash_path};
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;

const MAX_REPORTS: usize = 8;
const MAX_REPORT_BYTES: u64 = 1024 * 1024;

#[derive(Debug)]
struct ReportPath {
    path: PathBuf,
    prefix: String,
    before: Option<FileMetaIdentity>,
}

#[derive(Default, Debug)]
pub(super) struct Reports(Vec<ReportPath>);

fn warning(path: &Path, error: anyhow::Error) {
    olem_proto::log_daemon_event(
        "warn",
        "mutation_runtime_calls",
        &format!("{path:?}: {error:#}"),
    );
}

impl Reports {
    pub fn add(&mut self, prefix: &str, file: &str) {
        if self.0.len() == MAX_REPORTS {
            return;
        }
        let relative = match safe_relative_path(file, "verify.mutation.runtime_calls") {
            Ok(path) => path,
            Err(error) => return warning(Path::new(file), error),
        };
        let path = Path::new(prefix).join(relative);
        if !olem_graph::is_sensitive_path(&path) && !self.0.iter().any(|entry| entry.path == path) {
            self.0.push(ReportPath {
                path,
                prefix: prefix.into(),
                before: None,
            });
        }
    }

    pub fn before_baseline(mut self, snapshot: &Path) -> Option<Box<Pending>> {
        self.0.retain_mut(|entry| match entry.stamp(snapshot) {
            Ok(stamp) => {
                entry.before = stamp;
                true
            }
            Err(error) => {
                warning(&entry.path, error);
                false
            }
        });
        (!self.0.is_empty()).then(|| {
            Box::new(Pending {
                reports: self,
                partial: HashMap::new(),
                targets: Vec::new(),
                bytes: MAX_REPORT_BYTES,
            })
        })
    }
}

impl ReportPath {
    fn stamp(&self, root: &Path) -> Result<Option<FileMetaIdentity>> {
        let path = root.join(&self.path);
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        ensure!(
            meta.is_file() && olem_proto::try_normalize_canon_path(&path)? == path,
            "expected a regular report inside the project"
        );
        Ok(Some(file_stamp_from_meta(&path, &meta)))
    }

    fn read(&self, inputs: &Inputs<'_>, remaining: &mut u64) -> Result<Option<Report>> {
        let (root, stamp, fresh) = if let Some(stamp) = self.stamp(inputs.snapshot)? {
            (inputs.snapshot, stamp, Some(stamp) != self.before)
        } else if let Some(stamp) = self.stamp(inputs.workspace)? {
            // Ignored output directories may be absent from the snapshot.
            (inputs.workspace, stamp, false)
        } else {
            return Ok(None);
        };
        if stamp.len > *remaining || stamp.len == 0 {
            return Ok(None);
        }
        let path = root.join(&self.path);
        let (file, meta) = olem_proto::encoding::open_regular_file(&path)?;
        ensure!(
            file_stamp_from_meta(&path, &meta) == stamp,
            "runtime report changed while opening"
        );
        let mut bytes = Vec::with_capacity(stamp.len as usize);
        *remaining -= stamp.len;
        file.take(stamp.len).read_to_end(&mut bytes)?;
        olem_proto::record_disk_read(bytes.len() as u64);
        let report: Report =
            serde_json::from_slice(&bytes).context("invalid runtime call report")?;
        let current = match (&report.input_snapshot_id, &report.plan_id) {
            (Some(id), Some(plan)) => id == inputs.id && plan == inputs.plan,
            (None, None) => fresh,
            _ => false,
        };
        Ok(current.then_some(report))
    }
}

#[derive(Debug)]
pub(super) struct Pending {
    reports: Reports,
    pub targets: Vec<String>,
    pub partial: HashMap<String, SymbolCallers>,
    pub bytes: u64,
}

struct Inputs<'a> {
    workspace: &'a Path,
    snapshot: &'a Path,
    id: &'a str,
    plan: &'a str,
    hashes: &'a FileHashes,
}

impl<'a> Inputs<'a> {
    fn source(&self, prefix: &str, raw: &str) -> Option<&'a str> {
        let path = parse_file_uri_or_path(raw)?;
        let relative = if path.is_absolute() {
            olem_proto::strip_prefix_platform(&path, self.snapshot)
                .or_else(|| olem_proto::strip_prefix_platform(&path, self.workspace))?
        } else {
            Path::new(prefix).join(safe_relative_path(path.to_str()?, "runtime source").ok()?)
        };
        let (file, _) = self.hashes.get_key_value(&slash_path(&relative))?;
        is_automatic_source(file).then_some(file.as_str())
    }
}

#[derive(Deserialize)]
struct Report {
    input_snapshot_id: Option<String>,
    plan_id: Option<String>,
    calls: Option<Vec<Call>>,
    nodes: Option<Vec<ProfileNode>>,
}

#[derive(Deserialize)]
struct Call {
    caller: String,
    callee: String,
    symbol: String,
    line: usize,
}

#[derive(Deserialize)]
struct ProfileNode {
    id: u64,
    #[serde(rename = "callFrame")]
    frame: Frame,
    #[serde(default)]
    children: Vec<u64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Frame {
    url: String,
    function_name: String,
    line_number: i64,
}

impl Report {
    fn visit(&self, mut record: impl FnMut(&str, &str, &str, usize)) -> Result<()> {
        match (&self.calls, &self.nodes) {
            (Some(calls), None) => {
                for call in calls {
                    record(&call.caller, &call.callee, &call.symbol, call.line);
                }
            }
            (None, Some(nodes)) => {
                // The V8 CPU profile is a call tree. Only adjacent frames
                // identify a direct caller. Never bridge a missing frame.
                let mut parents = HashMap::new();
                let mut ids = HashSet::new();
                for node in nodes {
                    ensure!(ids.insert(node.id), "duplicate CPU profile node");
                    for child in &node.children {
                        ensure!(
                            parents.insert(*child, &node.frame).is_none(),
                            "ambiguous CPU profile parent"
                        );
                    }
                }
                for node in nodes {
                    let frame = &node.frame;
                    if let Some(parent) = parents.get(&node.id)
                        && let Ok(line) = usize::try_from(frame.line_number)
                    {
                        record(&parent.url, &frame.url, &frame.function_name, line + 1);
                    }
                }
            }
            _ => anyhow::bail!("expected direct calls or V8 profile nodes"),
        }
        Ok(())
    }
}

impl Pending {
    fn apply(mut self, inputs: Inputs<'_>, reasons: &mut HashMap<String, Trigger>) {
        let mut calls = HashMap::new();
        for entry in &self.reports.0 {
            let result = entry.read(&inputs, &mut self.bytes).and_then(|report| {
                let Some(report) = report else { return Ok(()) };
                report.visit(|from, to, symbol, line| {
                    if symbol.is_empty() || line == 0 {
                        return;
                    }
                    let Some(callee) = inputs.source(&entry.prefix, to) else {
                        return;
                    };
                    if !self.targets.iter().any(|path| path == callee) {
                        return;
                    }
                    let Some(caller) = inputs.source(&entry.prefix, from) else {
                        return;
                    };
                    if caller == callee {
                        return;
                    }
                    let name = symbol.replace('.', "::");
                    let paths = calls
                        .entry((callee, name, line))
                        .or_insert_with(HashSet::new);
                    if paths.len() < HIGH_IMPACT_CALLERS {
                        paths.insert(caller);
                    }
                })
            });
            if let Err(error) = result {
                warning(&entry.path, error);
            }
        }
        for ((file, symbol, line), mut paths) in calls {
            let needs_static = paths.len() < HIGH_IMPACT_CALLERS;
            if needs_static && let Some(known) = self.partial.get(file).and_then(|p| p.get(&symbol))
            {
                paths.extend(known.iter().map(String::as_str));
            }
            if paths.len() >= HIGH_IMPACT_CALLERS {
                reasons
                    .entry(file.into())
                    .or_insert_with(|| Trigger::shared(HashSet::new()))
                    .infer(
                        &inputs.hashes[file].hash,
                        &symbol,
                        Origin::Observed { line, needs_static },
                    );
            }
        }
    }
}

impl Selection {
    pub(crate) async fn with_runtime(
        mut self,
        root: &Path,
        snapshot: &Path,
        frozen: &FrozenSnapshot,
        plan: &str,
    ) -> Result<Option<Self>> {
        let Some(pending) = self.runtime.take() else {
            return Ok(Some(self));
        };
        let workspace = root.to_path_buf();
        let snapshot = snapshot.to_path_buf();
        let hashes = Arc::clone(&frozen.file_hashes);
        let id = frozen.input_snapshot_id.clone();
        let plan = plan.to_owned();
        olem_proto::spawn_blocking_with_disk_io(move || {
            let reasons = self.automatic.as_mut().unwrap();
            pending.apply(
                Inputs {
                    workspace: &workspace,
                    snapshot: &snapshot,
                    id: &id,
                    plan: &plan,
                    hashes: &hashes,
                },
                reasons,
            );
            self.files.retain(|file| reasons.contains_key(file));
            (!self.files.is_empty()).then_some(self)
        })
        .await
        .context("runtime caller analysis panicked")
    }
}
