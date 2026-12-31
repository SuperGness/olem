//! Inspect structured tool requests, never command output or free-form messages.
use super::{JsonlHost, MetricProvenance, parse_iso8601_utc_secs};
use olem_cli::statistics::sessions::{CallIds, PiEvent, Source};
use olem_cli::statistics::{decode_arguments, mcp_root_for_tool, olem_call};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::PathBuf;

const WINDOW_DAYS: i64 = 7;
const WINDOW_SECS: i64 = WINDOW_DAYS * 86_400;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct Discovery {
    #[serde(skip)]
    worktree_id: String,
    #[serde(skip)]
    roots: BTreeMap<PathBuf, usize>,
    #[serde(skip)]
    pub(super) by_project: Vec<BTreeMap<String, Coverage>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    worktree_root: Option<PathBuf>,
    since_unix_secs: i64,
    until_unix_secs: i64,
    provenance: MetricProvenance,
    pub(super) hosts: BTreeMap<String, Coverage>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(super) struct Coverage {
    session_files: usize,
    cached_session_files: usize,
    direct_olem_calls: usize,
    #[serde(default)]
    tool_calls: BTreeMap<String, usize>,
    native_candidates: BTreeMap<String, usize>,
    possible_hook_rewrites: BTreeMap<String, usize>,
    missing_timestamp: usize,
    missing_workspace: usize,
    #[serde(default, skip_serializing_if = "is_zero")]
    unmatched_workspace: usize,
    direct_use_ratio: Option<f64>,
}

fn is_zero(value: &usize) -> bool {
    *value == 0
}

impl Coverage {
    fn record(&mut self, call: &Call) {
        self.session_files = 1;
        match call {
            Call::Mcp(tool) => self.record_tool(tool),
            Call::Cli(tool, _) => self.record_tool(tool),
            Call::Native(label) => *self.native_candidates.entry((*label).into()).or_default() += 1,
            Call::PossibleHookRewrite(label) => {
                *self
                    .possible_hook_rewrites
                    .entry((*label).into())
                    .or_default() += 1
            }
        }
    }

    fn record_tool(&mut self, tool: &str) {
        self.direct_olem_calls += 1;
        *self.tool_calls.entry(tool.to_owned()).or_default() += 1;
    }

    fn merge(&mut self, file: Coverage, cached: bool) {
        self.session_files += file.session_files;
        if cached {
            self.cached_session_files += file.session_files;
        }
        self.direct_olem_calls += file.direct_olem_calls;
        self.missing_timestamp += file.missing_timestamp;
        self.missing_workspace += file.missing_workspace;
        self.unmatched_workspace += file.unmatched_workspace;
        for (total, counts) in [
            (&mut self.tool_calls, file.tool_calls),
            (&mut self.native_candidates, file.native_candidates),
            (
                &mut self.possible_hook_rewrites,
                file.possible_hook_rewrites,
            ),
        ] {
            for (category, count) in counts {
                *total.entry(category).or_default() += count;
            }
        }
    }

    pub(super) fn calls(&self) -> usize {
        self.direct_olem_calls
    }
}

pub(super) fn tools(
    hosts: &BTreeMap<String, Coverage>,
    local: Option<&super::LocalOlemGain>,
) -> anyhow::Result<Vec<olem_cli::statistics::ToolUsage>> {
    let counts = hosts.iter().flat_map(|(host, data)| {
        data.tool_calls
            .iter()
            .map(move |(tool, &n)| (host.as_str(), tool.as_str(), n))
    });
    let complete = hosts.values().any(|h| h.session_files > 0)
        && hosts
            .values()
            .all(|h| h.missing_timestamp == 0 && h.missing_workspace == 0);
    olem_cli::statistics::tool_usage(
        counts,
        hosts.values().map(Coverage::calls).sum(),
        complete,
        local,
    )
}

/// Only aggregate counts go into the existing per-file watermark.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct CachedCoverage {
    worktree_id: String,
    scanned_at: i64,
    expires_at: i64,
    counts: Coverage,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    projects: BTreeMap<usize, Coverage>,
}

impl Discovery {
    pub(super) fn new(repo: &olem_proto::RepoIdentity, now: i64) -> Self {
        Self::for_scope(std::slice::from_ref(repo), now, false)
    }

    pub(super) fn project(
        repo: &olem_proto::RepoIdentity,
        known: &[olem_proto::RepoIdentity],
        now: i64,
    ) -> Self {
        let mut roots = vec![repo.clone()];
        roots.extend(
            known
                .iter()
                .filter(|r| {
                    r.worktree_id != repo.worktree_id
                        && r.worktree_root.starts_with(&repo.worktree_root)
                })
                .cloned(),
        );
        Self::for_scope(&roots, now, false)
    }

    pub(super) fn global(repos: &[olem_proto::RepoIdentity], now: i64) -> Self {
        Self::for_scope(repos, now, true)
    }

    fn for_scope(repos: &[olem_proto::RepoIdentity], now: i64, global: bool) -> Self {
        // The same file can cover several projects. Only reuse its per-project counts
        // while the ordered list of worktrees is unchanged, including nested roots.
        let worktree_id = if global || repos.len() > 1 {
            let ids: String = repos.iter().map(|repo| repo.worktree_id.as_str()).collect();
            let scope = if global { "global" } else { "project" };
            format!("{scope}-{}", olem_store::blake3_hex(ids.as_bytes()))
        } else {
            repos[0].worktree_id.clone()
        };
        Self {
            worktree_id,
            roots: repos
                .iter()
                .enumerate()
                .map(|(i, r)| (r.worktree_root.clone(), i))
                .collect(),
            by_project: if global {
                vec![BTreeMap::new(); repos.len()]
            } else {
                Vec::new()
            },
            worktree_root: (!global).then(|| repos[0].worktree_root.clone()),
            since_unix_secs: now - WINDOW_SECS,
            until_unix_secs: now,
            provenance: MetricProvenance::Estimated,
            hosts: BTreeMap::new(),
        }
    }

    pub(super) fn session(&mut self, host: Source, modified_ns: u64) -> Option<Session<'_>> {
        let coverage = self.hosts.entry(host.name().into()).or_default();
        if modified_ns != 0 && ((modified_ns / 1_000_000_000) as i64) < self.since_unix_secs {
            return None;
        }
        Some(Session {
            host,
            roots: &self.roots,
            global: self.worktree_root.is_none(),
            by_project: &mut self.by_project,
            projects: BTreeMap::new(),
            cached: false,
            worktree_id: &self.worktree_id,
            window: self.since_unix_secs..=self.until_unix_secs,
            expires_at: self.until_unix_secs + WINDOW_SECS + 1,
            totals: coverage,
            coverage: Coverage::default(),
            cwd: None,
            last_dir: None,
            ids: CallIds::default(),
            pi_turn: Vec::new(),
        })
    }

    pub(super) fn finish(&mut self) {
        for host in self
            .hosts
            .values_mut()
            .chain(self.by_project.iter_mut().flat_map(|p| p.values_mut()))
        {
            let known = host.direct_olem_calls + host.native_candidates.values().sum::<usize>();
            if known > 0 {
                host.direct_use_ratio = Some(host.direct_olem_calls as f64 / known as f64);
            }
        }
    }

    pub(super) fn render(&self, out: &mut String) {
        let _ = writeln!(
            out,
            "\n[Discovery | last {WINDOW_DAYS} days | provenance=estimated] {}",
            self.worktree_root.as_deref().map_or_else(
                || "all known projects".to_owned(),
                |p| p.display().to_string()
            )
        );
        out.push_str("  Direct share = explicit Olem requests / (explicit Olem + native candidates). Possible hook rewrites are excluded.\n");
        if self.hosts.is_empty() {
            out.push_str("  No supported session logs found.\n");
        }
        for (host, data) in &self.hosts {
            let share = data
                .direct_use_ratio
                .map_or_else(|| "n/a".to_owned(), |v| format!("{:.1}%", v * 100.0));
            let _ = writeln!(
                out,
                "  {host}: matched session files={} cached={} direct={} share={share}",
                data.session_files, data.cached_session_files, data.direct_olem_calls
            );
            for (label, counts) in [
                ("native candidates", &data.native_candidates),
                ("possible hook rewrites", &data.possible_hook_rewrites),
            ] {
                let mut ranked: Vec<_> = counts.iter().collect();
                ranked.sort_by_key(|(_, n)| std::cmp::Reverse(**n));
                for (category, count) in ranked {
                    let _ = writeln!(out, "    {label}: {category} x{count}");
                }
            }
            if data.unmatched_workspace > 0 {
                let _ = writeln!(
                    out,
                    "    outside known projects: {}",
                    data.unmatched_workspace
                );
            }
            if data.missing_workspace + data.missing_timestamp > 0 {
                let _ = writeln!(
                    out,
                    "    skipped: {} without workspace, {} without timestamp",
                    data.missing_workspace, data.missing_timestamp
                );
            }
        }
    }
}

pub(super) struct Session<'a> {
    host: Source,
    roots: &'a BTreeMap<PathBuf, usize>,
    global: bool,
    by_project: &'a mut [BTreeMap<String, Coverage>],
    projects: BTreeMap<usize, Coverage>,
    cached: bool,
    worktree_id: &'a str,
    window: std::ops::RangeInclusive<i64>,
    expires_at: i64,
    totals: &'a mut Coverage,
    coverage: Coverage,
    cwd: Option<PathBuf>,
    last_dir: Option<(PathBuf, Option<usize>)>,
    ids: CallIds<i64>,
    pi_turn: Vec<Request>,
}

impl Session<'_> {
    fn missing_workspace(&self) -> usize {
        self.coverage.missing_workspace
            + self
                .ids
                .unassigned()
                .filter(|t| self.window.contains(t))
                .count()
    }

    pub(super) fn cache(&mut self) -> Option<CachedCoverage> {
        self.finish_pi_turn();
        let now = *self.window.end();
        (now < self.expires_at).then(|| CachedCoverage {
            worktree_id: self.worktree_id.to_owned(),
            scanned_at: now,
            expires_at: self.expires_at,
            counts: Coverage {
                missing_workspace: self.missing_workspace(),
                ..self.coverage.clone()
            },
            projects: self.projects.clone(),
        })
    }

    pub(super) fn restore(&mut self, cached: Option<CachedCoverage>) -> bool {
        let Some(cached) = cached else { return false };
        // 旧缓存只有直连总数，需要重读有调用的会话才能按工具拆分。
        if (cached.counts.direct_olem_calls > 0 && cached.counts.tool_calls.is_empty())
            || cached.worktree_id != self.worktree_id
            || cached.projects.keys().any(|&i| i >= self.by_project.len())
            || !(cached.scanned_at..cached.expires_at).contains(self.window.end())
        {
            return false;
        }
        self.coverage = cached.counts;
        self.projects = cached.projects;
        self.cached = true;
        true
    }

    /// Publish this file only after the usage scanner has read it successfully.
    pub(super) fn commit(mut self) {
        self.finish_pi_turn();
        self.coverage.missing_workspace = self.missing_workspace();
        self.totals.merge(self.coverage, self.cached);
        for (index, file) in self.projects {
            self.by_project[index]
                .entry(self.host.name().into())
                .or_default()
                .merge(file, self.cached);
        }
    }

    pub(super) fn observe(&mut self, event: &Value) {
        match self.host.pi_event(event) {
            Some(PiEvent::Assistant) => {
                self.finish_pi_turn();
                self.visit_requests(event, |s, request| s.pi_turn.push(request));
            }
            Some(PiEvent::OtherTool(id)) => {
                self.pi_turn.retain(|r| r.id.as_deref() != Some(id));
            }
            None => self.visit_requests(event, Self::record),
        }
    }

    fn finish_pi_turn(&mut self) {
        for request in std::mem::take(&mut self.pi_turn) {
            self.record(request);
        }
    }

    // 只有 Antigravity 需要保留单步请求，以便在回退时丢弃整个步骤。
    pub(super) fn step_requests(&mut self, event: &Value) -> Vec<Request> {
        let mut requests = Vec::new();
        self.visit_requests(event, |_, request| requests.push(request));
        requests
    }

    fn visit_requests(&mut self, event: &Value, mut visit: impl FnMut(&mut Self, Request)) {
        if let Some(dir) = self.host.directory(event) {
            self.cwd = Some(dir.to_owned());
        }
        // Gain historically skips malformed JSON arguments.
        let _ = self.host.requests(event, |id, name, args| {
            let Some((call, dir)) = self.classify_request(name, args) else {
                return;
            };
            let time = self.host.timestamp(event, |value| {
                value
                    .as_str()
                    .and_then(parse_iso8601_utc_secs)
                    .or_else(|| value.as_i64().map(|ms| ms / 1_000))
            });
            let request = Request {
                time,
                id: id.as_str().filter(|s| !s.is_empty()).map(str::to_owned),
                dir,
                call,
            };
            visit(self, request);
        });
    }

    fn classify_request(&mut self, name: &str, args: &Value) -> Option<(Call, PathBuf)> {
        let decoded;
        let (call, args) = if let Some((tool, inner)) = olem_call(name, args) {
            decoded = decode_arguments(inner).ok()?;
            (Call::Mcp(tool), decoded.as_ref())
        } else {
            (classify(self.host, name, args)?, args)
        };
        // Match the MCP router's priority before falling back to the session directory.
        let explicit = if let Call::Mcp(tool) = call {
            mcp_root_for_tool(tool, args)
        } else {
            args["workdir"].as_str().or_else(|| args["cwd"].as_str())
        };
        let mut dir = self.cwd.clone().unwrap_or_default();
        if let Some(path) = explicit {
            dir.push(path);
        }
        // A relative CLI root is resolved from the tool's working directory.
        // An absolute path replaces it, even when the session lacks a cwd.
        if let Call::Cli(_, Some(root)) = &call {
            dir.push(root);
        }
        Some((call, dir))
    }

    pub(super) fn record(&mut self, request: Request) {
        let Request {
            time,
            id,
            dir,
            call,
        } = request;
        if let Some(t) = time {
            if t > *self.window.end() {
                self.expires_at = self.expires_at.min(t);
            } else if t >= *self.window.start() {
                // The lower bound of the rolling window is inclusive.
                self.expires_at = self.expires_at.min(t + WINDOW_SECS + 1);
            }
            // 先按调用 ID 去重，避免窗口外的请求通过完成记录再次计入。
            let Some(start) = self.ids.resolve(id, &dir, t) else {
                return;
            };
            if !self.window.contains(&start) {
                return;
            }
        }
        if !dir.is_absolute() {
            self.coverage.missing_workspace += 1;
            return;
        }
        if self.last_dir.as_ref().is_none_or(|(last, _)| last != &dir) {
            let canon = olem_proto::normalize_canon_path(&dir);
            // Pick only the nearest known root. A nested Git repository blocks
            // attribution to its parent even if the nested project is unknown.
            let closest = canon
                .ancestors()
                .find_map(|p| self.roots.get(p).map(|&i| (p, i)));
            if closest.map_or(dir != canon, |(root, _)| root != canon) {
                // Recheck subdirectories for new nested repositories. Exact roots
                // keep their cache even when the OS canonicalizes the path.
                self.expires_at = *self.window.end();
            }
            let matched = closest.and_then(|(root, i)| {
                let blocked = canon
                    .components()
                    .any(|c| c == std::path::Component::ParentDir)
                    || canon
                        .ancestors()
                        .take_while(|p| *p != root)
                        .any(|p| p.join(".git").exists());
                (!blocked).then_some(i)
            });
            self.last_dir = Some((dir, matched));
        }
        let Some((_, Some(index))) = self.last_dir else {
            if self.global {
                self.coverage.unmatched_workspace += 1;
            }
            return;
        };
        // In a filtered report the first root is selected. Child roots are boundaries only.
        if !self.global && index != 0 {
            return;
        }
        if time.is_none() {
            self.coverage.missing_timestamp += 1;
            if self.global {
                self.projects.entry(index).or_default().missing_timestamp += 1;
            }
            return;
        }
        self.coverage.record(&call);
        if self.global {
            self.projects.entry(index).or_default().record(&call);
        }
    }
}

#[derive(Debug, Clone)]
pub(super) struct Request {
    time: Option<i64>,
    id: Option<String>,
    dir: PathBuf,
    call: Call,
}

#[derive(Debug, Clone)]
enum Call {
    Mcp(&'static str),
    Cli(String, Option<PathBuf>),
    Native(&'static str),
    PossibleHookRewrite(&'static str),
}

fn classify(host: Source, name: &str, args: &Value) -> Option<Call> {
    let cmd = match name {
        "Read" | "read" | "read_file" => return Some(Call::Native("read")),
        "Grep" | "Glob" | "grep" | "glob" | "find" => return Some(Call::Native("search")),
        "exec_command" => args["cmd"].as_str()?,
        "Bash" | "bash" | "shell_command" => args["command"].as_str()?,
        _ => return None,
    };
    let cmd = crate::standalone_bash_command(cmd)?;
    if let Some(check) = crate::supported_check(cmd) {
        // Claude and Pi may log the model's original input before the hook ran.
        return Some(match host {
            Source::Jsonl(JsonlHost::Claude | JsonlHost::Pi) => Call::PossibleHookRewrite(check),
            Source::Jsonl(JsonlHost::Codex) | Source::Antigravity | Source::Dsh => {
                Call::Native(check)
            }
        });
    }
    if let Some((command, root)) = olem_cli::statistics::parse_olem_cli_call(cmd) {
        return Some(Call::Cli(
            format!("olem_{}", command.replace('-', "_")),
            root.map(PathBuf::from),
        ));
    }
    let (program, rest) = if let Some(quote @ ('\'' | '"')) = cmd.chars().next() {
        cmd[1..].split_once(quote)?
    } else {
        cmd.split_once([' ', '\t'])?
    };
    let arg = rest.split_whitespace().next()?;
    let executable = program.rsplit(['/', '\\']).next()?;
    match (executable, arg) {
        ("git", "diff" | "log" | "show" | "status") => Some(Call::Native("git inspection")),
        ("cat" | "head" | "tail", _) if !cmd.contains(".env") => Some(Call::Native("read")),
        (name, _) if name.eq_ignore_ascii_case("Get-Content") => {
            let args = rest.to_ascii_lowercase();
            (!args.contains(".env") && !args.contains("env:")).then_some(Call::Native("read"))
        }
        ("rg" | "rg.exe" | "grep", _) if !cmd.contains(".env") => Some(Call::Native("search")),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::fs;

    const WHEN: &str = "2026-02-01T10:15:00Z";

    #[test]
    fn host_timestamps_respect_offsets_and_reject_invalid_dates() {
        let now = parse_iso8601_utc_secs(WHEN).unwrap();
        for timestamp in ["2026-02-01T18:15:00.123+08:00", "2026-02-01T06:45:00-0330"] {
            assert_eq!(parse_iso8601_utc_secs(timestamp), Some(now));
        }
        for invalid in [
            "2026-02-01T10:15:00+9999999999999900:50",
            "2026-02-01T10:15:00-00:61",
            "2026-02-01T10:15:00bad",
            "2026-02-29T10:15:00Z",
        ] {
            assert_eq!(parse_iso8601_utc_secs(invalid), None, "{invalid}");
        }
    }

    #[test]
    fn cached_discovery_expires_at_the_first_window_change_and_stays_with_its_worktree() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = olem_proto::discover_repo(tmp.path());
        let other = olem_proto::discover_repo(&tmp.path().join("other"));
        let now = parse_iso8601_utc_secs(WHEN).unwrap();
        let cached = |timestamp| {
            let mut report = Discovery::new(&repo, now);
            let mut session = report.session(Source::Jsonl(JsonlHost::Pi), 0).unwrap();
            session.observe(&json!({"type":"session", "cwd":repo.worktree_root}));
            session.observe(&json!({"type":"message","message":{"role":"assistant", "timestamp":timestamp * 1000, "content":[
                {"type":"toolCall", "name":"read", "arguments":{"path":"not-persisted.rs"}}
            ]}}));
            session.cache().unwrap()
        };
        let reuse = |repo, time, cache| {
            Discovery::new(repo, time)
                .session(Source::Jsonl(JsonlHost::Pi), 0)
                .unwrap()
                .restore(Some(cache))
        };
        assert!(reuse(&repo, now + WINDOW_SECS, cached(now)));
        assert!(!reuse(&repo, now + WINDOW_SECS + 1, cached(now)));
        assert!(reuse(&repo, now + 1, cached(now + 2)));
        assert!(!reuse(&repo, now + 2, cached(now + 2)));
        assert!(!reuse(&repo, now - 1, cached(now)));
        assert!(!reuse(&other, now, cached(now)));
        assert!(
            !serde_json::to_string(&cached(now))
                .unwrap()
                .contains("not-persisted")
        );
    }

    #[test]
    fn magpie_counts_only_olems_tools_and_uses_the_nested_workspace() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = olem_proto::discover_repo(tmp.path());
        let mut report = Discovery::new(&repo, parse_iso8601_utc_secs(WHEN).unwrap());
        let mut session = report.session(Source::Jsonl(JsonlHost::Claude), 0).unwrap();
        let event = json!({
            "type":"assistant", "timestamp":WHEN, "cwd":repo.worktree_root,
            "message":{"content":[
                {"type":"tool_use", "name":"olem__olem_explore", "input":{}},
                {"type":"tool_use", "name":"mcp__magpie__olem__olem_impact", "input":{}},
                {"type":"tool_use", "name":"mcp__magpie.olem__olem_verify", "input":{}},
                {"type":"tool_use", "name":"mcp__magpie__call_tool", "input":{
                    "name":"olem__olem_apply", "arguments":{"cwd":repo.worktree_root}}},
                {"type":"tool_use", "name":"mcp__magpie__call_tool", "input":{
                    "name":"olem__olem_apply", "arguments":{"cwd":tmp.path().parent()}}},
                {"type":"tool_use", "name":"mcp__magpie.call_tool", "input":{
                    "name":"olem__olem_apply", "arguments":json!({"cwd":tmp.path().parent()}).to_string()}},
                {"type":"tool_use", "name":"mcp__magpie__other__olem_explore", "input":{}},
                {"type":"tool_use", "name":"mcp__magpie__olem__read", "input":{}},
                {"type":"tool_use", "name":"mcp__magpie__find_tools", "input":{"query":"olem"}}
            ]}
        });
        session.observe(&event);
        session.commit();
        let found = &report.hosts["claude"];
        assert_eq!(found.direct_olem_calls, 4);
        assert!(found.native_candidates.is_empty());
    }

    #[test]
    fn codex_counts_standalone_windows_searches_and_file_reads_after_setup() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = olem_proto::discover_repo(tmp.path());
        let mut report = Discovery::new(&repo, parse_iso8601_utc_secs(WHEN).unwrap());
        let mut session = report.session(Source::Jsonl(JsonlHost::Codex), 0).unwrap();
        session.observe(&json!({"type":"session_meta", "payload":{"cwd":repo.worktree_root}}));
        for (i, cmd) in [
            "npm install",
            "rg --files src",
            r"rg.exe Upload src\pages",
            r"Get-Content -LiteralPath 'src\Upload.tsx' -Raw",
            r"get-content src\Preview.tsx",
            "Get-Content .ENV.local",
            "Get-Content Env:PATH",
            "Get-Content page.tsx | Select-Object -First 10",
            "echo Get-Content page.tsx",
        ]
        .iter()
        .enumerate()
        {
            session.observe(&json!({
                "type":"response_item", "timestamp":WHEN,
                "payload":{"type":"function_call", "name":"exec_command", "call_id":i.to_string(),
                    "arguments":json!({"cmd":cmd}).to_string()}
            }));
        }
        session.commit();
        report.finish();
        let codex = &report.hosts["codex"];
        assert_eq!(codex.native_candidates["search"], 2);
        assert_eq!(codex.native_candidates["read"], 2);
        assert_eq!(codex.native_candidates.len(), 2);
        assert_eq!(codex.direct_use_ratio, Some(0.0));
    }

    #[test]
    fn codex_completions_do_not_move_old_requests_into_the_window() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = olem_proto::discover_repo(tmp.path());
        let now = parse_iso8601_utc_secs(WHEN).unwrap();
        let mut report = Discovery::new(&repo, now);
        let mut session = report.session(Source::Jsonl(JsonlHost::Codex), 0).unwrap();
        session.observe(&json!({"type":"session_meta", "payload":{"cwd":repo.worktree_root}}));
        let before = (now - WINDOW_SECS - 1) * 1000;
        session.observe(
            &json!({"timestamp":before, "type":"response_item", "payload":{
                "type":"function_call", "name":"olem_verify", "call_id":"both", "arguments":"{}"
            }}),
        );
        for (id, started) in [
            ("both", None),
            ("old", Some(before)),
            ("in", Some(before + 1000)),
        ] {
            session.observe(&json!({"timestamp":before + 2000, "type":"event_msg", "payload":{
                "type":"item_completed", "started_at_ms":started, "item":{
                    "type":"McpToolCall", "id":id, "server":"olem", "tool":"olem_verify", "arguments":{}}
            }}));
        }
        session.commit();
        assert_eq!(report.hosts["codex"].direct_olem_calls, 1);
    }

    #[test]
    fn codex_completion_can_supply_a_missing_workspace() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = olem_proto::discover_repo(tmp.path());
        let now = parse_iso8601_utc_secs(WHEN).unwrap();
        let mut report = Discovery::new(&repo, now);
        let mut session = report.session(Source::Jsonl(JsonlHost::Codex), 0).unwrap();
        for id in ["resolved", "unresolved"] {
            session.observe(
                &json!({"timestamp":WHEN, "type":"response_item", "payload":{
                    "type":"function_call", "name":"exec_command", "call_id":id,
                    "arguments":{"cmd":"olem verify"}
                }}),
            );
        }
        session.observe(&json!({"timestamp":WHEN, "type":"event_msg", "payload":{
            "type":"item_completed", "item":{"type":"CommandExecution", "id":"resolved",
            "source":"agent", "command":["sh", "-c", "olem verify"], "cwd":repo.worktree_root}
        }}));
        let cached = session.cache().unwrap();
        session.commit();
        for counts in [&cached.counts, &report.hosts["codex"]] {
            assert_eq!(counts.direct_olem_calls, 1);
            assert_eq!(counts.missing_workspace, 1);
        }
    }

    #[test]
    fn codex_uses_only_model_commands_and_their_own_working_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("project with spaces");
        fs::create_dir(&root).unwrap();
        let repo = olem_proto::discover_repo(&root);
        let mut report = Discovery::new(&repo, parse_iso8601_utc_secs(WHEN).unwrap());
        let mut session = report.session(Source::Jsonl(JsonlHost::Codex), 0).unwrap();
        session.observe(&json!({"type":"session_meta", "payload":{"cwd":tmp.path()}}));
        let path = root
            .to_str()
            .unwrap()
            .replace('\\', "/")
            .replace(' ', "%20");
        let cwd = format!("file:///{}", path.trim_start_matches('/'));
        let command = |id: &str, source: &str, argv: Value| {
            json!({"timestamp":WHEN, "type":"event_msg", "payload":{
                "type":"item_completed", "item":{"type":"CommandExecution", "id":id,
                "command":argv, "cwd":cwd, "source":source, "aggregated_output":"olem apply"}
            }})
        };
        for (id, source, argv) in [
            (
                "cli",
                "unified_exec_startup",
                json!(["/bin/zsh", "-lc", "olem verify"]),
            ),
            ("cmd", "agent", json!(["cmd.exe", "/c", "olem explore"])),
            (
                "search",
                "agent",
                json!(["pwsh.exe", "-NoProfile", "-Command", "rg --files"]),
            ),
            ("read", "agent", json!(["bash", "-c", "cat main.rs"])),
            ("manual", "user_shell", json!(["bash", "-c", "olem apply"])),
            (
                "input",
                "unified_exec_interaction",
                json!(["bash", "-c", "olem apply"]),
            ),
            ("text", "agent", json!(["printf", "-c", "olem apply"])),
            ("pipe", "agent", json!(["sh", "-c", "olem verify | head"])),
        ] {
            session.observe(&command(id, source, argv));
        }
        session.observe(
            &json!({"timestamp":WHEN, "type":"response_item", "payload":{
                "type":"function_call", "name":"exec_command", "call_id":"cli",
                "arguments":{"cmd":"olem verify", "workdir":root}
            }}),
        );
        session.commit();
        let codex = &report.hosts["codex"];
        assert_eq!(codex.direct_olem_calls, 2);
        assert_eq!(codex.native_candidates["search"], 1);
        assert_eq!(codex.native_candidates["read"], 1);
        assert_eq!(codex.native_candidates.len(), 2);
    }

    #[test]
    fn structured_calls_are_scoped_by_time_and_worktree_without_echoing_arguments() {
        let tmp = tempfile::tempdir().unwrap();
        let base = olem_proto::normalize_canon_path(tmp.path());
        let root = base.join("repo");
        let nested = root.join("other");
        fs::create_dir_all(nested.join(".git")).unwrap();
        fs::create_dir(root.join("src")).unwrap();
        let now = parse_iso8601_utc_secs(WHEN).unwrap();
        let mut report = Discovery::new(&olem_proto::discover_repo(&root), now);
        let mut session = report.session(Source::Jsonl(JsonlHost::Codex), 0).unwrap();
        let invoke = |id: &str, name: &str, args: Value, time: &str| {
            json!({
                "type":"response_item", "timestamp":time,
                "payload":{"type":"function_call", "name": name, "call_id":id, "arguments": args.to_string()}
            })
        };
        session.observe(&invoke("unscoped", "olem_explore", json!({}), WHEN));
        session.observe(&json!({"type":"session_meta", "payload":{"cwd":root}}));
        for (i, cmd) in [
            "cargo test -p never_print_me",
            "git status",
            "rg never_print_me",
            "cat main.rs",
            "git push",
            "pytest | head",
            "olem gain",
            "cargo tester",
            "echo olem exec",
            "cat .env",
        ]
        .iter()
        .enumerate()
        {
            session.observe(&invoke(
                &i.to_string(),
                "exec_command",
                json!({"cmd":cmd}),
                WHEN,
            ));
        }
        for _ in 0..2 {
            session.observe(&invoke(
                "mcp1",
                "mcp__olem__olem_explore",
                json!({"cwd":root.join("src")}),
                WHEN,
            ));
        }
        session.observe(&invoke("mcp2", "olem_apply", json!({"cwd":nested}), WHEN));
        for key in [
            "worktree_root",
            "workspace_root",
            "repo_root",
            "root",
            "project_root",
        ] {
            session.observe(&invoke(key, "olem_verify", json!({(key):nested}), WHEN));
        }
        session.observe(&invoke(
            "priority",
            "olem_verify",
            json!({"cwd":root, "worktree_root":nested}),
            WHEN,
        ));
        session.observe(&invoke(
            "shell",
            "exec_command",
            json!({"workdir":base.join("repo-other"), "cmd":"pytest"}),
            WHEN,
        ));
        session.observe(&invoke(
            "old",
            "olem_explore",
            json!({}),
            "2026-01-25T10:14:59Z",
        ));
        session.observe(&invoke(
            "new",
            "olem_apply",
            json!({}),
            "2026-02-01T10:16:00Z",
        ));
        session.observe(&invoke("no-date", "olem_verify", json!({}), "bad date"));
        session.observe(&json!({"type":"turn_context", "payload":{"cwd":base}}));
        session.observe(&invoke("elsewhere", "olem_verify", json!({}), WHEN));
        session.commit();
        report.finish();
        let codex = &report.hosts["codex"];
        assert_eq!(codex.direct_olem_calls, 1);
        assert_eq!(codex.session_files, 1);
        assert_eq!(codex.missing_timestamp, 1);
        assert_eq!(codex.missing_workspace, 1);
        assert_eq!(codex.direct_use_ratio, Some(0.2));
        assert_eq!(codex.native_candidates["cargo test"], 1);
        assert_eq!(codex.native_candidates["read"], 1);
        assert_eq!(codex.native_candidates["git inspection"], 1);
        let mut output = serde_json::to_string(&report).unwrap();
        report.render(&mut output);
        assert!(!output.contains("never_print_me"));
    }

    #[test]
    fn cli_root_overrides_the_tool_directory_but_child_arguments_do_not() {
        let tmp = tempfile::tempdir().unwrap();
        let root = olem_proto::normalize_canon_path(tmp.path());
        let nested = root.join("other project");
        fs::create_dir(root.join(".git")).unwrap();
        fs::create_dir_all(nested.join(".git")).unwrap();
        let now = parse_iso8601_utc_secs(WHEN).unwrap();
        let absolute = format!(
            "olem verify --root={} --cmd test",
            crate::format_bash_path_arg(&nested)
        );
        for (dir, expected) in [(&root, 4), (&nested, 3)] {
            let mut report = Discovery::new(&olem_proto::discover_repo(dir), now);
            let mut session = report.session(Source::Jsonl(JsonlHost::Codex), 0).unwrap();
            for (cmd, workdir) in [
                (absolute.as_str(), None),
                ("olem exec --root", Some(&nested)),
                ("olem exec cargo test --root other", Some(&root)),
                (
                    r#"olem verify --root 'other project' --cmd 'cargo test'"#,
                    Some(&root),
                ),
                (
                    r#""/my tools/olem" exec --cwd . --root="other project" -- cargo test"#,
                    Some(&root),
                ),
                (
                    "olem exec --root .. --cwd . -- cargo test --root other",
                    Some(&nested),
                ),
                (
                    r#"olem exec -- cargo test --root 'other project'"#,
                    Some(&root),
                ),
                (
                    r#"olem verify --cmd 'cargo test --root other'"#,
                    Some(&root),
                ),
            ] {
                session.observe(&json!({"type":"response_item", "timestamp":WHEN,
                    "payload":{"type":"function_call", "name":"exec_command",
                        "arguments":{"cmd":cmd, "workdir":workdir}}}));
            }
            session.commit();
            let found = &report.hosts["codex"];
            assert_eq!(found.direct_olem_calls, expected, "{dir:?}");
            assert_eq!(found.missing_workspace, 0);
        }
    }

    #[test]
    fn possible_pre_hook_commands_are_separate_from_known_opportunities() {
        let tmp = tempfile::tempdir().unwrap();
        let root = olem_proto::normalize_canon_path(tmp.path());
        let now = parse_iso8601_utc_secs(WHEN).unwrap();
        let mut report = Discovery::new(&olem_proto::discover_repo(&root), now);
        let mut claude = report.session(Source::Jsonl(JsonlHost::Claude), 0).unwrap();
        claude.observe(&json!({"type":"assistant", "timestamp":WHEN, "cwd":root, "message":{"content":[
            {"type":"text", "text":"run npm test"},
            {"type":"tool_use", "name":"Bash", "input":{"command":"cargo test"}},
            {"type":"tool_use", "name":"Read", "input":{"file_path":"source.ts"}},
            {"type":"tool_use", "name":"Bash", "input":{"command":"\"/path with spaces/olem\" exec --root . -- cargo test"}}
        ]}}));
        claude.commit();
        let mut pi = report.session(Source::Jsonl(JsonlHost::Pi), 0).unwrap();
        pi.observe(&json!({"type":"session", "cwd":root}));
        pi.observe(&json!({"type":"message", "message":{"role":"assistant", "timestamp":now*1000, "content":[
            {"type":"toolCall", "name":"bash", "arguments":{"command":"pytest -q"}}
        ]}}));
        pi.commit();
        report.finish();
        let claude = &report.hosts["claude"];
        assert_eq!(claude.possible_hook_rewrites["cargo test"], 1);
        assert_eq!(claude.native_candidates["read"], 1);
        assert_eq!(claude.direct_use_ratio, Some(0.5));
        assert_eq!(report.hosts["pi"].possible_hook_rewrites["pytest"], 1);
        assert!(report.hosts["pi"].direct_use_ratio.is_none());
    }

    #[test]
    fn olem_exec_workdir_is_not_treated_as_workspace_root() {
        let tmp = tempfile::tempdir().unwrap();
        let root = olem_proto::normalize_canon_path(tmp.path());
        let nested = root.join("nested");
        std::fs::create_dir_all(nested.join(".git")).unwrap();
        let now = parse_iso8601_utc_secs(WHEN).unwrap();
        let mut report = Discovery::new(&olem_proto::discover_repo(&root), now);
        let mut claude = report.session(Source::Jsonl(JsonlHost::Claude), 0).unwrap();
        claude.observe(&json!({"type":"assistant", "timestamp":WHEN, "cwd":root, "message":{"content":[
            {"type":"tool_use", "id":"e1", "name":"mcp__olem__olem_exec", "input":{"command":["cargo","test"],"workdir":"nested"}},
            {"type":"tool_use", "id":"e2", "name":"mcp__olem__olem_exec", "input":{"command":["cargo","test"],"workdir":"../outside"}},
            {"type":"tool_use", "id":"e3", "name":"mcp__olem__olem_exec", "input":{"command":["cargo","test"],"cwd":root,"workdir":"nested"}}
        ]}}));
        claude.commit();
        report.finish();
        let claude = &report.hosts["claude"];
        assert_eq!(claude.direct_olem_calls, 3);
        assert_eq!(claude.unmatched_workspace, 0);
        assert_eq!(claude.missing_workspace, 0);
    }
}
