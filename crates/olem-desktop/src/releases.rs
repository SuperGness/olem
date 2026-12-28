pub mod notes;

use crate::app::Progress;
use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use cpui::Waker;
use olem_cli::update::{SemVer, release_triple};
use olem_desktop::manager::{Release, ReleaseCatalog};
use olem_desktop::release_api::RELEASES_PER_PAGE;
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::ErrorKind,
    path::{Path, PathBuf},
    sync::mpsc::{self, Receiver, RecvTimeoutError, Sender},
    thread,
    time::{Duration, Instant},
};

const INTERVAL: Duration = Duration::from_secs(3600);
const CACHE_FILE: &str = "cli-releases.json";

#[derive(Serialize, Deserialize)]
struct Cache {
    platform: String,
    checked_at: DateTime<Utc>,
    catalog: ReleaseCatalog,
}

impl Cache {
    fn read(root: &Path) -> Result<Option<Self>> {
        let data = match fs::read(root.join(CACHE_FILE)) {
            Ok(data) => data,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let cache: Self = serde_json::from_slice(&data)?;
        if cache.platform != release_triple()? {
            return Ok(None);
        }
        Ok(Some(cache))
    }

    fn write(root: &Path, checked_at: DateTime<Utc>, catalog: &ReleaseCatalog) -> Result<()> {
        let cache = Self {
            platform: release_triple()?.to_owned(),
            checked_at,
            catalog: catalog.clone(),
        };
        let bytes = serde_json::to_vec(&cache)?;
        olem_proto::write_bytes_atomic(&root.join(CACHE_FILE), &bytes)?;
        Ok(())
    }

    fn remaining(&self, now: DateTime<Utc>) -> Duration {
        match (now - self.checked_at).to_std() {
            Ok(age) => INTERVAL.saturating_sub(age),
            Err(_) => Duration::ZERO,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    Check,
    More,
    Lookup(SemVer),
}

enum Event {
    Due,
    List {
        catalog: ReleaseCatalog,
        checked_at: DateTime<Utc>,
        limit: usize,
        warning: Option<String>,
    },
    Lookup(String, Result<Release, String>),
    Error(String),
}

// 版本请求串行执行，独立于本机扫描、宿主配置事务和用量统计。
fn worker(
    root: PathBuf,
    requests: Receiver<Request>,
    events: Sender<Event>,
    waker: Waker,
    mut load: impl FnMut(ReleaseCatalog, usize) -> Result<ReleaseCatalog>,
) {
    let send = |event| {
        let sent = events.send(event).is_ok();
        waker.wake();
        sent
    };
    let mut limit = RELEASES_PER_PAGE;
    let mut catalog = ReleaseCatalog::default();
    let mut checked_at = Utc::now();
    let mut deadline = Instant::now();
    match Cache::read(&root) {
        Ok(Some(cache)) => {
            deadline += cache.remaining(Utc::now());
            checked_at = cache.checked_at;
            catalog = cache.catalog;
            send(Event::List {
                catalog: catalog.clone(),
                checked_at,
                limit,
                warning: None,
            });
        }
        Ok(None) => (),
        Err(e) => {
            send(Event::Error(format!(
                "无法读取 {CACHE_FILE}，将重新检查。{e:#}"
            )));
        }
    }
    loop {
        let request =
            match requests.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                Ok(request) => request,
                Err(RecvTimeoutError::Disconnected) => return,
                Err(RecvTimeoutError::Timeout) => {
                    // 由界面统一提交，定时检查和同时点击的手动检查只会执行一次。
                    if !send(Event::Due) {
                        return;
                    }
                    let Ok(request) = requests.recv() else { return };
                    request
                }
            };
        let (start, count) = match request {
            Request::Check => (ReleaseCatalog::default(), RELEASES_PER_PAGE),
            Request::More => (
                catalog.clone(),
                limit.min(catalog.entries.len()) + RELEASES_PER_PAGE,
            ),
            Request::Lookup(version) => {
                let result = Release::lookup(&version)
                    .with_context(|| format!("无法查询 v{version}"))
                    .map_err(|e| format!("{e:#}"));
                send(Event::Lookup(version.to_string(), result));
                continue;
            }
        };
        let result = load(start, count);
        if request == Request::Check {
            deadline = Instant::now() + INTERVAL;
        }
        match result {
            Ok(list) => {
                catalog = list;
                limit = count;
                let warning = if request == Request::Check {
                    checked_at = Utc::now();
                    Cache::write(&root, checked_at, &catalog)
                        .err()
                        .map(|e| format!("无法保存 {CACHE_FILE}。{e:#}"))
                } else {
                    None
                };
                send(Event::List {
                    catalog: catalog.clone(),
                    checked_at,
                    limit,
                    warning,
                });
            }
            Err(e) => {
                send(Event::Error(format!("{e:#}")));
            }
        }
    }
}

#[derive(Default)]
pub struct Updates {
    pub catalog: Option<ReleaseCatalog>,
    pub checked_at: Option<DateTime<Utc>>,
    pub pending: Option<Request>,
    pub progress: Progress,
    pub error: Option<String>,
    pub query: String,
    pub notes: Option<(Release, Vec<notes::Block>)>,
    pub limit: usize,
    lookup_result: Option<(String, Result<Release, String>)>,
    requests: Option<Sender<Request>>,
    events: Option<Receiver<Event>>,
}

impl Updates {
    pub fn start(&mut self, root: PathBuf, waker: Waker) {
        let (tx, requests) = mpsc::channel();
        let (out, events) = mpsc::channel();
        self.requests = Some(tx);
        self.events = Some(events);
        thread::spawn(move || worker(root, requests, out, waker, ReleaseCatalog::load));
    }

    pub fn request(&mut self, request: Request) {
        if self.pending.is_some() {
            return;
        }
        if self
            .requests
            .as_ref()
            .is_some_and(|tx| tx.send(request.clone()).is_ok())
        {
            if request == Request::Check {
                self.progress = Progress::Running;
            }
            self.pending = Some(request);
            self.error = None;
        } else {
            self.error = Some("版本检查服务不可用，请重启客户端".into());
        }
    }

    pub fn receive(&mut self) -> bool {
        let Some(events) = &self.events else {
            return false;
        };
        let mut changed = false;
        let mut due = false;
        loop {
            match events.try_recv() {
                Ok(event) => {
                    changed = true;
                    match event {
                        Event::Due => {
                            due = true;
                            continue;
                        }
                        Event::List {
                            catalog,
                            checked_at,
                            limit,
                            warning,
                        } => {
                            self.lookup_result = None;
                            self.catalog = Some(catalog);
                            self.checked_at = Some(checked_at);
                            self.limit = limit;
                            self.error = warning;
                        }
                        Event::Lookup(version, result) => {
                            self.lookup_result = Some((version, result))
                        }
                        Event::Error(e) => self.error = Some(e),
                    }
                    due = false;
                    self.pending = None;
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => break,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    if self.pending.is_some() {
                        self.pending = None;
                        self.error = Some("版本检查服务异常退出，请重启客户端".into());
                        changed = true;
                    }
                    break;
                }
            }
        }
        if due && self.pending.is_none() {
            self.request(Request::Check);
            self.progress = Progress::Idle;
        }
        changed
    }

    pub fn latest(&self) -> Option<&Release> {
        self.catalog.as_ref()?.latest_stable()
    }

    pub fn filter(&self) -> &str {
        let q = self.query.trim();
        q.strip_prefix(['v', 'V']).unwrap_or(q)
    }

    pub fn rows(&self) -> Vec<&Release> {
        let query = self.filter();
        let catalog = self
            .catalog
            .as_ref()
            .map_or(&[][..], |c| c.entries.as_slice());
        if query.is_empty() {
            return catalog.iter().take(self.limit).collect();
        }
        if let Some(exact) = catalog.iter().find(|r| r.version == query) {
            return vec![exact];
        }
        if let Some(Ok(found)) = self.lookup_result() {
            return vec![found];
        }
        catalog
            .iter()
            .filter(|r| r.version.contains(query))
            .collect()
    }

    pub fn lookup_result(&self) -> Option<&Result<Release, String>> {
        let (version, result) = self.lookup_result.as_ref()?;
        (version == self.filter()).then_some(result)
    }

    pub fn lookup(&self, rows: &[&Release]) -> Option<SemVer> {
        let query = self.filter();
        let version = SemVer::parse(query).ok()?;
        (version.to_string() == query && !rows.iter().any(|r| r.version == query))
            .then_some(version)
    }

    pub fn has_more(&self) -> bool {
        let query = self.filter();
        self.catalog.as_ref().is_some_and(|c| {
            if query.is_empty() {
                c.next_offset.is_some() || c.entries.len() > self.limit
            } else {
                c.next_offset.is_some() && SemVer::parse(query).is_err()
            }
        })
    }
}

#[cfg(test)]
mod tests;
