use crate::app::Progress;
use anyhow::{Context, Result, bail, ensure};
use chrono::{DateTime, Utc};
use cpui::Waker;
use olem_cli::update::{SemVer, release_triple};
use olem_desktop::release_api::{Request, https_origin};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::ErrorKind,
    path::{Path, PathBuf},
    sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, TryRecvError},
    thread,
    time::{Duration, Instant},
};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const INTERVAL: Duration = Duration::from_secs(3600);
const CACHE_FILE: &str = "desktop-update.json";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Release {
    pub version: String,
    pub release_notes: String,
    #[serde(with = "chrono::serde::ts_seconds")]
    pub published_at: DateTime<Utc>,
    pub asset: Asset,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Asset {
    target: String,
    pub file_name: String,
    pub url: String,
    pub size: u64,
    pub sha256: String,
}

#[derive(Serialize, Deserialize)]
struct Cache {
    platform: String,
    current_version: String,
    checked_at: DateTime<Utc>,
    release: Option<Release>,
}

impl Cache {
    fn read(root: &Path, current: &str) -> Result<Option<Self>> {
        Self::read_for(root, current, release_triple()?)
    }

    fn read_for(root: &Path, current: &str, target: &str) -> Result<Option<Self>> {
        let data = match fs::read(root.join(CACHE_FILE)) {
            Ok(data) => data,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let cache: Self = serde_json::from_slice(&data)?;
        if cache.platform != target || cache.current_version != current {
            return Ok(None);
        }
        if let Some(release) = &cache.release
            && validate_release(release, current, &cache.platform).is_err()
        {
            return Ok(None);
        }
        Ok(Some(cache))
    }

    fn write(
        root: &Path,
        current: &str,
        checked_at: DateTime<Utc>,
        release: Option<&Release>,
    ) -> Result<()> {
        Self::write_for(root, current, release_triple()?, checked_at, release)
    }

    fn write_for(
        root: &Path,
        current: &str,
        target: &str,
        checked_at: DateTime<Utc>,
        release: Option<&Release>,
    ) -> Result<()> {
        let cache = Self {
            platform: target.to_owned(),
            current_version: current.to_owned(),
            checked_at,
            release: release.cloned(),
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckKind {
    Auto,
    Manual,
}

pub(crate) enum Event {
    Due,
    Checked {
        release: Option<Release>,
        checked_at: DateTime<Utc>,
        warning: Option<String>,
    },
    Error(String),
}

// 客户端更新检查独立于 CLI 版本目录和本机扫描，定时与手动请求串行执行。
fn worker(
    root: PathBuf,
    current: String,
    requests: Receiver<CheckKind>,
    events: Sender<Event>,
    waker: Waker,
    mut load: impl FnMut(CheckKind) -> Result<Option<Release>>,
) {
    let send = |event| {
        let sent = events.send(event).is_ok();
        waker.wake();
        sent
    };
    let mut deadline = Instant::now();
    match Cache::read(&root, &current) {
        Ok(Some(cache)) => {
            deadline += cache.remaining(Utc::now());
            send(Event::Checked {
                release: cache.release,
                checked_at: cache.checked_at,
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
        let kind = match requests.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(kind) => kind,
            Err(RecvTimeoutError::Disconnected) => return,
            Err(RecvTimeoutError::Timeout) => {
                // 由界面统一提交，定时检查和同时点击的手动检查只会执行一次。
                if !send(Event::Due) {
                    return;
                }
                let Ok(kind) = requests.recv() else { return };
                kind
            }
        };
        let result = load(kind);
        deadline = Instant::now() + INTERVAL;
        match result {
            Ok(release) => {
                let checked_at = Utc::now();
                let warning = Cache::write(&root, &current, checked_at, release.as_ref())
                    .err()
                    .map(|e| format!("无法保存 {CACHE_FILE}。{e:#}"));
                send(Event::Checked {
                    release,
                    checked_at,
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
pub struct DesktopUpdate {
    pub release: Option<Release>,
    pub checked_at: Option<DateTime<Utc>>,
    pub pending: Option<CheckKind>,
    pub progress: Progress,
    pub error: Option<String>,
    pub dismissed: Option<String>,
    pub notes_open: bool,
    requests: Option<Sender<CheckKind>>,
    events: Option<Receiver<Event>>,
}

impl DesktopUpdate {
    pub fn start(&mut self, root: PathBuf, waker: Waker) {
        let (tx, requests) = mpsc::channel();
        let (out, events) = mpsc::channel();
        self.requests = Some(tx);
        self.events = Some(events);
        thread::spawn(move || worker(root, VERSION.into(), requests, out, waker, check));
    }

    pub fn request(&mut self) {
        self.enqueue(CheckKind::Manual);
    }

    fn enqueue(&mut self, kind: CheckKind) {
        if self.pending.is_some() {
            return;
        }
        if self
            .requests
            .as_ref()
            .is_some_and(|tx| tx.send(kind).is_ok())
        {
            self.pending = Some(kind);
            if kind == CheckKind::Manual {
                self.progress = Progress::Running;
                self.dismissed = None;
                self.error = None;
            } else {
                self.progress = Progress::Idle;
            }
        } else if kind == CheckKind::Manual {
            self.error = Some("客户端更新检查服务不可用，请重启客户端".into());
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
                        Event::Checked {
                            release,
                            checked_at,
                            warning,
                        } => {
                            if let Some(r) = &release {
                                if self.dismissed.as_deref() != Some(r.version.as_str()) {
                                    self.dismissed = None;
                                }
                            } else {
                                self.dismissed = None;
                                self.notes_open = false;
                            }
                            self.release = release;
                            self.checked_at = Some(checked_at);
                            self.error = warning;
                        }
                        Event::Error(message) => self.error = Some(message),
                    }
                    due = false;
                    self.pending = None;
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    if self.pending.is_some() {
                        self.pending = None;
                        self.error = Some("客户端更新检查服务异常退出，请重启客户端".into());
                        changed = true;
                    }
                    break;
                }
            }
        }
        if due && self.pending.is_none() {
            self.enqueue(CheckKind::Auto);
        }
        changed
    }

    pub fn is_checking(&self) -> bool {
        self.pending.is_some()
    }

    pub fn available(&self) -> Option<&Release> {
        self.release.as_ref()
    }

    pub fn banner_release(&self) -> Option<&Release> {
        self.release
            .as_ref()
            .filter(|r| self.dismissed.as_deref() != Some(r.version.as_str()))
    }

    pub fn dismiss(&mut self) {
        if let Some(r) = &self.release {
            self.dismissed = Some(r.version.clone());
        }
    }

    pub fn reveal(&mut self) {
        self.dismissed = None;
    }

    #[cfg(test)]
    pub(crate) fn test_channel(&mut self) -> (Sender<Event>, Receiver<CheckKind>) {
        let (req_tx, req_rx) = mpsc::channel();
        let (ev_tx, ev_rx) = mpsc::channel();
        self.requests = Some(req_tx);
        self.events = Some(ev_rx);
        (ev_tx, req_rx)
    }
}

fn supported_target(target: &str) -> bool {
    target.ends_with("-apple-darwin") || target.ends_with("-pc-windows-msvc")
}

fn check(kind: CheckKind) -> Result<Option<Release>> {
    let target = release_triple()?;
    if !supported_target(target) {
        return if kind == CheckKind::Auto {
            Ok(None)
        } else {
            bail!("当前系统没有可用的桌面安装包")
        };
    }
    let body = Request::DesktopUpdate(target).get()?;
    parse_response(&body, VERSION, target)
}

fn validate_release(release: &Release, current: &str, target: &str) -> Result<()> {
    ensure!(supported_target(target), "当前系统没有可用的桌面安装包");
    let version = SemVer::parse(&release.version).context("更新版本号无效")?;
    ensure!(
        version.to_string() == release.version && version > SemVer::parse(current)?,
        "更新服务未返回更高版本"
    );
    let asset = &release.asset;
    let suffix = if target.ends_with("-apple-darwin") {
        ".dmg"
    } else {
        "-setup.exe"
    };
    let name = format!("olem-desktop-v{version}-{target}{suffix}");
    ensure!(
        asset.target == target && asset.file_name == name && asset.size > 0,
        "安装包与本机平台或版本不符"
    );
    let sha = &asset.sha256;
    let path = format!("/olem-desktop/desktop-v{version}/{sha}/{name}");
    ensure!(
        sha.len() == 64
            && sha.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            && asset.url.strip_suffix(&path).is_some_and(https_origin),
        "安装包下载地址或 SHA-256 无效"
    );
    Ok(())
}

fn parse_response(body: &[u8], current: &str, target: &str) -> Result<Option<Release>> {
    let response: serde_json::Value = serde_json::from_slice(body).context("无法读取更新信息")?;
    match response["updateAvailable"].as_bool() {
        Some(false) => return Ok(None),
        Some(true) => (),
        None => bail!("更新服务未返回有效的检查结果"),
    }
    let release: Release = serde_json::from_value(response).context("客户端更新信息不完整")?;
    validate_release(&release, current, target)?;
    Ok(Some(release))
}

#[cfg(test)]
pub(crate) mod tests;
