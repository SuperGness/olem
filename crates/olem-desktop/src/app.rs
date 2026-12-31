mod client;
use crate::{desktop_update::DesktopUpdate, releases::Updates};
use anyhow::{Context, Result, ensure};
use chrono::{Local, NaiveDate};
pub use client::Editor;
use cpui::{Date, Waker};
use olem_desktop::{
    manager::{ConflictPreview, DownloadProgress, Manager, Preview, Settings, State},
    usage::{DateRange, History, Report, Snapshot},
};
use olem_host::installer::managed::{Operation, Options as ClientOptions};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::{
        Arc,
        mpsc::{self, Receiver, RecvTimeoutError, Sender},
    },
    thread,
    time::Duration,
};

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Page {
    #[default]
    Home,
    Usage,
    Hosts,
    Manual,
    Versions,
    Health,
    Preferences,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct Preferences {
    pub stay: bool,
    pub projects: Vec<PathBuf>,
}
impl Default for Preferences {
    fn default() -> Self {
        Self {
            stay: true,
            projects: Vec::new(),
        }
    }
}
impl Preferences {
    fn save(&self, root: &Path) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(self)?;
        olem_proto::write_bytes_atomic(&root.join("preferences.json"), &bytes)?;
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Metric {
    #[default]
    Savings,
    Calls,
    Events,
}

#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub enum Period {
    Today,
    #[default]
    Week,
    Fortnight,
    Month,
    All,
    Custom,
}
impl Period {
    pub fn range(self, custom: Option<(Date, Date)>) -> Result<DateRange> {
        let convert = |d: Date| {
            NaiveDate::from_ymd_opt(d.year(), d.month().into(), d.day().into()).context("日期无效")
        };
        let days = match self {
            Self::All => return Ok(DateRange::All),
            Self::Custom => {
                let (start, end) = custom.context("请先选择起止日期")?;
                return Ok(DateRange::Between {
                    start: convert(start)?,
                    end: convert(end)?,
                });
            }
            Self::Today => 1,
            Self::Week => 7,
            Self::Fortnight => 14,
            Self::Month => 30,
        };
        DateRange::last_days(Local::now().date_naive(), days)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub enum Progress {
    #[default]
    Idle,
    Running,
    Done(Duration),
}

#[derive(Clone, PartialEq)]
pub enum Action {
    Scan,
    Download(String),
    Use(PathBuf),
    Import(PathBuf),
    Switch(String),
    Rollback,
    Host(&'static str, Option<Settings>),
    Client(Operation),
    AddCustom(ClientOptions),
    Confirm(Box<Preview>),
    Remove(String),
    Diagnostics,
    Conflict(&'static str, &'static str),
}
impl Action {
    fn label(&self) -> &'static str {
        match self {
            Self::Scan => "正在检测本机程序和全局配置",
            Self::Download(..) => "正在下载并校验程序",
            Self::Use(_) | Self::Import(_) => "正在核对本机程序与宿主配置",
            Self::Remove(_) => "正在删除副本",
            Self::Diagnostics => "正在检查终端、宿主和守护进程",
            Self::Conflict(..) => "正在核对冲突配置和备份位置",
            Self::Client(_) | Self::AddCustom(_) => "正在预览全局配置",
            _ => "正在检查并应用全局配置",
        }
    }
    // 是否出自同一个入口：宿主只区分接入与解除，导入不区分所选文件。
    pub fn same(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Host(a, x), Self::Host(b, y)) => a == b && x.is_some() == y.is_some(),
            (Self::Import(_), Self::Import(_)) => true,
            _ => self == other,
        }
    }
    fn execute(self, m: &Manager, progress: &mut dyn FnMut(DownloadProgress)) -> Result<Outcome> {
        let preview = match self {
            Self::Scan | Self::Diagnostics => return Ok(Outcome::Done(String::new())),
            Self::Conflict(host, plugin) => {
                return Ok(Outcome::Conflict(Box::new(
                    m.preview_conflict(host, plugin)?,
                )));
            }
            Self::Remove(v) => {
                m.remove(&v)?;
                return Ok(Outcome::Done(format!("已删除 v{v} 的托管副本")));
            }
            Self::Download(v) => m.preview_download(&v, progress)?,
            Self::Use(path) | Self::Import(path) => m.preview_use(&path)?,
            Self::Switch(v) => m.preview_switch(&v)?,
            Self::Rollback => m.preview_rollback(progress)?,
            Self::Host(id, settings) => m.preview_host(id, settings)?,
            Self::Client(operation) => m.preview_client(operation)?,
            Self::AddCustom(options) => m.preview_custom(options)?,
            Self::Confirm(preview) => {
                if let Some(fresh) = m.apply_confirmed(&preview)? {
                    return Ok(Outcome::Revised(fresh));
                }
                return Ok(applied(&preview));
            }
        };
        if preview.needs_confirmation() || preview.changes_program() {
            return Ok(Outcome::Preview(Box::new(preview)));
        }
        m.apply(&preview, false)?;
        Ok(applied(&preview))
    }
}
fn applied(preview: &Preview) -> Outcome {
    let mut parts = Vec::new();
    if let Some(v) = &preview.target
        && preview.from != preview.target
    {
        parts.push(format!("已启用 v{v}，请打开新终端"))
    }
    for c in &preview.changes {
        parts.push(format!(
            "{} {}",
            c.name,
            if c.settings.is_none() {
                "已解除"
            } else {
                "已配置"
            }
        ))
    }
    if let Some(clients) = &preview.clients {
        let what = match preview.client_removal() {
            Some(true) => "已解除管理，宿主文件保持原样",
            Some(false) => "已移除接入，其他客户端共用的配置会保留",
            None => "已保存全局配置",
        };
        let names = clients
            .names
            .values()
            .cloned()
            .collect::<Vec<_>>()
            .join("、");
        parts.push(format!("{names} {what}"));
        if preview.client_removal() != Some(true) {
            parts.push("请重启相关宿主，并按提示完成授权".into());
        }
    } else if !preview.changes.is_empty() {
        parts.push("请重连相关宿主".into())
    }
    if parts.is_empty() {
        parts.push("已重新验证默认入口".into())
    }
    Outcome::Done(parts.join(" · "))
}
enum Outcome {
    Done(String),
    Preview(Box<Preview>),
    Revised(Box<Preview>),
    Conflict(Box<ConflictPreview>),
}
struct Response {
    result: Result<Outcome>,
    state: Result<State>,
}

pub enum Confirmation {
    Plan(Box<Preview>, bool),
    Conflict(Box<ConflictPreview>),
    Remove(String),
    ClearAll(NaiveDate),
}
struct Query {
    id: u64,
    period: Period,
    custom: Option<(Date, Date)>,
    projects: Vec<PathBuf>,
    refresh: bool,
    clear_through: Option<NaiveDate>,
}
struct Data {
    overview: Arc<Report>,
    online_roots: Vec<PathBuf>,
    report: Arc<Report>,
    today: Option<i128>,
    time: String,
    history_bytes: std::io::Result<u64>,
}
struct Answer {
    id: u64,
    result: Result<Data>,
    cleared: bool,
    refreshing: bool,
}

fn report_data(snapshot: &Snapshot, query: &Query, path: &Path) -> Result<Data> {
    let overview = Arc::new(snapshot.machine_report(Period::Week.range(None)?)?);
    let report = if query.period == Period::Week {
        Arc::clone(&overview)
    } else {
        Arc::new(snapshot.machine_report(query.period.range(query.custom)?)?)
    };
    let today = overview
        .daily
        .iter()
        .find(|day| day.date == Local::now().date_naive())
        .and_then(|day| day.totals.net_saved_tokens);
    let time = snapshot
        .refreshed_at
        .map(|t| t.format("%m-%d %H:%M").to_string())
        .unwrap_or_default();
    Ok(Data {
        overview,
        online_roots: snapshot.online_roots(),
        report,
        today,
        time,
        history_bytes: fs::metadata(path).map(|file| file.len()),
    })
}

fn coalesce_query(requests: &Receiver<Query>, mut query: Query) -> Query {
    // 筛选条件变化很快时只保留最新查询，避免后台计算已经过期的报表。
    // 清理操作是有副作用的，遇到它就立即处理，不能跨过它继续合并。
    if query.clear_through.is_none() {
        let mut refresh = query.refresh;
        while let Ok(next) = requests.try_recv() {
            let is_clear = next.clear_through.is_some();
            refresh |= next.refresh;
            query = next;
            if is_clear {
                break;
            }
        }
        query.refresh = refresh;
    }
    query
}

fn history_worker(path: PathBuf, requests: Receiver<Query>, out: Sender<Answer>, waker: Waker) {
    let mut db = None;
    let mut cached = None;
    let mut last = None;
    loop {
        let mut query = match requests.recv_timeout(Duration::from_secs(300)) {
            Ok(q) => coalesce_query(&requests, q),
            Err(RecvTimeoutError::Disconnected) => break,
            Err(RecvTimeoutError::Timeout) => match last.take() {
                Some(q) => coalesce_query(&requests, q),
                None => continue,
            },
        };
        let result = (|| -> Result<Data> {
            if db.is_none() {
                db = Some(History::open(&path)?)
            }
            let store = db.as_mut().unwrap();
            if let Some(end) = query.clear_through {
                cached = Some(store.clear(DateRange::Between {
                    start: NaiveDate::MIN,
                    end,
                })?)
            } else if query.refresh || cached.is_none() {
                if cached.is_none() {
                    let saved = store.snapshot()?;
                    if saved.refreshed_at.is_some() {
                        out.send(Answer {
                            id: query.id,
                            result: report_data(&saved, &query, &path),
                            cleared: false,
                            refreshing: true,
                        })
                        .context("窗口已关闭")?;
                        waker.wake();
                    }
                    cached = Some(saved);
                }
                cached = Some(store.refresh(query.projects.clone())?);
            }
            report_data(cached.as_ref().unwrap(), &query, &path)
        })();
        if out
            .send(Answer {
                id: query.id,
                result,
                cleared: query.clear_through.is_some(),
                refreshing: false,
            })
            .is_err()
        {
            break;
        }
        waker.wake();
        query.refresh = true;
        query.clear_through = None;
        last = Some(query);
    }
}

pub enum HostDraft {
    Direct(&'static str, Settings),
    Client(Box<Editor>),
}

pub struct Desktop {
    pub root: PathBuf,
    pub prefs: Preferences,
    saved_prefs: Preferences,
    pub page: Page,
    pub state: State,
    pub busy: Option<&'static str>,
    pub download: Option<DownloadProgress>,
    transfers: Receiver<DownloadProgress>,
    pub job: Option<Action>,
    pub progress: Progress,
    pub period: Period,
    pub trend_metric: Metric,
    online_roots: Vec<PathBuf>,
    pub custom: Option<(Date, Date)>,
    pub overview: Option<Arc<Report>>,
    pub report: Option<Arc<Report>>,
    pub loading: bool,
    pub today: Option<i128>,
    pub refreshed: String,
    pub notice: Option<(bool, String)>,
    pub dialog: Option<Confirmation>,
    pub opened: bool,
    pub editing: Option<HostDraft>,
    pub editor: Editor,
    pub updates: Updates,
    pub desktop_update: DesktopUpdate,
    pub history_bytes: Option<std::io::Result<u64>>,
    pub export: Option<String>,
    pub quit: bool,
    waker: Option<Waker>,
    query: u64,
    requests: Option<Sender<Query>>,
    answers: Receiver<Answer>,
    results: Receiver<Response>,
    management: Option<thread::JoinHandle<()>>,
}
impl Desktop {
    pub fn new(root: PathBuf) -> Result<Self> {
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.recursive(true).create(&root)?;
        let prefs = match fs::read(root.join("preferences.json")) {
            Ok(data) => serde_json::from_slice(&data).context("无法读取 preferences.json")?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Preferences::default(),
            Err(e) => return Err(e.into()),
        };
        Ok(Self {
            root,
            saved_prefs: prefs.clone(),
            prefs,
            page: Page::Home,
            state: State::default(),
            busy: None,
            download: None,
            transfers: mpsc::channel().1,
            job: None,
            progress: Progress::Idle,
            period: Period::default(),
            trend_metric: Metric::Savings,
            online_roots: Vec::new(),
            custom: None,
            overview: None,
            report: None,
            loading: false,
            today: None,
            refreshed: String::new(),
            notice: None,
            dialog: None,
            opened: false,
            editing: None,
            editor: Editor::default(),
            updates: Updates::default(),
            desktop_update: DesktopUpdate::default(),
            history_bytes: None,
            export: None,
            quit: false,
            waker: None,
            query: 0,
            requests: None,
            answers: mpsc::channel().1,
            results: mpsc::channel().1,
            management: None,
        })
    }
    pub fn start(&mut self, waker: Waker) {
        let path = self.root.join("history.sqlite3");
        let (send, requests) = mpsc::channel();
        let (out, answers) = mpsc::channel();
        self.answers = answers;
        self.requests = Some(send);
        self.waker = Some(waker.clone());
        self.updates.start(self.root.clone(), waker.clone());
        self.desktop_update.start(self.root.clone(), waker.clone());
        thread::spawn(move || history_worker(path, requests, out, waker));
        self.run(Action::Scan);
        // 启动时的首次检测不显示完成标记。
        self.progress = Progress::Idle;
        self.query(true, None);
    }
    pub fn save(&mut self) {
        if self.prefs == self.saved_prefs {
            return;
        }
        if let Err(e) = self.prefs.save(&self.root) {
            self.prefs = self.saved_prefs.clone();
            self.error(format!("保存偏好失败。{e:#}"));
        } else {
            self.saved_prefs = self.prefs.clone();
        }
    }
    pub fn error(&mut self, msg: impl Into<String>) {
        self.notice = Some((true, msg.into()))
    }
    pub fn query(&mut self, refresh: bool, clear_through: Option<NaiveDate>) {
        if let Err(e) = self.period.range(self.custom) {
            self.error(e.to_string());
            self.report = None;
            return;
        }
        self.query += 1;
        if clear_through.is_some() {
            self.overview = None;
            self.online_roots.clear();
        }
        if !refresh || clear_through.is_some() {
            self.report = None
        }
        let q = Query {
            id: self.query,
            period: self.period,
            custom: self.custom,
            projects: self.prefs.projects.clone(),
            refresh,
            clear_through,
        };
        self.loading = self.requests.as_ref().is_some_and(|tx| tx.send(q).is_ok());
        if !self.loading {
            self.error("统计服务不可用，请重启客户端")
        }
    }
    pub fn run(&mut self, action: Action) {
        let trigger = (!matches!(action, Action::Confirm(_))).then(|| action.clone());
        self.manage(action.label(), trigger, move |m, progress| {
            action.execute(m, progress)
        });
    }

    pub fn resolve_conflict(&mut self, preview: ConflictPreview) {
        self.manage("正在备份配置并停用冲突插件", None, move |m, _| {
            let (name, plugin) = (preview.name, preview.plugin);
            m.resolve_conflict(preview)?;
            Ok(Outcome::Done(format!(
                "已在 {name} 停用 {plugin}，请重连宿主"
            )))
        });
    }

    fn manage(
        &mut self,
        label: &'static str,
        trigger: Option<Action>,
        execute: impl FnOnce(&Manager, &mut dyn FnMut(DownloadProgress)) -> Result<Outcome>
        + Send
        + 'static,
    ) {
        if self.busy.is_some() {
            return;
        }
        let Some(waker) = self.waker.clone() else {
            return;
        };
        self.busy = Some(label);
        self.notice = None;
        let diagnose = trigger == Some(Action::Diagnostics);
        // 确认对话框沿用触发它的入口。
        if trigger.is_some() {
            self.job = trigger;
        }
        self.progress = Progress::Running;
        let (tx, rx) = mpsc::channel();
        self.results = rx;
        let (updates, transfers) = mpsc::channel();
        self.transfers = transfers;
        let projects = diagnose.then(|| {
            let mut paths = self.prefs.projects.clone();
            // 旧版 CLI 未登记的工作树也可能已从本机统计中识别出来。
            paths.extend_from_slice(&self.online_roots);
            paths
        });
        self.management = Some(thread::spawn(move || {
            let manager = Manager::from_env();
            let response = match manager {
                Ok(m) => {
                    let mut last = std::time::Instant::now();
                    let result = execute(&m, &mut |event| {
                        // 限制传输中的刷新频率，阶段变化和最后一块立即显示。
                        if let DownloadProgress::Receiving { received, total } = event
                            && received > 0
                            && Some(received) != total
                            && last.elapsed() < Duration::from_millis(100)
                        {
                            return;
                        }
                        last = std::time::Instant::now();
                        let _ = updates.send(event);
                        waker.wake();
                    });
                    let mut state = m.state();
                    if let (Ok(state), Some(projects)) = (&mut state, projects) {
                        state.diagnose(projects);
                    }
                    Response { result, state }
                }
                Err(e) => Response {
                    result: Err(e),
                    state: Ok(State::default()),
                },
            };
            let _ = tx.send(response);
            waker.wake();
        }));
    }
    pub fn confirm(&mut self, c: Confirmation) {
        self.dialog = Some(c);
        self.opened = false
    }
    pub fn receive(&mut self) -> bool {
        let mut changed = self.updates.receive();
        if let Some(editor) = self.client_draft_mut() {
            changed |= editor.receive();
        }
        changed |= self.desktop_update.receive();
        loop {
            match self.answers.try_recv() {
                Ok(a) => {
                    if a.id != self.query {
                        if a.cleared
                            && let Err(e) = a.result
                        {
                            changed = true;
                            self.error(format!("统计清理失败。{e:#}"));
                        }
                        continue;
                    }
                    changed = true;
                    self.loading = a.refreshing;
                    match a.result {
                        Ok(data) => {
                            self.today = data.today;
                            self.refreshed = data.time;
                            self.overview = Some(data.overview);
                            self.online_roots = data.online_roots;
                            self.report = Some(data.report);
                            self.history_bytes = Some(data.history_bytes);
                            if a.cleared {
                                self.notice = Some((false, "已清理本机的全部用量统计".into()))
                            }
                        }
                        Err(e) => self.error(format!("统计读取失败。{e:#}")),
                    }
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => break,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    if self.loading {
                        self.loading = false;
                        self.error("统计后台服务异常退出，请重启客户端");
                        changed = true;
                    }
                    break;
                }
            }
        }
        if self.busy.is_some()
            && let Some(event) = self.transfers.try_iter().last()
        {
            self.download = Some(event);
            changed = true;
        }
        match self.results.try_recv() {
            Ok(res) => {
            changed = true;
            self.busy = None;
            self.download = None;
            let keep_checks = matches!(self.job, Some(Action::Conflict(..)))
                || !matches!(res.result, Ok(Outcome::Done(_)));
            match res.result {
                Ok(Outcome::Done(s)) => {
                    if self.page == Page::Manual && matches!(self.job, Some(Action::AddCustom(_))) {
                        self.navigate(Page::Hosts);
                    } else if matches!(self.job, Some(Action::Client(_))) {
                        self.editing = None;
                    }
                    if !s.is_empty() {
                        self.notice = Some((false, s))
                    }
                }
                Ok(Outcome::Preview(p)) => self.confirm(Confirmation::Plan(p, false)),
                Ok(Outcome::Revised(p)) => self.confirm(Confirmation::Plan(p, true)),
                Ok(Outcome::Conflict(p)) => self.confirm(Confirmation::Conflict(p)),
                Err(e) => self.error(format!("{e:#}")),
            }
            match res.state {
                Ok(mut state) => {
                    if keep_checks
                        && state.binary == self.state.binary
                        && state.active == self.state.active
                    {
                        state.diagnostics = std::mem::take(&mut self.state.diagnostics);
                        state.missing_projects = std::mem::take(&mut self.state.missing_projects);
                    }
                    self.state = state;
                }
                Err(e) => self.error(format!("无法读取版本状态。{e:#}")),
            }
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => {}
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                if self.busy.is_some() {
                    self.busy = None;
                    self.download = None;
                    self.error("管理后台服务异常退出，请重启客户端");
                    changed = true;
                }
            }
        }
        changed
    }
    pub fn export_csv(&mut self, path: &Path) -> Result<()> {
        ensure!(
            path.extension()
                .is_some_and(|s| s.eq_ignore_ascii_case("csv")),
            "请选择扩展名为 .csv 的文件"
        );
        fs::write(path, self.export.take().context("导出内容已过期")?)?;
        Ok(())
    }
}
impl Drop for Desktop {
    fn drop(&mut self) {
        // 关闭窗口时等待正在执行的配置事务结束。
        if let Some(job) = self.management.take() {
            let _ = job.join();
        }
    }
}

#[test]
fn coalesce_query_skips_stale_filters_but_keeps_clear_barriers() {
    fn query(id: u64, clear_through: Option<NaiveDate>) -> Query {
        Query {
            id,
            period: Period::Week,
            custom: None,
            projects: Vec::new(),
            refresh: false,
            clear_through,
        }
    }

    let (send, requests) = mpsc::channel();
    send.send(query(2, None)).unwrap();
    send.send(query(3, Some(NaiveDate::MIN))).unwrap();
    send.send(query(4, None)).unwrap();

    let first = coalesce_query(&requests, query(1, None));
    assert_eq!(first.id, 3);
    assert_eq!(requests.try_recv().unwrap().id, 4);
    assert!(requests.try_recv().is_err());

    // A queued refresh=true must survive a subsequent period change (refresh=false).
    let mut r = query(10, None);
    r.refresh = true;
    send.send(query(11, None)).unwrap();
    let merged = coalesce_query(&requests, r);
    assert_eq!(merged.id, 11);
    assert!(merged.refresh);
}

#[test]
fn download_status_clears_after_failure() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let mut desktop = Desktop::new(tmp.path().into())?;
    let (tx, rx) = mpsc::channel();
    let (updates, transfers) = mpsc::channel();
    desktop.results = rx;
    desktop.transfers = transfers;
    desktop.busy = Some("正在下载并校验程序");
    let event = DownloadProgress::Receiving {
        received: 10,
        total: None,
    };
    updates.send(DownloadProgress::Connecting)?;
    updates.send(event)?;
    assert!(desktop.receive());
    assert_eq!(desktop.download, Some(event));
    tx.send(Response {
        result: Err(anyhow::anyhow!("下载中断")),
        state: Ok(State::default()),
    })
    .unwrap();
    assert!(desktop.receive());
    assert!(desktop.download.is_none());
    assert_eq!(desktop.notice, Some((true, "下载中断".into())));
    Ok(())
}

#[test]
fn receive_recovers_from_disconnected_workers() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let mut desktop = Desktop::new(tmp.path().into())?;
    let (ans_tx, ans_rx) = mpsc::channel();
    drop(ans_tx);
    desktop.answers = ans_rx;
    desktop.loading = true;

    let (res_tx, res_rx) = mpsc::channel();
    drop(res_tx);
    desktop.results = res_rx;
    desktop.busy = Some("正在应用");

    assert!(desktop.receive());
    assert!(!desktop.loading);
    assert!(desktop.busy.is_none());
    assert!(desktop.notice.is_some());
    Ok(())
}

#[test]
fn cleanup_keeps_the_confirmed_cutoff_and_reports_file_size() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let path = tmp.path().join("history.sqlite3");
    let mut desktop = Desktop::new(tmp.path().into())?;
    let (send, requests) = mpsc::channel();
    let (out, answers) = mpsc::channel();
    desktop.requests = Some(send);
    desktop.answers = answers;
    let end = Local::now().date_naive().pred_opt().unwrap();
    desktop.query(false, Some(end));
    drop(desktop.requests.take());
    history_worker(path.clone(), requests, out, Waker::new(|| {}));
    assert!(desktop.receive());
    assert_eq!(
        desktop.history_bytes.take().unwrap()?,
        path.metadata()?.len()
    );
    let db = rusqlite::Connection::open(path)?;
    let dates: (String, String) = db.query_row("SELECT start, end FROM cleared", [], |row| {
        Ok((row.get(0)?, row.get(1)?))
    })?;
    assert_eq!(dates, (NaiveDate::MIN.to_string(), end.to_string()));
    Ok(())
}
