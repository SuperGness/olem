use crate::platform::{self, Tray, TrayAction, Updater};
use crate::views;
use eframe::egui::{self, ViewportCommand};
use olem_desktop::engine::{Preview, Update};
use olem_desktop::service::{Action, Outcome, Service, State};
use std::collections::HashSet;
use std::sync::{Arc, mpsc};
use std::time::Duration;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Page {
    Overview,
    Hosts,
    Savings,
    Runtime,
    Versions,
}

impl Page {
    pub fn title(self) -> &'static str {
        match self {
            Self::Overview => "概览",
            Self::Hosts => "宿主接入",
            Self::Savings => "项目收益",
            Self::Runtime => "运行状态",
            Self::Versions => "版本管理",
        }
    }
}

pub enum Dialog {
    Host(Arc<Preview>),
    Install,
    Update(Arc<Update>),
    Remove(String, bool),
}

pub struct Notice {
    pub message: String,
    pub warning: bool,
}

struct Reply {
    state: State,
    outcome: Option<anyhow::Result<Outcome>>,
}

pub struct Desktop {
    pub page: Page,
    pub state: State,
    pub selected: Option<String>,
    pub target_version: String,
    pub dialog: Option<Dialog>,
    pub notice: Option<Notice>,
    pub busy: Option<&'static str>,
    pub tray_issue: Option<String>,
    pub updater: Updater,
    tray: Option<Tray>,
    commands: mpsc::Sender<Action>,
    replies: mpsc::Receiver<Reply>,
    notified: HashSet<String>,
    failures: HashSet<&'static str>,
    changing: bool,
    quitting: bool,
}

fn worker(ctx: egui::Context, commands: mpsc::Receiver<Action>, replies: mpsc::Sender<Reply>) {
    let mut service = None;
    loop {
        let action = match commands.recv_timeout(Duration::from_secs(30)) {
            Ok(action) => Some(action),
            Err(mpsc::RecvTimeoutError::Disconnected) => return,
            Err(mpsc::RecvTimeoutError::Timeout) => None,
        };
        let outcome = action.map(|action| {
            if service.is_none() {
                let dir = olem_store::projects::data_dir()?;
                service = Some(Service::open(&dir)?);
            }
            service.as_mut().unwrap().run(action)
        });
        if outcome.is_none() {
            let Some(service) = service.as_mut() else {
                continue;
            };
            service.probe();
        }
        let state = service
            .as_ref()
            .map(|s| s.state.clone())
            .unwrap_or_default();
        if replies.send(Reply { state, outcome }).is_err() {
            return;
        }
        ctx.request_repaint();
    }
}

impl Desktop {
    pub fn new(ctx: &egui::Context) -> Self {
        views::style(ctx);
        let (commands, rx) = mpsc::channel();
        let (tx, replies) = mpsc::channel();
        let wake = ctx.clone();
        std::thread::spawn(move || worker(wake, rx, tx));
        let (tray, tray_issue) = match Tray::new(ctx.clone()) {
            Ok(tray) => (Some(tray), None),
            Err(err) => (
                None,
                Some(format!("托盘不可用，关闭窗口将退出应用 · {err:#}")),
            ),
        };
        let mut app = Self {
            page: Page::Overview,
            state: State::default(),
            selected: None,
            dialog: None,
            target_version: String::new(),
            busy: None,
            notice: None,
            tray,
            tray_issue,
            updater: Updater::new(),
            commands,
            replies,
            notified: HashSet::new(),
            failures: HashSet::new(),
            changing: false,
            quitting: false,
        };
        app.send(Action::Refresh);
        app
    }

    pub fn send(&mut self, action: Action) {
        if self.busy.is_some() {
            return;
        }
        self.notice = None;
        self.changing = action.modifies_engine();
        self.busy = Some(action.label());
        if self.commands.send(action).is_err() {
            self.busy = None;
            self.changing = false;
            self.warning("后台任务已退出，请重新打开应用".to_owned());
        }
    }

    pub fn navigate(&mut self, page: Page) {
        self.page = page;
        if page == Page::Runtime
            && let Some(id) = self.selected.clone()
            && self.state.engine.is_some()
        {
            self.send(Action::Inspect(id));
        } else if matches!(page, Page::Savings | Page::Overview | Page::Runtime) {
            self.send(Action::Projects);
        }
    }

    pub fn refresh(&mut self) {
        match self.page {
            Page::Runtime if self.selected.is_some() && self.state.engine.is_some() => {
                self.send(Action::Inspect(self.selected.clone().unwrap()));
            }
            Page::Savings => self.send(Action::Projects),
            _ => self.send(Action::Refresh),
        }
    }

    fn warning(&mut self, message: String) {
        self.notice = Some(Notice {
            message,
            warning: true,
        });
    }

    fn complete(&mut self, reply: Reply) {
        if self.state.engine != reply.state.engine {
            self.target_version.clear();
        }
        self.state = reply.state;
        if let Some(tray) = &self.tray {
            tray.update(
                self.state.processes.as_ref().map_or(0, |p| p.running.len()),
                self.state.dashboard.as_ref().map_or(0, |d| d.rows.len()),
            );
        }
        let Some(outcome) = reply.outcome else { return };
        let operation = self.busy.take().unwrap_or("操作");
        let modifying = std::mem::take(&mut self.changing);
        if modifying && matches!(outcome, Ok(Outcome::Success(_) | Outcome::Installed)) {
            self.failures.remove(operation);
        }
        let mut alert = None;
        match outcome {
            Ok(Outcome::Ready) => {}
            Ok(Outcome::Selected(id)) => self.selected = Some(id),
            Ok(Outcome::Preview(p)) => self.dialog = Some(Dialog::Host(p)),
            Ok(Outcome::Installed) => {
                self.page = Page::Hosts;
                self.notice = Some(Notice {
                    message: "引擎已安装，请选择要接入的宿主。".into(),
                    warning: false,
                });
            }
            Ok(Outcome::Success(message)) => {
                self.notice = Some(Notice {
                    message,
                    warning: false,
                });
            }
            Ok(Outcome::Warning(message)) => {
                alert = Some(format!("{operation}未完全成功，请打开应用查看详情"));
                self.warning(message);
            }
            Err(error) => {
                if modifying {
                    alert = Some(format!("{operation}未完成，请打开应用查看详情"));
                }
                self.warning(format!("{operation}失败 · {error:#}"));
            }
        }
        if let Some(message) = alert
            && self.failures.insert(operation)
        {
            platform::notify(&message);
        }
        if self.state.doctor.is_some() {
            let issues: HashSet<_> = self.state.host_issues().into_iter().collect();
            let new: Vec<_> = issues.difference(&self.notified).cloned().collect();
            if !new.is_empty() {
                platform::notify(&format!("请检查 {} 的全局配置", new.join("、")));
            }
            self.notified = issues;
        }
        if let Some(d) = &self.state.dashboard
            && self.selected.as_ref().is_none_or(|id| d.row(id).is_none())
        {
            self.selected = d.rows.first().map(|r| r.project.worktree_id.clone());
        }
    }

    pub fn quit(&mut self, ctx: &egui::Context) {
        if self.changing {
            self.warning("正在写入配置或替换引擎，请在操作结束后退出。".into());
            ctx.send_viewport_cmd(ViewportCommand::Visible(true));
            return;
        }
        self.quitting = true;
        ctx.send_viewport_cmd(ViewportCommand::Close);
    }
}

impl eframe::App for Desktop {
    fn logic(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        while let Ok(reply) = self.replies.try_recv() {
            self.complete(reply);
        }
        let close = ctx.input(|i| i.viewport().close_requested());
        let hide = ctx.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND, egui::Key::W));
        if !self.quitting && (close || hide) {
            if self.tray.is_some() {
                if close {
                    ctx.send_viewport_cmd(ViewportCommand::CancelClose);
                }
                ctx.send_viewport_cmd(ViewportCommand::Visible(false));
            } else if self.changing && close {
                ctx.send_viewport_cmd(ViewportCommand::CancelClose);
            } else if hide {
                self.quit(ctx);
            }
        }
        while let Some(action) = self
            .tray
            .as_ref()
            .and_then(|tray| tray.events.try_recv().ok())
        {
            if action == TrayAction::Quit {
                self.quit(ctx);
                break;
            }
            ctx.send_viewport_cmd(ViewportCommand::Visible(true));
            ctx.send_viewport_cmd(ViewportCommand::Minimized(false));
            ctx.send_viewport_cmd(ViewportCommand::Focus);
            if self.dialog.is_none() {
                if action == TrayAction::Projects {
                    self.navigate(Page::Savings);
                } else {
                    self.refresh();
                }
            }
        }
        // A foreground refresh picks up work done while another app was active.
        // Leave the most recent action result visible until the user dismisses it.
        if !self.quitting
            && self.busy.is_none()
            && self.dialog.is_none()
            && self.notice.is_none()
            && matches!(self.page, Page::Overview | Page::Savings | Page::Runtime)
            && ctx.input(|i| {
                i.events
                    .iter()
                    .any(|e| matches!(e, egui::Event::WindowFocused(true)))
            })
        {
            self.send(Action::Projects);
        }
        if ctx.input(|i| i.modifiers.command && i.key_pressed(egui::Key::Q)) {
            self.quit(ctx);
        }
        if ctx.input(|i| i.modifiers.command && i.key_pressed(egui::Key::R))
            && self.dialog.is_none()
        {
            self.refresh();
        }
    }

    fn ui(&mut self, ui: &mut egui::Ui, _: &mut eframe::Frame) {
        views::render(ui, self);
    }
}
