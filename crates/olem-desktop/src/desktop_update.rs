use anyhow::{Context, Result, bail, ensure};
use chrono::{DateTime, Utc};
use cpui::Waker;
use olem_cli::update::{SemVer, release_triple};
use olem_desktop::release_api::{Request, https_origin};
use serde::Deserialize;
use std::{
    sync::mpsc::{self, Receiver, TryRecvError},
    thread,
};

const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Release {
    pub version: String,
    pub release_notes: String,
    #[serde(with = "chrono::serde::ts_seconds")]
    pub published_at: DateTime<Utc>,
    pub asset: Asset,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Asset {
    target: String,
    pub file_name: String,
    pub url: String,
    pub size: u64,
    pub sha256: String,
}

pub enum DesktopUpdate {
    Idle,
    Checking(Receiver<Result<Option<Release>>>),
    Current,
    Available(Release),
    Failed(String),
}

impl DesktopUpdate {
    pub fn request(&mut self, waker: Waker) {
        if matches!(self, Self::Checking(_)) {
            return;
        }
        let (tx, rx) = mpsc::channel();
        *self = match thread::Builder::new().spawn(move || {
            let _ = tx.send(check());
            waker.wake();
        }) {
            Ok(_) => Self::Checking(rx),
            Err(e) => Self::Failed(format!("无法启动更新检查。{e}")),
        };
    }

    pub fn receive(&mut self) -> bool {
        let Self::Checking(rx) = self else {
            return false;
        };
        *self = match rx.try_recv() {
            Err(TryRecvError::Empty) => return false,
            Err(TryRecvError::Disconnected) => Self::Failed("更新检查意外中断，请重试。".into()),
            Ok(Err(e)) => Self::Failed(format!("{e:#}")),
            Ok(Ok(None)) => Self::Current,
            Ok(Ok(Some(release))) => Self::Available(release),
        };
        true
    }
}

fn check() -> Result<Option<Release>> {
    let target = release_triple()?;
    ensure!(
        target.ends_with("-apple-darwin") || target.ends_with("-pc-windows-msvc"),
        "当前系统没有可用的桌面安装包"
    );
    let body = Request::DesktopUpdate(target).get()?;
    parse_response(&body, VERSION, target)
}

fn parse_response(body: &[u8], current: &str, target: &str) -> Result<Option<Release>> {
    let response: serde_json::Value = serde_json::from_slice(body).context("无法读取更新信息")?;
    match response["updateAvailable"].as_bool() {
        Some(false) => return Ok(None),
        Some(true) => (),
        None => bail!("更新服务未返回有效的检查结果"),
    }
    let release: Release = serde_json::from_value(response).context("客户端更新信息不完整")?;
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
    Ok(Some(release))
}

#[cfg(test)]
pub(crate) mod tests;
