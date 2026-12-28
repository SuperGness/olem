use super::*;
use serde_json::{Value, json};

const MAC: &str = "aarch64-apple-darwin";

fn response_for(version: &str, target: &str, suffix: &str) -> Value {
    let file = format!("olem-desktop-v{version}-{target}{suffix}");
    let sha = "ab12".repeat(16);
    json!({
        "updateAvailable": true,
        "version": version,
        "releaseNotes": "支持手动检查客户端更新。\n改进了宿主版本的显示。",
        "publishedAt": 1798020000,
        "asset": {
            "target": target,
            "fileName": file,
            "url": format!("https://downloads.example.org/olem-desktop/desktop-v{version}/{sha}/{file}"),
            "size": 15_243_616,
            "sha256": sha,
        }
    })
}

fn response(target: &str, suffix: &str) -> Value {
    response_for("0.1.2", target, suffix)
}

fn parse(value: Value, target: &str) -> Result<Option<Release>> {
    parse_response(&serde_json::to_vec(&value)?, "0.1.1", target)
}

fn sample_for(target: &str) -> Release {
    let suffix = if target.ends_with("-apple-darwin") {
        ".dmg"
    } else {
        "-setup.exe"
    };
    parse(response(target, suffix), target).unwrap().unwrap()
}

pub(crate) fn sample() -> Release {
    sample_for(MAC)
}

fn sample_version(version: &str) -> Release {
    parse(response_for(version, MAC, ".dmg"), MAC)
        .unwrap()
        .unwrap()
}

#[test]
fn reads_matching_installers_and_manual_notes() -> Result<()> {
    assert!(parse(json!({"updateAvailable": false}), MAC)?.is_none());
    for (target, suffix) in [
        (MAC, ".dmg"),
        ("x86_64-apple-darwin", ".dmg"),
        ("aarch64-pc-windows-msvc", "-setup.exe"),
        ("x86_64-pc-windows-msvc", "-setup.exe"),
    ] {
        let release = parse(response(target, suffix), target)?.unwrap();
        assert_eq!(release.published_at.timestamp(), 1798020000);
        assert_eq!(release.version, "0.1.2");
        assert_eq!(release.asset.size, 15_243_616);
        assert!(release.release_notes.contains("改进了宿主版本的显示。"));
        assert!(release.asset.url.ends_with(&release.asset.file_name));
    }
    Ok(())
}

#[test]
fn rejects_invalid_updates_before_offering_a_download() {
    let valid = response(MAC, ".dmg");
    for current in ["0.1.2", "0.1.10"] {
        assert!(parse_response(valid.to_string().as_bytes(), current, MAC).is_err());
    }
    assert!(parse(json!({"updateAvailable": true}), MAC).is_err());
    assert!(parse(json!({"error": "offline"}), MAC).is_err());
    assert!(parse(valid.clone(), "x86_64-apple-darwin").is_err());
    assert!(parse(response(MAC, "-setup.exe"), MAC).is_err());
    for origin in [
        "http://example.org",
        "file:///tmp",
        "https://",
        "https://user@example.org",
        "https://example.org?redirect=",
        "https://example.org\n--foo",
    ] {
        let mut bad = valid.clone();
        let url = bad["asset"]["url"].as_str().unwrap();
        bad["asset"]["url"] = json!(url.replace("https://downloads.example.org", origin));
        assert!(parse(bad, MAC).is_err(), "{origin}");
    }
    for (field, invalid) in [
        ("sha256", json!("0".repeat(64))),
        ("size", json!(0)),
        ("target", json!("x86_64-apple-darwin")),
        ("fileName", json!("other.dmg")),
    ] {
        let mut bad = valid.clone();
        bad["asset"][field] = invalid;
        assert!(parse(bad, MAC).is_err(), "{field}");
    }
}

#[test]
fn cache_expires_one_hour_after_check_and_invalidates_on_version_change() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let at = Utc::now();
    let release = sample();
    Cache::write_for(tmp.path(), "0.1.1", MAC, at, Some(&release))?;
    let cache = Cache::read_for(tmp.path(), "0.1.1", MAC)?.unwrap();
    assert_eq!(cache.release.as_ref(), Some(&release));
    assert_eq!(cache.remaining(at), Duration::from_secs(3600));
    assert_eq!(
        cache.remaining(at + chrono::Duration::minutes(55)),
        Duration::from_secs(300)
    );
    assert_eq!(
        cache.remaining(at + chrono::Duration::hours(1)),
        Duration::ZERO
    );
    assert_eq!(
        cache.remaining(at - chrono::Duration::seconds(1)),
        Duration::ZERO
    );
    assert!(Cache::read_for(tmp.path(), "0.1.2", MAC)?.is_none());
    assert!(Cache::read_for(tmp.path(), "0.1.1", "x86_64-apple-darwin")?.is_none());
    Cache::write_for(tmp.path(), "0.1.2", MAC, at, Some(&release))?;
    assert!(Cache::read_for(tmp.path(), "0.1.2", MAC)?.is_none());
    Ok(())
}

fn run_worker(
    root: &Path,
    current: &str,
    load: impl FnMut(CheckKind) -> Result<Option<Release>> + Send + 'static,
) -> (DesktopUpdate, Receiver<()>) {
    let (send, requests) = mpsc::channel();
    let (out, events) = mpsc::channel();
    let (notify, wakes) = mpsc::channel();
    let waker = Waker::new(move || {
        let _ = notify.send(());
    });
    let root = root.to_owned();
    let current = current.to_owned();
    thread::spawn(move || worker(root, current, requests, out, waker, load));
    (
        DesktopUpdate {
            requests: Some(send),
            events: Some(events),
            ..Default::default()
        },
        wakes,
    )
}

fn pump(update: &mut DesktopUpdate, wakes: &Receiver<()>, ready: impl Fn(&DesktopUpdate) -> bool) {
    while !ready(update) {
        wakes.recv_timeout(Duration::from_secs(5)).unwrap();
        update.receive();
    }
}

#[test]
fn startup_checks_once_reopens_from_cache_and_manual_failures_preserve_results() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let target = release_triple()?;
    let expected = supported_target(target).then(|| sample_for(target));
    let expected_for_worker = expected.clone();
    let (mut update, wakes) = run_worker(tmp.path(), "0.1.1", move |kind| {
        assert_eq!(kind, CheckKind::Auto);
        Ok(expected_for_worker.clone())
    });
    pump(&mut update, &wakes, |u| u.checked_at.is_some());
    assert_eq!(update.available(), expected.as_ref());
    let checked = update.checked_at;
    drop(update);

    let (mut reopened, wakes) = run_worker(tmp.path(), "0.1.1", |kind| {
        assert_eq!(kind, CheckKind::Manual);
        anyhow::bail!("网络不可用")
    });
    pump(&mut reopened, &wakes, |u| u.checked_at.is_some());
    assert!(!reopened.is_checking());
    assert_eq!(reopened.checked_at, checked);
    assert_eq!(reopened.available(), expected.as_ref());
    reopened.request();
    pump(&mut reopened, &wakes, |u| !u.is_checking());
    assert_eq!(reopened.error.as_deref(), Some("网络不可用"));
    assert_eq!(reopened.available(), expected.as_ref());
    assert_eq!(Cache::read(tmp.path(), "0.1.1")?.unwrap().release, expected);
    Ok(())
}

#[test]
fn simultaneous_timer_and_manual_check_use_one_request() -> Result<()> {
    let mut update = DesktopUpdate::default();
    let (out, requests) = update.test_channel();
    out.send(Event::Due)?;
    update.request();
    update.receive();
    assert_eq!(requests.try_recv()?, CheckKind::Manual);
    assert!(requests.try_recv().is_err());
    out.send(Event::Error("请求受限".into()))?;
    update.receive();
    assert!(!update.is_checking());
    assert!(requests.try_recv().is_err());
    out.send(Event::Due)?;
    update.receive();
    assert_eq!(requests.try_recv()?, CheckKind::Auto);
    Ok(())
}

#[test]
fn dismiss_hides_only_dismissed_version_until_newer_or_revealed() -> Result<()> {
    let mut update = DesktopUpdate::default();
    let (out, _requests) = update.test_channel();
    let now = Utc::now();
    let first = sample();
    out.send(Event::Checked {
        release: Some(first.clone()),
        checked_at: now,
        warning: None,
    })?;
    update.receive();
    assert_eq!(update.banner_release(), Some(&first));
    update.dismiss();
    assert!(update.banner_release().is_none());
    assert_eq!(update.available(), Some(&first));

    out.send(Event::Checked {
        release: Some(first.clone()),
        checked_at: now,
        warning: None,
    })?;
    update.receive();
    assert!(update.banner_release().is_none());

    update.reveal();
    assert_eq!(update.banner_release(), Some(&first));

    update.dismiss();
    update.request();
    assert_eq!(update.banner_release(), Some(&first));

    update.dismiss();
    let newer = sample_version("0.1.3");
    out.send(Event::Checked {
        release: Some(newer.clone()),
        checked_at: now,
        warning: None,
    })?;
    update.receive();
    assert_eq!(update.banner_release(), Some(&newer));

    update.notes_open = true;
    out.send(Event::Checked {
        release: None,
        checked_at: now,
        warning: None,
    })?;
    update.receive();
    assert!(update.available().is_none());
    assert!(update.dismissed.is_none());
    assert!(!update.notes_open);
    Ok(())
}
