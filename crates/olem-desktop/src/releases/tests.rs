use super::*;

fn sample() -> ReleaseCatalog {
    ReleaseCatalog {
        entries: (1..=8)
            .rev()
            .map(|n| Release {
                version: format!("0.1.{n}"),
                prerelease: n == 8,
                published_at: None,
                notes: Some(format!("第 {n} 版更新说明")),
            })
            .collect(),
        next_offset: None,
    }
}

#[test]
fn cache_expires_one_hour_after_check_and_keeps_notes() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let at = Utc::now();
    Cache::write(tmp.path(), at, &sample())?;
    let cache = Cache::read(tmp.path())?.unwrap();
    assert_eq!(cache.catalog, sample());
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
    Ok(())
}

fn run_worker(
    root: &Path,
    load: impl FnMut(ReleaseCatalog, usize) -> Result<ReleaseCatalog> + Send + 'static,
) -> (Updates, Receiver<()>) {
    let (send, requests) = mpsc::channel();
    let (out, events) = mpsc::channel();
    let (notify, wakes) = mpsc::channel();
    let waker = Waker::new(move || {
        let _ = notify.send(());
    });
    let root = root.to_owned();
    thread::spawn(move || worker(root, requests, out, waker, load));
    (
        Updates {
            requests: Some(send),
            events: Some(events),
            ..Default::default()
        },
        wakes,
    )
}

fn pump(updates: &mut Updates, wakes: &Receiver<()>, ready: impl Fn(&Updates) -> bool) {
    while !ready(updates) {
        wakes.recv_timeout(Duration::from_secs(5)).unwrap();
        updates.receive();
    }
}

#[test]
fn startup_checks_once_reopens_from_cache_and_manual_failures_preserve_results() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let (mut updates, wakes) = run_worker(tmp.path(), |catalog, count| {
        assert_eq!(count, 5);
        assert_eq!(catalog, ReleaseCatalog::default());
        Ok(sample())
    });
    pump(&mut updates, &wakes, |u| u.catalog.is_some());
    assert_eq!(updates.latest().unwrap().version, "0.1.7");
    assert_eq!(updates.rows().len(), 5);
    let checked = updates.checked_at;
    drop(updates);

    let (mut reopened, wakes) = run_worker(tmp.path(), |catalog, count| {
        if count == 10 {
            assert_eq!(catalog, sample());
            return Ok(catalog);
        }
        anyhow::bail!("网络不可用")
    });
    pump(&mut reopened, &wakes, |u| u.catalog.is_some());
    assert!(reopened.pending.is_none());
    assert_eq!(reopened.checked_at, checked);
    assert!(reopened.has_more());
    reopened.request(Request::More);
    pump(&mut reopened, &wakes, |u| u.pending.is_none());
    assert_eq!(reopened.rows().len(), 8);
    assert!(!reopened.has_more());
    assert_eq!(reopened.checked_at, checked);
    reopened.request(Request::Check);
    pump(&mut reopened, &wakes, |u| u.pending.is_none());
    assert_eq!(reopened.error.as_deref(), Some("网络不可用"));
    assert_eq!(reopened.rows().len(), 8);
    assert_eq!(Cache::read(tmp.path())?.unwrap().catalog, sample());
    Ok(())
}

#[test]
fn simultaneous_timer_and_manual_check_use_one_request() -> Result<()> {
    let (send, requests) = mpsc::channel();
    let (out, events) = mpsc::channel();
    let mut updates = Updates {
        requests: Some(send),
        events: Some(events),
        ..Default::default()
    };
    out.send(Event::Due)?;
    updates.request(Request::Check);
    updates.receive();
    assert_eq!(requests.try_recv()?, Request::Check);
    assert!(requests.try_recv().is_err());
    out.send(Event::Error("请求受限".into()))?;
    updates.receive();
    assert!(updates.pending.is_none());
    assert!(requests.try_recv().is_err());
    out.send(Event::Due)?;
    updates.receive();
    assert_eq!(requests.try_recv()?, Request::Check);
    assert_eq!(updates.progress, Progress::Idle);
    Ok(())
}

#[test]
fn expired_cache_is_refreshed_and_lookup_is_independent_of_home() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let at = Utc::now() - chrono::Duration::hours(2);
    Cache::write(tmp.path(), at, &sample())?;
    let (mut updates, wakes) = run_worker(tmp.path(), |_, _| {
        let mut new = sample();
        new.entries[0].prerelease = false;
        Ok(new)
    });
    pump(&mut updates, &wakes, |u| {
        u.checked_at.is_some_and(|t| t > at)
    });
    assert_eq!(updates.latest().unwrap().version, "0.1.8");
    updates.query = "  V0.1.1 ".into();
    assert_eq!(updates.rows()[0].version, "0.1.1");
    assert!(updates.lookup(&updates.rows()).is_none());
    updates.query = "v0.1.0".into();
    let wanted = updates.lookup(&updates.rows()).unwrap();
    assert_eq!(wanted.tag(), "v0.1.0");
    let mut found = sample().entries.pop().unwrap();
    found.version = wanted.to_string();
    updates.lookup_result = Some((wanted.to_string(), Ok(found)));
    assert_eq!(updates.rows()[0].version, "0.1.0");
    updates.query = "0.1.".into();
    assert!(updates.lookup(&updates.rows()).is_none());
    assert_eq!(updates.rows().len(), 8);
    assert_eq!(updates.latest().unwrap().version, "0.1.8");
    Ok(())
}
