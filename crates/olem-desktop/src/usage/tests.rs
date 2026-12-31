use super::*;
use chrono::Local;
use olem_cli::projects::Projects;
use olem_proto::RepoIdentity;
use olem_store::StoreHandle;
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use std::fs;
use std::path::Path;

// All paths, including source logs and the project index, are test-local.
fn repo(dir: &Path, id: &str) -> Result<RepoIdentity> {
    let worktree_root = dir.join(id);
    fs::create_dir_all(worktree_root.join(".git"))?;
    Ok(RepoIdentity {
        worktree_root: olem_proto::try_normalize_canon_path(&worktree_root)?,
        common_dir: dir.join("shared.git"),
        git_dir: worktree_root.join(".git"),
        repo_id: "shared".into(),
        worktree_id: id.into(),
        is_git_repo: true,
        is_linked_worktree: id != "a",
    })
}

fn projects(repos: &[&RepoIdentity]) -> Projects {
    Projects {
        repos: repos.iter().map(|r| (*r).clone()).collect(),
        issues: Vec::new(),
    }
}

fn noon(day: NaiveDate) -> chrono::DateTime<Local> {
    day.and_hms_opt(12, 0, 0)
        .unwrap()
        .and_local_timezone(Local)
        .single()
        .unwrap()
}

fn single(day: NaiveDate) -> DateRange {
    DateRange::Between {
        start: day,
        end: day,
    }
}

#[tokio::test]
async fn worktree_totals_round_after_aggregation_and_preserve_signed_history() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let a = repo(tmp.path(), "a")?;
    let b = repo(tmp.path(), "b")?;
    fs::create_dir_all(a.olem_data_dir())?;
    StoreHandle::open(a.db_path())?.shutdown().await;
    let db = Connection::open(a.db_path())?;
    let today = Local::now().date_naive();
    let yesterday = today.pred_opt().unwrap();
    db.execute(
        "UPDATE telemetry_history SET complete_from=?1",
        [yesterday.to_string()],
    )?;
    for (day, project, name, saved, raw, folded) in [
        (yesterday, "a", "explore", 5, 0, 0),
        (today, "a", "explore", 5, 10, 4),
        (today, "a", "exec", 0, 5, 8),
        (today, "a", olem_store::SPILL_READ_TOOL, 0, 13, 13),
        (today, "b", "explore", 3, 0, 0),
        (today, "unregistered", "explore", 9000, 0, 0),
    ] {
        db.execute(
            "INSERT INTO telemetry_events(ts_ms,worktree_id,tool,saved_read_bytes,raw_bytes,folded_bytes,detail)
             VALUES (?1,?2,?3,?4,?5,?6,'private detail')",
            params![noon(day).timestamp_millis(), project, name, saved, raw, folded],
        )?;
    }
    db.execute("DELETE FROM telemetry_events", [])?;
    let path = tmp.path().join("history.db");
    let mut history = History::open(&path)?;
    for _ in 0..2 {
        let snapshot = history.sync(projects(&[&a, &b]), vec![])?;
        let report = snapshot.report(single(today))?;
        let machine = snapshot.machine_report(single(today))?;
        assert!(machine.projects.is_empty());
        assert_eq!(machine.totals.net_saved_tokens, report.totals.net_saved_tokens);
        assert_eq!(machine.daily.len(), report.daily.len());
        let roots = snapshot.online_roots();
        assert!(roots.contains(&a.worktree_root) && roots.contains(&b.worktree_root));
        assert_eq!(report.totals.net_saved_tokens, Some(-1));
        let explore = report
            .tools
            .iter()
            .find(|t| t.name == "olem_explore")
            .unwrap();
        assert_eq!(explore.net_saved_bytes, Some(1));
        assert_eq!(explore.calls, None);
        assert_eq!(
            report
                .tools
                .iter()
                .filter_map(|t| t.net_saved_bytes)
                .sum::<i128>(),
            -2
        );
        assert_eq!(report.totals.savings_coverage, Coverage::Complete);
        let local = report.totals.local.unwrap();
        assert_eq!((local.total_saved_bytes, local.net_saved_bytes), (14, -2));
        assert_eq!((local.expanded_log_bytes, local.spill_read_bytes), (3, 13));
        assert_eq!(local.by_tool["explore"].events, 2);
        assert_eq!(report.projects[0].totals.net_saved_tokens, Some(-2));
        assert_eq!(report.projects[1].totals.net_saved_tokens, Some(1));
        assert_eq!(report.previous.unwrap().net_saved_tokens, Some(2));
        assert_eq!(report.totals.calls, None);
        let all = snapshot.report(DateRange::All)?;
        assert_eq!(all.daily.len(), 2);
        assert_eq!(all.totals.net_saved_tokens, Some(1));
        assert!(all.previous.is_none());
    }
    drop(history);
    let mut history = History::open(&path)?;
    assert_eq!(history.snapshot()?.report(DateRange::All)?.daily.len(), 2);
    let offline = history
        .sync(Projects::default(), vec![])?
        .report(DateRange::All)?;
    assert!(offline.projects.iter().all(|p| !p.online));
    assert_eq!(offline.totals.net_saved_tokens, Some(1));
    history.clear(single(yesterday))?;
    let snapshot = history.sync(projects(&[&a, &b]), vec![])?;
    assert!(snapshot.report(single(today))?.previous.is_none());
    assert!(snapshot.report(single(yesterday))?.totals.local.is_none());
    assert_eq!(snapshot.report(DateRange::All)?.daily.len(), 1);
    Ok(())
}

#[test]
fn complete_days_without_events_are_zero_but_cleared_days_stay_empty() -> Result<()> {
    let today = Local::now().date_naive();
    let yesterday = today.pred_opt().unwrap();
    let mut snap = Snapshot::default();
    snap.projects.insert(
        "p".into(),
        ProjectData {
            id: "p".into(),
            repo: "r".into(),
            path: "/p".into(),
            online: true,
            complete_from: Some(yesterday),
            through: Some(today),
            days: BTreeMap::new(),
        },
    );
    snap.cleared.push((today, today));
    let report = snap.report(DateRange::last_days(today, 3)?)?;
    assert_eq!(report.daily.len(), 1);
    assert_eq!(report.daily[0].date, yesterday);
    assert_eq!(report.daily[0].totals.net_saved_tokens, Some(0));
    Ok(())
}

#[tokio::test]
async fn older_cli_backfill_does_not_duplicate_on_upgrade_or_after_clear() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let project = repo(tmp.path(), "a")?;
    fs::create_dir_all(project.olem_data_dir())?;
    let db = Connection::open(project.db_path())?;
    db.execute_batch(
        "CREATE TABLE telemetry_events (id INTEGER PRIMARY KEY AUTOINCREMENT, ts_ms INTEGER,
             worktree_id TEXT, tool TEXT, saved_read_bytes INTEGER, raw_bytes INTEGER,
             folded_bytes INTEGER, redaction_count INTEGER, detail TEXT);
         INSERT INTO telemetry_events VALUES(NULL,unixepoch()*1000,'a','tool',7,0,0,0,'');",
    )?;
    let path = tmp.path().join("history.db");
    let mut history = History::open(&path)?;
    for _ in 0..2 {
        let snapshot = history.sync(projects(&[&project]), vec![])?;
        let report = snapshot.report(DateRange::All)?;
        assert_eq!(report.totals.local.unwrap().net_saved_bytes, 7);
        assert_eq!(report.totals.savings_coverage, Coverage::Partial);
        assert_eq!(report.issues[0].kind, "legacy");
    }
    db.execute_batch(
        "INSERT INTO telemetry_events VALUES(NULL,unixepoch()*1000,'a','tool',6,0,0,0,'');",
    )?;
    let store = StoreHandle::open(project.db_path())?;
    store.record_telemetry("a", "tool", 4, 0, 0, 0, "").await?;
    store.shutdown().await;
    // The trigger has already captured the legacy bucket when retention runs.
    db.execute("DELETE FROM telemetry_events WHERE id <= 2", [])?;
    let report = history
        .sync(projects(&[&project]), vec![])?
        .report(DateRange::All)?;
    assert_eq!(report.totals.local.unwrap().net_saved_bytes, 17);
    history.clear(DateRange::All)?;
    drop(history);
    let mut history = History::open(&path)?;
    let report = history
        .sync(projects(&[&project]), vec![])?
        .report(DateRange::All)?;
    assert!(report.totals.local.is_none());
    assert_eq!(
        db.query_row("SELECT count(*) FROM telemetry_events", [], |r| r
            .get::<_, i64>(0))?,
        1
    );
    Ok(())
}

fn write_events(file: &Path, events: &[Value]) -> Result<()> {
    let lines: Vec<_> = events.iter().map(Value::to_string).collect();
    fs::write(file, lines.join("\n"))?;
    Ok(())
}

#[test]
fn structured_calls_are_counted_per_host_tool_and_worktree() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let a = repo(tmp.path(), "a")?;
    let b = repo(tmp.path(), "b")?;
    let dirs = [JsonlHost::Claude, JsonlHost::Codex, JsonlHost::Pi]
        .map(|host| (logs::Source::Jsonl(host), tmp.path().join(host.name())))
        .to_vec();
    for (_, path) in &dirs {
        fs::create_dir_all(path)?;
    }
    let today = Local::now().date_naive();
    let yesterday = today.pred_opt().unwrap();
    let time = noon(today).to_rfc3339();
    let before = noon(yesterday).to_rfc3339();
    let codex = dirs[1].1.join("rollout-test.jsonl");
    let mut events = vec![
        json!({"type":"session_meta","payload":{"cwd":a.worktree_root}}),
        json!({"timestamp":time,"type":"response_item","payload":{"type":"function_call","name":"exec_command","call_id":"id1","arguments":{"cmd":"olem exec cargo test --root irrelevant"}}}),
        json!({"timestamp":time,"type":"response_item","payload":{"type":"function_call","name":"mcp__magpie__call_tool","call_id":"id2","arguments":json!({"name":"olem__olem_explore","arguments":json!({"cwd":b.worktree_root,"pattern":"sensitive marker"}).to_string()}).to_string()}}),
        json!({"timestamp":before,"type":"event_msg","payload":{"type":"token_count"}}),
    ];
    events.push(events[1].clone());
    write_events(&codex, &events)?;
    write_events(
        &dirs[0].1.join("session.jsonl"),
        &[json!({
        "timestamp":time,"type":"assistant","cwd":a.worktree_root,"message":{
            "content":[{"type":"tool_use","name":"mcp__olem__olem_apply","input":{}},
                       {"type":"tool_use","name":"Bash","input":{"command":"cargo test"}},
                       {"type":"text","text":"olem verify"}]}})],
    )?;
    write_events(
        &dirs[2].1.join("session.jsonl"),
        &[
            json!({"type":"session","cwd":a.worktree_root}),
            json!({"type":"message","message":{"role":"assistant","timestamp":noon(today).timestamp_millis(),
            "content":[{"type":"toolCall","name":"olem_verify","arguments":{}}]}}),
        ],
    )?;
    let path = tmp.path().join("desktop.db");
    let mut history = History::open(&path)?;
    for _ in 0..2 {
        let snapshot = history.sync(projects(&[&a, &b]), dirs.clone())?;
        let report = snapshot.report(single(today))?;
        assert_eq!(report.totals.calls, Some(4));
        let count = |id: &str| report.tools.iter().find(|v| v.name == id).unwrap().calls;
        for name in ["olem_verify", "olem_exec", "olem_explore", "olem_apply"] {
            assert_eq!(count(name), Some(1));
        }
        assert_eq!(
            report
                .tools
                .iter()
                .filter_map(|tool| tool.calls)
                .sum::<usize>(),
            4
        );
        assert_eq!(report.totals.by_host["codex"], 2);
        assert_eq!(report.totals.by_host["claude"], 1);
        assert_eq!(report.projects[0].totals.calls, Some(3));
        assert_eq!(report.projects[1].totals.calls, Some(1));
        assert_eq!(report.hosts[1].share, Some(0.5));
        assert_eq!(report.totals.savings_coverage, Coverage::Missing);
        assert!(!a.db_path().exists());
        let earlier = snapshot.report(single(yesterday))?;
        assert_eq!(earlier.hosts[1].calls, Some(0));
        assert_eq!(earlier.hosts[0].calls, None);
    }
    history.clear(single(today))?;
    events.push(json!({"timestamp":time,"type":"response_item","payload":{"type":"function_call","name":"olem_impact","arguments":{}}}));
    write_events(&codex, &events)?;
    let snapshot = history.sync(projects(&[&a, &b]), dirs)?;
    assert!(snapshot.report(single(today))?.totals.calls.is_none());
    assert_eq!(snapshot.report(single(yesterday))?.hosts[1].calls, Some(0));
    drop(history);
    assert!(!String::from_utf8_lossy(&fs::read(path)?).contains("sensitive marker"));
    Ok(())
}

#[test]
fn pi_proxy_requests_refresh_cached_counts_and_keep_the_inner_workspace() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let a = repo(tmp.path(), "a")?;
    let b = repo(tmp.path(), "b")?;
    let dir = tmp.path().join("sessions");
    fs::create_dir(&dir)?;
    let today = Local::now().date_naive();
    let before = today.pred_opt().unwrap();
    let args = json!({"cwd":b.worktree_root, "symbols":["private-symbol"]});
    let request = |id: &str, name: &str, arguments: Value| json!({"type":"toolCall","id":id,"name":name,"arguments":arguments});
    let calls = [
        request("a", "mcp", json!({"tool":"olem_impact","args":args})),
        request("b", "mcp__olem", json!({"tool":"olem_impact","args":{}})),
        request(
            "c",
            "mcp",
            json!({"server":"olem","tool":"olem_impact","args":args.to_string()}),
        ),
        request("script", "mcp", json!({"tool":"olem_impact","args":{}})),
        request("other", "mcp", json!({"tool":"olem_impact","args":{}})),
    ];
    let events = [
        json!({"type":"session","cwd":a.worktree_root}),
        json!({"type":"message","timestamp":noon(before),"message":{"role":"assistant","content":calls}}),
        json!({"type":"message","timestamp":noon(today),"message":{"role":"toolResult",
        "toolName":"mcp","toolCallId":"other","details":{"mode":"call","server":"other"}}}),
        json!({"type":"message","timestamp":noon(today),"message":{"role":"toolResult",
        "toolName":"mcp","toolCallId":"script","details":{"mode":"script_tool","tool":"olem_impact"}}}),
        json!({"type":"message","timestamp":noon(today),"message":{"role":"toolResult",
        "toolName":"mcp","toolCallId":"a","nestedCalls":{"calls":[
            {"name":"mcp__olem__olem_impact","id":"a/1","arguments":args,"status":"ok"}
        ]}}}),
        json!({"type":"message","timestamp":noon(today),"message":{"role":"assistant","content":[
            calls[0], request("d","mcp__olem__olem_explore",json!({})),
            request("broken","mcp",json!({"tool":"olem_impact","args":"{"})),
        ]}}),
    ];
    write_events(&dir.join("session.jsonl"), &events)?;
    let path = tmp.path().join("history.db");
    let mut history = History::open(&path)?;
    let sync = |h: &mut History| {
        h.sync(
            projects(&[&a, &b]),
            vec![(logs::Source::Jsonl(JsonlHost::Pi), dir.clone())],
        )
    };
    sync(&mut history)?;
    // 日志没有变动，旧版只缓存了原生调用。
    Connection::open(&path)?.execute_batch(
        "UPDATE log_files SET stamp='git-roots'||substr(stamp,instr(stamp, ':'));
         UPDATE log_days SET calls='{}', usage='{}' WHERE day=(SELECT min(day) FROM log_days);",
    )?;
    for _ in 0..2 {
        let snapshot = sync(&mut history)?;
        let report = snapshot.report(single(before))?;
        assert_eq!(report.totals.by_host["pi"], 3);
        assert_eq!(report.projects[0].totals.calls, Some(1));
        assert_eq!(report.projects[1].totals.calls, Some(2));
        let impact = report
            .tools
            .iter()
            .find(|t| t.name == "olem_impact")
            .unwrap();
        assert_eq!(impact.by_host["pi"], 3);
        assert_eq!(report.hosts[0].malformed, 1);
        assert_eq!(snapshot.report(single(today))?.totals.calls, Some(1));
    }
    history.clear(single(before))?;
    assert_eq!(
        sync(&mut history)?.report(DateRange::All)?.totals.calls,
        Some(1)
    );
    drop(history);
    assert!(!String::from_utf8_lossy(&fs::read(path)?).contains("private-symbol"));
    Ok(())
}

#[test]
fn codex_completed_requests_refresh_old_counts_and_keep_the_original_request_day() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let a = repo(tmp.path(), "a")?;
    let b = repo(tmp.path(), "b")?;
    let dir = tmp.path().join("sessions");
    fs::create_dir(&dir)?;
    let file = dir.join("rollout-test.jsonl");
    let today = Local::now().date_naive();
    let yesterday = today.pred_opt().unwrap();
    let time = noon(today).to_rfc3339();
    let before = noon(yesterday);
    let completed = |id: &str, server: &str, tool: &str, args: Value| {
        json!({"timestamp":time, "type":"event_msg", "payload":{"type":"item_completed",
            "item":{"type":"McpToolCall", "id":id, "server":server, "tool":tool,
            "arguments":args, "status":"completed", "result":{"tool":"olem_apply"}}}})
    };
    let mut previous = completed("previous", "olem", "olem_verify", json!({}));
    previous["payload"]["started_at_ms"] = json!(before.timestamp_millis());
    let mut started = completed("started", "olem", "olem_verify", json!({}));
    started["payload"]["type"] = json!("item_started");
    let mut failed = completed("failed", "olem", "olem_impact", json!("{}"));
    failed["payload"]["item"]["status"] = json!("failed");
    let forwarded =
        json!({"name":"olem__olem_apply", "arguments":json!({"cwd":b.worktree_root}).to_string()});
    let events = [
        json!({"type":"session_meta", "payload":{"cwd":a.worktree_root}}),
        json!({"timestamp":before.to_rfc3339(), "type":"response_item", "payload":{
            "type":"function_call", "name":"olem_explore", "call_id":"both", "arguments":"{}"}}),
        completed("both", "olem", "olem_explore", json!({})),
        previous,
        started,
        failed,
        completed("forwarded", "magpie", "call_tool", forwarded),
        completed("foreign", "other", "olem_verify", json!({})),
        completed("broken", "olem", "olem_verify", json!("{")),
        json!({"timestamp":time, "type":"event_msg", "payload":{
            "type":"mcp_tool_call_end", "call_id":"legacy", "invocation":{
                "server":"olem", "tool":"olem_code_mode", "arguments":{"cwd":b.worktree_root}}}}),
        json!({"timestamp":time, "type":"response_item", "payload":{
            "type":"function_call", "namespace":"mcp__other", "name":"olem_verify", "arguments":"{}"}}),
    ];
    write_events(&file, &events)?;
    let path = tmp.path().join("history.db");
    let mut history = History::open(&path)?;
    let sync = |h: &mut History| {
        h.sync(
            projects(&[&a, &b]),
            vec![(logs::Source::Jsonl(JsonlHost::Codex), dir.clone())],
        )
    };
    sync(&mut history)?;
    // 模拟旧版已缓存零次调用，文件本身及其修改时间均不变。
    Connection::open(&path)?.execute_batch(
        "UPDATE log_files SET stamp='git-roots'||substr(stamp,instr(stamp, ':'));
         UPDATE log_days SET calls='{}', usage='{}';",
    )?;
    for _ in 0..2 {
        let snapshot = sync(&mut history)?;
        let report = snapshot.report(single(today))?;
        assert_eq!(report.totals.by_host["codex"], 3);
        assert_eq!(report.hosts[0].malformed, 1);
        assert_eq!(report.projects[0].totals.calls, Some(1));
        assert_eq!(report.projects[1].totals.calls, Some(2));
        for tool in ["olem_impact", "olem_apply", "olem_code_mode"] {
            assert_eq!(
                report.tools.iter().find(|t| t.name == tool).unwrap().calls,
                Some(1)
            );
        }
        assert_eq!(snapshot.report(single(yesterday))?.totals.calls, Some(2));
    }
    history.clear(single(yesterday))?;
    write_events(&file, &events)?;
    assert_eq!(
        sync(&mut history)?.report(DateRange::All)?.totals.calls,
        Some(3)
    );
    Ok(())
}

#[test]
fn codex_pairs_the_request_day_with_the_execution_directory() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let project = repo(tmp.path(), "project")?;
    let today = Local::now().date_naive();
    let yesterday = today.pred_opt().unwrap();
    let events = [
        json!({"timestamp":noon(yesterday), "type":"response_item", "payload":{
            "type":"function_call", "name":"exec_command", "call_id":"cli",
            "arguments":{"cmd":"olem verify"}}}),
        json!({"timestamp":noon(today), "type":"event_msg", "payload":{"type":"item_completed",
            "item":{"type":"CommandExecution", "id":"cli", "command":["sh", "-c", "olem verify"],
                "source":"agent", "cwd":project.worktree_root}}}),
    ];
    let sessions = tmp.path().join("sessions");
    let archive = tmp.path().join("archived_sessions");
    fs::create_dir(&sessions)?;
    fs::create_dir(&archive)?;
    write_events(&archive.join("rollout-test.jsonl"), &events[..1])?;
    let mut history = History::open(&tmp.path().join("history.db"))?;
    let codex = logs::Source::Jsonl(JsonlHost::Codex);
    let dirs = vec![(codex, sessions.clone()), (codex, archive)];
    let partial = history
        .sync(projects(&[&project]), dirs.clone())?
        .report(single(yesterday))?;
    assert_eq!(partial.hosts[0].calls, Some(1));
    assert_eq!(partial.hosts[0].unassigned, 1);
    assert_eq!(partial.hosts[0].missing_workspace, 1);
    assert!(partial.projects[0].totals.calls.is_none());

    write_events(&sessions.join("rollout-test.jsonl"), &events)?;
    let snapshot = history.sync(projects(&[&project]), dirs)?;
    let report = snapshot.report(single(yesterday))?;
    assert_eq!(report.projects[0].totals.calls, Some(1));
    assert_eq!(report.hosts[0].missing_workspace, 0);
    assert_eq!(snapshot.report(single(today))?.totals.calls, Some(0));
    Ok(())
}

#[test]
fn missing_inputs_are_reported_and_do_not_create_store_or_artificial_zeros() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let project = repo(tmp.path(), "absent")?;
    let mut history = History::open(&tmp.path().join("history.db"))?;
    let today = Local::now().date_naive();
    let snapshot = history.sync(
        projects(&[&project]),
        vec![(
            logs::Source::Jsonl(JsonlHost::Pi),
            tmp.path().join("missing"),
        )],
    )?;
    let report = snapshot.report(DateRange::last_days(today, 7)?)?;
    assert!(!project.db_path().exists());
    assert_eq!(report.issues[0].kind, "telemetry");
    assert_eq!(report.totals.net_saved_tokens, None);
    assert_eq!(report.totals.calls, None);
    assert_eq!(report.hosts[0].coverage, Coverage::Missing);
    assert!(report.previous.is_none());
    assert!(DateRange::last_days(today, 0).is_err());
    assert!(
        snapshot
            .report(DateRange::Between {
                start: today,
                end: today.pred_opt().unwrap()
            })
            .is_err()
    );
    Ok(())
}

#[test]
fn unassigned_requests_do_not_become_zero_and_new_roots_recompute_scope() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let outer = repo(tmp.path(), "parent")?;
    let child = repo(&outer.worktree_root, "nested")?;
    let dir = tmp.path().join("sessions");
    fs::create_dir(&dir)?;
    let today = Local::now().date_naive();
    let file = dir.join("x.jsonl");
    let request = json!({
        "timestamp": noon(today).to_rfc3339(), "type":"assistant", "cwd":child.worktree_root,
        "message":{"content":[{"type":"tool_use","name":"olem_explore","input":{}}]}
    });
    fs::write(&file, format!("invalid json\n{request}\n"))?;
    let mut history = History::open(&tmp.path().join("history.db"))?;
    let mut sync = |repos: &[&RepoIdentity]| {
        history
            .sync(
                projects(repos),
                vec![(logs::Source::Jsonl(JsonlHost::Claude), dir.clone())],
            )?
            .report(single(today))
    };
    let partial = sync(&[&outer])?;
    assert!(partial.totals.calls.is_none());
    assert_eq!(partial.hosts[0].malformed, 1);
    assert_eq!(partial.hosts[0].missing_workspace, 1);
    assert_eq!(partial.hosts[0].unassigned, 1);
    assert_eq!(partial.hosts[0].calls, Some(1));
    assert_eq!(partial.hosts[0].share, Some(1.0));
    assert_eq!(partial.observed_calls(), Some(1));
    assert_eq!(partial.daily[0].observed_calls(), partial.observed_calls());
    assert_eq!(
        partial.projects[0]
            .daily
            .iter()
            .filter_map(Day::observed_calls)
            .sum::<usize>(),
        0
    );
    let rescanned = sync(&[&outer, &child])?;
    assert_eq!(rescanned.totals.calls, Some(1));
    assert_eq!(rescanned.observed_calls(), Some(1));
    assert_eq!(rescanned.daily[0].observed_calls(), Some(1));
    assert_eq!(rescanned.hosts[0].unassigned, 0);
    assert_eq!(rescanned.projects[1].totals.calls, Some(1));
    assert_eq!(rescanned.totals.calls_coverage, Coverage::Partial);
    write_events(&file, &[request.clone(), request])?;
    let changed = sync(&[&outer, &child])?;
    assert_eq!(changed.totals.calls, Some(2));
    assert_eq!(changed.projects[0].totals.calls, Some(0));
    assert_eq!(changed.totals.calls_coverage, Coverage::Complete);
    fs::remove_file(file)?;
    let offline = sync(&[&outer, &child])?;
    assert_eq!(offline.totals.calls, Some(2));
    assert_eq!(offline.totals.calls_coverage, Coverage::Partial);
    Ok(())
}

#[test]
fn antigravity_keeps_active_steps_and_ignores_messages_and_checkpoints() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let repo = repo(tmp.path(), "space dir")?;
    let root = tmp.path().join("brain");
    let logs_dir = root.join("conversation/.system_generated/logs");
    fs::create_dir_all(&logs_dir)?;
    let file = logs_dir.join("transcript.jsonl");
    let today = Local::now().date_naive();
    let before = today.pred_opt().unwrap();
    let now = noon(today).to_rfc3339();
    let call = json!({"name":"mcp_olem_olem_olem_explore","args":{"cwd":json!(repo.worktree_root).to_string()}});
    let mut events = vec![
        json!({"created_at":now,"source":"USER","step_index":0,"content":"olem_apply", "tool_calls":[call]}),
        json!({"created_at":now,"source":"MODEL","step_index":1,"tool_calls":[call]}),
        json!({"created_at":now,"source":"MODEL","step_index":2,"tool_calls":[call]}),
    ];
    write_events(&file, &events)?;
    write_events(&logs_dir.join("other.jsonl"), &events)?;
    let input = (logs::Source::Antigravity, root);
    let mut history = History::open(&tmp.path().join("history.db"))?;
    let sync = |h: &mut History| h.sync(projects(&[&repo]), vec![input.clone(), input.clone()]);
    assert_eq!(
        sync(&mut history)?.report(single(today))?.totals.calls,
        Some(2)
    );
    events.extend([
        json!({"created_at":noon(before).to_rfc3339(),"source":"MODEL","step_index":1,"tool_calls":[call]}),
        json!({"created_at":now,"source":"MODEL","step_index":2,"type":"CHECKPOINT","tool_calls":[call]}),
        json!({"created_at":now,"source":"MODEL","step_index":3,"type":"PLANNER_RESPONSE","tool_calls":[call,call,
            {"name":"call_mcp_tool","args":{"ServerName":"\"olem_olem\"","ToolName":"\"olem_apply\"","Arguments":json!({"cwd":repo.worktree_root}).to_string()}},
            {"name":"run_command","args":{"Cwd":repo.worktree_root,"CommandLine":"olem verify"}},
            {"name":"mcp__agy-fast_olem-disabled_fast_batch_search","args":{"cwd":repo.worktree_root}},
            {"name":"call_mcp_tool","args":{"ServerName":"other","ToolName":"olem_apply"}}
        ]}),
        json!({"created_at":now,"source":"TOOL","step_index":4,"content":"mcp_olem_olem_olem_explore"})
    ]);
    write_events(&file, &events)?;
    for _ in 0..2 {
        let snapshot = sync(&mut history)?;
        let report = snapshot.report(single(today))?;
        assert_eq!(report.totals.by_host["agy"], 4);
        assert_eq!(report.hosts[0].unassigned, 0);
        assert_eq!(
            report
                .tools
                .iter()
                .find(|t| t.name == "olem_explore")
                .unwrap()
                .by_host["agy"],
            2
        );
        assert_eq!(snapshot.report(single(before))?.totals.calls, Some(1));
    }
    history.clear(single(before))?;
    events.push(json!({"step_index":5,"source":"MODEL","created_at":noon(before).to_rfc3339(),"tool_calls":[call]}));
    write_events(&file, &events)?;
    assert_eq!(
        sync(&mut history)?.report(DateRange::All)?.totals.calls,
        Some(4)
    );
    Ok(())
}

#[test]
fn dsh_reads_multiple_frames_and_deduplicates_calls_without_counting_results() -> Result<()> {
    use ruzstd::encoding::{CompressionLevel, compress_to_vec};
    let tmp = tempfile::tempdir()?;
    let repo = repo(tmp.path(), "dsh")?;
    let dir = tmp.path().join("sessions");
    fs::create_dir_all(&dir)?;
    let file = dir.join("a.v4.jsonl.zstd");
    let today = Local::now().date_naive();
    let time = noon(today).timestamp_millis();
    let call = json!({"type":"tool/call","time":time,"data":{"name":"mcp__olem__olem_explore","callId":"a","arguments":"{}"}});
    let messages = [
        json!({"type":"session","cwd":repo.worktree_root}),
        json!({"type":"assistant/message","time":time,"data":{"message":{"content":[call]}}}),
        call.clone(),
        call,
        json!({"type":"tool/result","time":time,"data":{"callId":"a","name":"mcp__olem__olem_explore"}}),
        json!({"type":"tool/call","time":time,"data":{"name":"mcp__olem__olem_apply","callId":"b","arguments":{"cwd":repo.worktree_root}}}),
        json!({"type":"tool/call","data":{"name":"olem_verify"}}),
    ];
    let bytes = messages
        .iter()
        .map(Value::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    let compressed: Vec<_> = bytes
        .as_bytes()
        .chunks(113)
        .flat_map(|chunk| compress_to_vec(chunk, CompressionLevel::Uncompressed))
        .collect();
    fs::write(&file, &compressed)?;
    fs::write(dir.join("projection.json"), bytes)?;
    let mut history = History::open(&tmp.path().join("history.db"))?;
    let mut sync = || {
        history
            .sync(projects(&[&repo]), vec![(logs::Source::Dsh, dir.clone())])?
            .report(single(today))
    };
    let report = sync()?;
    assert_eq!(report.totals.by_host["dsh"], 2);
    assert_eq!(report.hosts[0].missing_timestamp, 1);
    fs::write(&file, &compressed[..compressed.len() - 4])?;
    let partial = sync()?;
    assert_eq!(partial.hosts[0].files_unavailable, 1);
    assert_eq!(partial.totals.calls, Some(2));
    fs::write(&file, &compressed)?;
    assert_eq!(sync()?.totals.calls, Some(2));
    Ok(())
}

#[test]
fn discovers_existing_git_stores_on_first_sync_and_updates_cached_linked_worktrees() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let main = tmp.path().join("main");
    let linked = tmp.path().join("linked");
    let link_dir = main.join(".git/worktrees/linked");
    fs::create_dir_all(&link_dir)?;
    fs::create_dir_all(main.join("src"))?;
    fs::create_dir_all(&linked)?;
    fs::write(
        linked.join(".git"),
        "gitdir: ../main/.git/worktrees/linked\n",
    )?;
    fs::write(link_dir.join("commondir"), "../..\n")?;
    let a = olem_proto::discover_repo(&main);
    let b = olem_proto::discover_repo(&linked);
    assert!(b.is_linked_worktree);
    assert_eq!(a.db_path(), b.db_path());
    fs::create_dir_all(a.olem_data_dir())?;
    let db = Connection::open(a.db_path())?;
    db.execute_batch("CREATE TABLE telemetry_events (id INTEGER PRIMARY KEY AUTOINCREMENT, ts_ms INTEGER,worktree_id TEXT, tool TEXT, saved_read_bytes INTEGER, raw_bytes INTEGER,folded_bytes INTEGER, redaction_count INTEGER, detail TEXT)")?;
    let add = |id: &str, bytes: i64| {
        db.execute("INSERT INTO telemetry_events VALUES(NULL,unixepoch()*1000,?1,'olem_explore',?2,0,0,0,'')",params![id,bytes])
    };
    add(&a.worktree_id, 7)?;
    add(&b.worktree_id, 10)?;
    add("not observed", 500)?;
    let unrelated = main.join("src/other");
    fs::create_dir_all(unrelated.join(".git"))?;
    let dir = tmp.path().join("sessions");
    fs::create_dir_all(&dir)?;
    let time = Local::now().to_rfc3339();
    let events=[main.join("src"),main.clone(),linked,unrelated.clone()].map(|path|json!({"type":"response_item","timestamp":time,"payload":{"type":"function_call","name":"mcp__olem__olem_explore","arguments":{"cwd":path}}}));
    write_events(&dir.join("rollout-test.jsonl"), &events)?;
    let mut history = History::open(&tmp.path().join("history.db"))?;
    let mut sync = |project_list: Projects| {
        history
            .sync(
                project_list,
                vec![(logs::Source::Jsonl(JsonlHost::Codex), dir.clone())],
            )?
            .report(DateRange::All)
    };
    for _ in 0..2 {
        let report = sync(projects(&[]))?;
        assert_eq!(report.projects.len(), 2);
        assert_eq!(report.hosts[0].unassigned, 1);
        assert_eq!(report.totals.local.unwrap().net_saved_bytes, 17);
        assert_eq!(report.totals.net_saved_tokens, Some(5));
    }
    add(&b.worktree_id, 3)?;
    assert_eq!(
        sync(projects(&[]))?.totals.local.unwrap().net_saved_bytes,
        20
    );
    assert_eq!(
        sync(projects(&[&a, &b]))?
            .totals
            .local
            .unwrap()
            .net_saved_bytes,
        20
    );
    assert!(!unrelated.join(".git/olem").exists());
    Ok(())
}

#[test]
fn usage_clear_range_recomputes_file_status_to_complete() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let project = tmp.path().join("proj");
    std::fs::create_dir_all(&project)?;
    let mut history = History::open(&tmp.path().join("usage.db"))?;
    let day1 = chrono::NaiveDate::from_ymd_opt(2026, 1, 10).unwrap();
    let day2 = chrono::NaiveDate::from_ymd_opt(2026, 1, 11).unwrap();
    let log_dir = tmp.path().join("claude");
    std::fs::create_dir_all(&log_dir)?;
    let log_file = log_dir.join("session.jsonl");
    let valid_line = serde_json::json!({
        "type": "assistant",
        "timestamp": "2026-01-11T10:00:00Z",
        "cwd": project,
        "message": {
            "content": [{"type":"tool_use","id":"1","name":"mcp__olem__olem_explore","input":{}}]
        }
    });
    std::fs::write(&log_file, format!("not valid json\n{valid_line}\n"))?;
    let _ = history.sync(
        projects(&[]),
        vec![(logs::Source::Jsonl(JsonlHost::Claude), log_dir.clone())],
    )?;
    let populated: i64 = rusqlite::Connection::open(tmp.path().join("usage.db"))?
        .query_row("SELECT COUNT(*) FROM log_files WHERE stamp != ''", [], |r| r.get(0))?;
    assert_eq!(populated, 1);
    let _ = history.clear(DateRange::Between {
        start: day1,
        end: day1,
    })?;
    // Clearing invalidates the file stamp. A rescan must restore the status and keep day2.
    let rescanned = history.sync(
        projects(&[]),
        vec![(logs::Source::Jsonl(JsonlHost::Claude), log_dir.clone())],
    )?;
    assert!(rescanned.hosts["claude"].status.files_read >= 1);
    let db = rusqlite::Connection::open(tmp.path().join("usage.db"))?;
    let refreshed: i64 = db.query_row(
        "SELECT COUNT(*) FROM log_files WHERE stamp != ''",
        [],
        |r| r.get(0),
    )?;
    assert_eq!(refreshed, 1);
    let day2_rows: i64 = db.query_row(
        "SELECT COUNT(*) FROM log_days WHERE day=?1",
        [day2.to_string()],
        |r| r.get(0),
    )?;
    assert_eq!(day2_rows, 1);
    assert!(
        rescanned
            .cleared
            .iter()
            .any(|(start, end)| *start == day1 && *end == day1)
    );
    Ok(())
}

#[test]
fn olem_exec_workdir_keeps_request_in_session_worktree() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let a = repo(tmp.path(), "a")?;
    let nested = a.worktree_root.join("nested");
    fs::create_dir_all(nested.join(".git"))?;
    let dir = tmp.path().join("claude");
    fs::create_dir_all(&dir)?;
    let today = Local::now().date_naive();
    let time = noon(today).to_rfc3339();
    write_events(
        &dir.join("session.jsonl"),
        &[json!({
            "timestamp": time,
            "type": "assistant",
            "cwd": a.worktree_root,
            "message": {
                "content": [
                    {"type":"tool_use","id":"e1","name":"mcp__olem__olem_exec","input":{"command":["cargo","test"],"workdir":"nested"}},
                    {"type":"tool_use","id":"e2","name":"mcp__olem__olem_exec","input":{"command":["cargo","test"],"workdir":"../outside"}},
                    {"type":"tool_use","id":"e3","name":"mcp__olem__olem_exec","input":{"command":["cargo","test"],"cwd":a.worktree_root,"workdir":"nested"}}
                ]
            }
        })],
    )?;
    let mut history = History::open(&tmp.path().join("desktop.db"))?;
    let snapshot = history.sync(
        projects(&[&a]),
        vec![(logs::Source::Jsonl(JsonlHost::Claude), dir)],
    )?;
    let report = snapshot.report(single(today))?;
    assert_eq!(report.totals.calls, Some(3));
    assert_eq!(report.projects[0].totals.calls, Some(3));
    let exec = report.tools.iter().find(|v| v.name == "olem_exec").unwrap();
    assert_eq!(exec.calls, Some(3));
    assert_eq!(snapshot.hosts["claude"].status.missing_workspace, 0);
    Ok(())
}
