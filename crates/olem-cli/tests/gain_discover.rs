#[path = "../../test-support/cache.rs"]
mod test_cache;

use serde_json::{Value, json};
use std::fs;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

#[tokio::test]
async fn discovery_can_read_cached_sessions_without_changing_provider_totals_or_saving_arguments() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    fs::create_dir(root.join(".git")).unwrap();
    let repo = olem_proto::discover_repo(root);
    let store = olem_store::StoreHandle::open(repo.db_path()).unwrap();
    store.shutdown().await;
    let empty = root.join("empty");
    let pi = root.join("pi");
    fs::create_dir(&empty).unwrap();
    fs::create_dir(&pi).unwrap();
    let path = pi.join("session.jsonl");
    let header = json!({"type":"session", "cwd":root});
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let turn = json!({"type":"message", "message": {
        "role":"assistant", "timestamp":now,
        "usage":{"input":123, "cacheRead":4, "cacheWrite":2, "output":32},
        "content":[
            {"type":"toolCall", "id":"r", "name":"read", "arguments":{"path":"not_for_metrics.rs"}},
            {"type":"toolCall", "id":"v", "name":"mcp__olem__olem_verify", "arguments":{}},
            {"type":"toolCall", "id":"b", "name":"bash", "arguments":{"command":"cargo test not_for_metrics"}}
        ]
    }});
    let session = format!("{header}\n{turn}\n");
    fs::write(&path, &session).unwrap();
    // A file rejected by the usage scanner must not contribute partial discovery counts.
    let mut broken = session.into_bytes();
    broken.push(0xff);
    fs::write(pi.join("unreadable.jsonl"), broken).unwrap();
    let run = |extra: &[&str]| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_olem"));
        cmd.args(["gain", "--root"])
            .arg(root)
            .arg("--pi-dir")
            .arg(&pi);
        for flag in ["--claude-dir", "--codex-dir", "--dsh-dir", "--agy-dir"] {
            cmd.arg(flag).arg(&empty);
        }
        let output = cmd.args(extra).output().unwrap();
        assert!(output.status.success(), "{output:?}");
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(!text.contains("not_for_metrics"));
        text
    };
    let normal: Value = serde_json::from_str(&run(&["--json"])).unwrap();
    assert!(normal.get("discovery").is_none());
    let report: Value = serde_json::from_str(&run(&["--discover", "--json"])).unwrap();
    assert_eq!(report["measured"], normal["measured"]);
    let found = &report["discovery"]["hosts"]["pi"];
    assert_eq!(found["session_files"], 1);
    assert_eq!(found["cached_session_files"], 0);
    assert_eq!(found["direct_olem_calls"], 1);
    assert_eq!(found["direct_use_ratio"], 0.5);
    assert_eq!(found["native_candidates"]["read"], 1);
    assert_eq!(found["possible_hook_rewrites"]["cargo test"], 1);
    assert!(run(&["--discover"]).contains("share=50.0%"));
    let next = json!({"type":"message", "message": {
        "role":"assistant", "timestamp":now,
        "content":[{"type":"toolCall", "id":"r", "name":"read", "arguments":{}}]
    }});
    fs::write(pi.join("next.jsonl"), format!("{header}\n{next}\n")).unwrap();
    let merged: Value = serde_json::from_str(&run(&["--discover", "--json"])).unwrap();
    let found = &merged["discovery"]["hosts"]["pi"];
    assert_eq!(found["session_files"], 2);
    assert_eq!(found["cached_session_files"], 1);
    assert_eq!(found["direct_olem_calls"], 1);
    assert_eq!(found["native_candidates"]["read"], 2);
    assert_eq!(found["direct_use_ratio"], 1.0 / 3.0);
    // Appends need the original session cwd and ID set, neither of which is cached.
    let mut appended = next.clone();
    appended["message"]["content"][0]["id"] = json!("late");
    fs::write(&path, format!("{header}\n{turn}\n{next}\n{appended}\n")).unwrap();
    let changed: Value = serde_json::from_str(&run(&["--discover", "--json"])).unwrap();
    let found = &changed["discovery"]["hosts"]["pi"];
    assert_eq!(found["cached_session_files"], 1);
    assert_eq!(found["native_candidates"]["read"], 3);
    assert_eq!(found["direct_use_ratio"], 0.25);
    let key = format!(
        "gain-jsonl-v2:pi:{}",
        olem_proto::normalize_canon_path(&path).display()
    );
    // 保持文件和时间戳不变，模拟先前版本保留的调用统计。
    for previous in ["discovery", "discovery_v2", "discovery_v3"] {
        let store = olem_store::StoreHandle::open(repo.db_path()).unwrap();
        let mut watermark = store
            .load_log_watermark(key.clone())
            .await
            .unwrap()
            .unwrap();
        assert!(
            !serde_json::to_string(&watermark)
                .unwrap()
                .contains("not_for_metrics")
        );
        let mut cache: Value = serde_json::from_str(&watermark.state_json).unwrap();
        let mut old = cache
            .as_object_mut()
            .unwrap()
            .remove("discovery_v4")
            .unwrap();
        old["counts"]["direct_olem_calls"] = json!(0);
        old["counts"]["native_candidates"]["read"] = json!(0);
        cache[previous] = old;
        watermark.state_json = cache.to_string();
        store.save_log_watermark(watermark).await.unwrap();
        store.shutdown().await;
        let recovered: Value = serde_json::from_str(&run(&["--discover", "--json"])).unwrap();
        let found = &recovered["discovery"]["hosts"]["pi"];
        assert_eq!(found["direct_olem_calls"], 1);
        assert_eq!(found["native_candidates"]["read"], 3);
        assert_eq!(found["cached_session_files"], 1);
        assert_eq!(recovered["measured"], changed["measured"]);
    }
    let reused: Value = serde_json::from_str(&run(&["--discover", "--json"])).unwrap();
    assert_eq!(
        reused["discovery"]["hosts"]["pi"]["cached_session_files"],
        2
    );

    // 旧版只有直连总数，首次读取时补齐工具明细。
    let store = olem_store::StoreHandle::open(repo.db_path()).unwrap();
    let mut watermark = store.load_log_watermark(&key).await.unwrap().unwrap();
    let mut old: Value = serde_json::from_str(&watermark.state_json).unwrap();
    old["discovery_v4"]["counts"]
        .as_object_mut()
        .unwrap()
        .remove("tool_calls")
        .unwrap();
    watermark.state_json = old.to_string();
    store.save_log_watermark(watermark).await.unwrap();
    store.shutdown().await;
    let rebuilt: Value = serde_json::from_str(&run(&["--discover", "--json"])).unwrap();
    assert_eq!(
        rebuilt["discovery"]["hosts"]["pi"]["cached_session_files"],
        1
    );
    assert_eq!(rebuilt["tools"][0]["name"], "olem_verify");
    assert_eq!(rebuilt["tools"][0]["by_host"], json!({"pi": 1}));

    // Pi 旧缓存已是 discovery_v4，但没有解析代理请求。保留另一份会话的缓存。
    let proxy = json!({"type":"message","message":{"role":"assistant","timestamp":now,"content":[
        {"type":"toolCall","id":"p1","name":"mcp","arguments":{"tool":"olem_impact","args":{"symbols":["not_for_metrics"]}}},
        {"type":"toolCall","id":"p2","name":"mcp__olem","arguments":{"tool":"olem_verify","args":{"cwd":root}}},
        {"type":"toolCall","id":"p3","name":"mcp","arguments":{"tool":"olem_apply","args":json!({"cwd":repo.worktree_root.parent()}).to_string()}},
        {"type":"toolCall","id":"p4","name":"mcp","arguments":{"tool":"read","args":{}}},
        {"type":"toolCall","id":"script","name":"mcp","arguments":{"tool":"olem_impact","args":{}}},
        {"type":"toolCall","id":"other","name":"mcp","arguments":{"tool":"olem_impact","args":{}}}
    ]}});
    let result = |id: &str, details: Value| {
        json!({"type":"message","message":{
            "role":"toolResult","toolName":"mcp","toolCallId":id,"details":details
        }})
    };
    let script = result("script", json!({"mode":"script_tool","tool":"olem_impact"}));
    let other = result("other", json!({"mode":"call","server":"other"}));
    fs::write(
        &path,
        format!("{header}\n{turn}\n{proxy}\n{script}\n{other}\n"),
    )
    .unwrap();
    let fresh: Value = serde_json::from_str(&run(&["--discover", "--json"])).unwrap();
    let store = olem_store::StoreHandle::open(repo.db_path()).unwrap();
    let mut watermark = store.load_log_watermark(&key).await.unwrap().unwrap();
    assert!(!watermark.state_json.contains("not_for_metrics"));
    let mut old: Value = serde_json::from_str(&watermark.state_json).unwrap();
    old["usage_version"] = json!(1);
    old["discovery_v4"]["counts"]["direct_olem_calls"] = json!(1);
    watermark.state_json = old.to_string();
    store.save_log_watermark(watermark).await.unwrap();
    store.shutdown().await;
    for cached in [1, 2] {
        let updated: Value = serde_json::from_str(&run(&["--discover", "--json"])).unwrap();
        let found = &updated["discovery"]["hosts"]["pi"];
        assert_eq!(found["cached_session_files"], cached);
        assert_eq!(found["direct_olem_calls"], 3);
        assert_eq!(found["native_candidates"]["read"], 2);
        assert_eq!(found["direct_use_ratio"], 0.6);
        assert_eq!(updated["measured"], fresh["measured"]);
    }
}
