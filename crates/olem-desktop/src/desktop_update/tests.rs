use super::*;
use serde_json::{Value, json};

const MAC: &str = "aarch64-apple-darwin";

fn response(target: &str, suffix: &str) -> Value {
    let file = format!("olem-desktop-v0.1.2-{target}{suffix}");
    let sha = "ab12".repeat(16);
    json!({
        "updateAvailable": true,
        "version": "0.1.2",
        "releaseNotes": "支持手动检查客户端更新。\n改进了宿主版本的显示。",
        "publishedAt": 1798020000,
        "asset": {
            "target": target,
            "fileName": file,
            "url": format!("https://downloads.example.org/olem-desktop/desktop-v0.1.2/{sha}/{file}"),
            "size": 15_243_616,
            "sha256": sha,
        }
    })
}

fn parse(value: Value, target: &str) -> Result<Option<Release>> {
    parse_response(&serde_json::to_vec(&value)?, "0.1.1", target)
}

pub(crate) fn sample() -> Release {
    parse(response(MAC, ".dmg"), MAC).unwrap().unwrap()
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
