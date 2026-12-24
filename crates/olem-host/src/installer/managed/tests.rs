use super::*;
use std::fs;

fn fixture() -> (tempfile::TempDir, GlobalHostPaths) {
    let tmp = tempfile::tempdir().unwrap();
    let paths = GlobalHostPaths::under_home(&olem_proto::normalize_canon_path(tmp.path()));
    (tmp, paths)
}

fn setup(id: &str) -> Operation {
    Operation::Configure {
        id: id.into(),
        options: Options::default(),
    }
}
fn remove(id: &str) -> Operation {
    Operation::Remove {
        id: id.into(),
        forget: false,
    }
}
fn apply(paths: &GlobalHostPaths, ops: &[Operation]) -> Result<ChangePlan> {
    let p =
        Inventory::load(paths)?.plan(&paths.home_dir.join("apps and tools/olem"), "1.0", ops)?;
    p.commit()?;
    Ok(p)
}

#[test]
fn one_registration_per_product_leaves_client_specific_files_untouched() -> Result<()> {
    let (_tmp, paths) = fixture();
    let home = &paths.home_dir;
    let excluded = [
        home.join(".codebuddy/.mcp.json"),
        home.join(".codebuddy.json"),
        home.join(".qoder/shared_client/mcp.json"),
    ];
    for path in &excluded {
        fs::create_dir_all(path.parent().unwrap())?;
        fs::write(path, "untouched")?;
    }
    let ops = [setup("codebuddy"), setup("kimi"), setup("qoder")];
    let inv = Inventory::load(&paths)?;
    let preview = inv.plan(Path::new("/tmp/olem"), "1", &ops)?;
    assert!(!inv.registry_path.exists());
    let files = [
        home.join(".codebuddy/mcp.json"),
        home.join(".kimi-code/mcp.json"),
        home.join(".qoder/settings.json"),
    ];
    for file in &files {
        assert!(preview.files().contains(file) && !file.exists());
    }
    apply(&paths, &ops)?;
    assert!(apply(&paths, &ops)?.files().is_empty());
    let saved = Inventory::load(&paths)?;
    assert_eq!(
        saved.targets().keys().cloned().collect::<Vec<_>>(),
        ["codebuddy", "kimi", "qoder"]
    );
    for (file, id) in files.iter().zip(["codebuddy", "kimi", "qoder"]) {
        let v: Value = serde_json::from_str(&fs::read_to_string(file)?)?;
        assert_eq!(v["mcpServers"]["olem"]["args"][3], id);
    }
    assert_eq!(
        config::json_hook_commands(
            &fs::read_to_string(home.join(".codebuddy/settings.json"))?,
            "SessionStart"
        )?
        .len(),
        1
    );
    saved
        .plan(Path::new("/tmp/new-olem"), "2", &ops)?
        .commit()?;
    apply(
        &paths,
        &[remove("codebuddy"), remove("kimi"), remove("qoder")],
    )?;
    assert!(!inv.registry_path.exists());
    assert!(files.iter().all(|p| !p.exists()));
    for path in &excluded {
        assert_eq!(fs::read_to_string(path)?, "untouched");
    }
    Ok(())
}

#[test]
fn custom_adoption_is_opt_in_and_external_edits_are_not_lost() -> Result<()> {
    let (_tmp, paths) = fixture();
    let path = paths.home_dir.join("settings.jsonc");
    fs::write(
        &path,
        r#"{// keep this
      "tools":{"servers":{"olem":{/* keep original comment */ "command":"original","env":{"KEY":"private value"}},"wiki":{"url":"https://example.org"},}},
    }"#,
    )?;
    let create = |adopt| Operation::Configure {
        id: "custom:demo".into(),
        options: Options {
            config: Some(path.clone()),
            adopt,
            ..Default::default()
        },
    };
    assert!(apply(&paths, &[create(false)]).is_err());
    apply(&paths, &[create(true)])?;
    let inv = Inventory::load(&paths)?;
    assert!(!fs::read_to_string(&inv.registry_path)?.contains("private value"));
    let plan = inv.plan(Path::new("/another/olem"), "2", &[setup("custom:demo")])?;
    let changed = fs::read_to_string(&path)?.replace("wiki", "new-docs");
    fs::write(&path, &changed)?;
    assert!(plan.commit().is_err());
    assert_eq!(fs::read_to_string(&path)?, changed);
    apply(&paths, &[remove("custom:demo")])?;
    let out = fs::read_to_string(&path)?;
    for key in [
        "private value",
        "original",
        "new-docs",
        "// keep this",
        "/* keep original comment */",
    ] {
        assert!(out.contains(key), "{out}");
    }
    Ok(())
}

#[test]
fn kimi_preserves_inline_hooks_and_comments() -> Result<()> {
    for original in [
        "hooks = [] # no hooks yet\n",
        "hooks = [{event = 'SessionStart', command = 'echo example'}] # keep\n",
    ] {
        let (_tmp, paths) = fixture();
        let path = paths.home_dir.join(".kimi-code/config.toml");
        fs::create_dir_all(path.parent().unwrap())?;
        fs::write(&path, original)?;
        apply(&paths, &[setup("kimi")])?;
        assert!(fs::read_to_string(&path)?.contains("hook session-start"));
        assert!(apply(&paths, &[setup("kimi")])?.files().is_empty());
        apply(&paths, &[remove("kimi")])?;
        assert_eq!(fs::read_to_string(&path)?, original);
    }
    Ok(())
}

#[test]
fn changed_hook_fields_block_update_and_removal_without_writes() -> Result<()> {
    for (id, settings) in [
        ("qoder", ".qoder/settings.json"),
        ("kimi", ".kimi-code/config.toml"),
    ] {
        let (_tmp, paths) = fixture();
        apply(&paths, &[setup(id)])?;
        let path = paths.home_dir.join(settings);
        let raw = fs::read_to_string(&path)?;
        let edits = if id == "qoder" {
            let mut v: Value = serde_json::from_str(&raw)?;
            let mut timeout = v.clone();
            v["hooks"]["SessionStart"][0]["matcher"] = json!("startup");
            timeout["hooks"]["SessionStart"][0]["hooks"][0]["timeout"] = json!(5);
            vec![v.to_string(), timeout.to_string()]
        } else {
            vec![format!("{raw}\nmatcher = 'startup'\n")]
        };
        for changed in edits {
            fs::write(&path, &changed)?;
            let inv = Inventory::load(&paths)?;
            assert!(
                inv.statuses()
                    .iter()
                    .any(|s| s.id == id && !s.issues.is_empty())
            );
            assert!(inv.plan(Path::new("/new/olem"), "2", &[setup(id)]).is_err());
            assert!(apply(&paths, &[remove(id)]).is_err());
            assert_eq!(fs::read_to_string(&path)?, changed);
        }
        let before = fs::read_to_string(&path)?;
        apply(
            &paths,
            &[Operation::Remove {
                id: id.into(),
                forget: true,
            }],
        )?;
        assert_eq!(fs::read_to_string(path)?, before);
    }
    Ok(())
}

#[test]
fn removal_keeps_preexisting_hook_parents_and_prunes_only_new_ones() -> Result<()> {
    for initial in [
        None,
        Some(json!({})),
        Some(json!({"hooks":{}})),
        Some(json!({"hooks":{"SessionStart":[]}})),
    ] {
        let (_tmp, paths) = fixture();
        let path = paths.home_dir.join(".qoder/settings.json");
        if let Some(value) = &initial {
            fs::create_dir_all(path.parent().unwrap())?;
            fs::write(&path, value.to_string())?;
        }
        apply(
            &paths,
            &[Operation::Configure {
                id: "qoder".into(),
                options: Options {
                    hooks: Some(false),
                    ..Default::default()
                },
            }],
        )?;
        apply(
            &paths,
            &[Operation::Configure {
                id: "qoder".into(),
                options: Options {
                    hooks: Some(true),
                    ..Default::default()
                },
            }],
        )?;
        apply(&paths, &[remove("qoder")])?;
        assert_eq!(
            text(&path)?
                .map(|s| serde_json::from_str::<Value>(&s))
                .transpose()?,
            initial
        );
    }
    Ok(())
}

#[test]
fn qoder_merges_hooks_and_servers_in_one_write() -> Result<()> {
    let (_tmp, paths) = fixture();
    let path = paths.home_dir.join(".qoder/settings.json");
    fs::create_dir_all(path.parent().unwrap())?;
    fs::write(
        &path,
        r#"{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"keep"}]}]},"other":true}"#,
    )?;
    apply(&paths, &[setup("qoder")])?;
    let raw = fs::read_to_string(&path)?;
    assert_eq!(config::json_hook_commands(&raw, "SessionStart")?.len(), 2);
    assert!(raw.contains("mcpServers"));
    apply(&paths, &[remove("qoder")])?;
    let v: Value = serde_json::from_str(&fs::read_to_string(path)?)?;
    assert_eq!(
        v,
        json!({"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"keep"}]}]},"other":true})
    );
    Ok(())
}
