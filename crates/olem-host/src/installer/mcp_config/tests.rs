use super::ConfigFormat::*;
use super::*;
use serde_json::json;

fn server() -> Value {
    json!({"command": "C:\\Program Files\\olem.exe", "args": ["mcp", "--host", "codex"]})
}

fn install(format: ConfigFormat, raw: &str, path: &[String]) -> String {
    let next = server();
    let text = edit_server(format, raw, path, Some(&next)).unwrap();
    assert_eq!(
        read_server(format, &text, path).unwrap().as_ref(),
        Some(&next)
    );
    assert_eq!(edit_server(format, &text, path, Some(&next)).unwrap(), text);
    text
}

#[test]
fn rfc6901_keys_round_trip_and_reject_bad_escapes() {
    assert_eq!(parse_pointer("").unwrap(), Vec::<String>::new());
    let encoded = "/a~1b/~0x/~01//测试/";
    let path = parse_pointer(encoded).unwrap();
    assert_eq!(path, ["a/b", "~x", "~1", "", "测试", ""]);
    assert_eq!(pointer(&path), encoded);
    for bad in ["root", "#", "/~", "/~2", "/a~~b"] {
        assert!(parse_pointer(bad).is_err());
    }
    for format in [Json, Jsonc, Toml] {
        let text = install(format, "", &path);
        assert!(read_server(format, &text, &[]).unwrap().is_none());
        let root = install(format, "", &[]);
        assert!(read_server(format, &root, &[]).unwrap().is_some());
        assert_eq!(edit_server(format, "", &path, None).unwrap(), "");
    }
}

#[test]
fn candidate_discovery_keeps_distinct_paths_and_reports_conflicts() {
    let expected = vec![
        parse_pointer("/profiles/a~1b/servers").unwrap(),
        parse_pointer("/mcpServers").unwrap(),
    ];
    let raw = r#"{"profiles":{"a/b":{"servers":{}}},"mcpServers":{}}"#;
    assert_eq!(candidates(Json, raw).unwrap(), expected);
    assert_eq!(
        candidates(
            Toml,
            "profiles = { 'a/b' = { servers = {} } }\n[mcpServers]\n"
        )
        .unwrap(),
        expected
    );
    for (format, raw) in [
        (Json, r#"{"profile":{"mcp_servers":[]}}"#),
        (Toml, "[[profile.mcp_servers]]"),
    ] {
        assert!(
            candidates(format, raw)
                .unwrap_err()
                .to_string()
                .contains("/profile/mcp_servers")
        );
    }
}

#[test]
fn edits_preserve_jsonc_comments_trailing_commas_and_crlf() {
    let raw = concat!(
        "// before\r\n{\r\n\t\"mcpServers\": {\r\n",
        "\t\t\"other\": {\"command\": \"a,b\"}, // retain, this\r\n",
        "\t\t/* footer, , */\r\n\t},\r\n\t\"theme\" :  1,\r\n}\r\n"
    );
    let path = parse_pointer("/mcpServers").unwrap();
    let text = install(Jsonc, raw, &path);
    assert!(text.contains("\t\t\"olem\": "));
    assert!(!text.replace("\r\n", "").contains('\n'));
    assert_eq!(edit_server(Jsonc, &text, &path, None).unwrap(), raw);
    assert!(read_server(Json, raw, &path).is_err());
    let only_comment = "// my settings";
    assert!(install(Jsonc, only_comment, &path).starts_with("// my settings\n{"));
}

#[test]
fn removing_json_members_preserves_other_members_and_comments() {
    let path = parse_pointer("/servers").unwrap();
    for inner in [
        r#""olem":{},"x":{"url":"https://one"}"#,
        r#""x":{}, "olem": {}, "y":{}"#,
        r#""x":{}, "olem": {}"#,
        r#""olem": {}"#,
    ] {
        let raw = format!("{{\"servers\":{{{inner}}},\"unrelated\" :  5}}");
        let removed = edit_server(Json, &raw, &path, None).unwrap();
        let mut expected: Value = serde_json::from_str(&raw).unwrap();
        expected["servers"].as_object_mut().unwrap().remove("olem");
        assert_eq!(serde_json::from_str::<Value>(&removed).unwrap(), expected);
        assert!(removed.contains("\"unrelated\" :  5"));
        assert_eq!(edit_server(Json, &removed, &path, None).unwrap(), removed);
    }
    let raw = r#"{"servers":{"x":{} /* before , */ , /* outside */ "olem":{} /* after , */ }}"#;
    let removed = edit_server(Jsonc, raw, &path, None).unwrap();
    for marker in ["/* before , */", "/* outside */", "/* after , */"] {
        assert!(removed.contains(marker));
    }
}

#[test]
fn takeover_and_restore_the_complete_server() {
    let path = parse_pointer("/servers").unwrap();
    for (format, raw) in [
        (
            Json,
            r#"{"servers":{"olem":{"url":"https://example.com","headers":{"k":"token"}},"extra":{}}}"#,
        ),
        (
            Jsonc,
            r#"{"servers":{"olem":/* keep */ {"command":"third", "args":[], "env":{"X":"1"}},},}"#,
        ),
        (
            Toml,
            "[servers.'olem'] # header\ncommand = 'custom'\nargs = ['--stdio']\nstartup_timeout_sec = 2.5\n[servers.olem.env]\nX = '1'\n[servers.extra]\ncommand='other'\n",
        ),
        (
            Toml,
            "servers = { 'olem' = { command = 'third', enabled = true, env = { X = '1' } }, extra = { command = 'other' } } # tail\n",
        ),
    ] {
        let original = read_server(format, raw, &path).unwrap().unwrap();
        let text = install(format, raw, &path);
        assert!(!text.contains("third"));
        let restored = edit_server(format, &text, &path, Some(&original)).unwrap();
        assert_eq!(
            read_server(format, &restored, &path).unwrap(),
            Some(original)
        );
        for marker in [
            "/* keep */",
            "# header",
            "# tail",
            "command='other'",
            "extra = { command = 'other' }",
        ] {
            if raw.contains(marker) {
                assert!(restored.contains(marker), "{restored}");
            }
        }
    }
}

#[test]
fn toml_preserves_other_sections_inline_tables_and_dotted_keys() {
    let path = parse_pointer("/mcp_servers").unwrap();
    for raw in [
        "# before\r\nmodel = 'gpt-5'\r\nupdated = 2026-03-01\r\n[mcp_servers.extra]\r\ncommand = 'other' # keep\r\n",
        "mcp_servers = { other = { command = 'x' } } # keep\n",
        "mcp_servers = { a.command='x', b.command = 'y', a.args = ['serve'] } # keep\n",
        "mcp_servers = {\r\n  other = { command = 'x' }, # keep, comment\r\n}\r\n",
        "mcp_servers.other.command = 'x'\nmodel = 'gpt-5'\nmcp_servers.other.args = [] # keep\n",
        "[mcp_servers]\n# footer\n",
        "model = 'gpt-5'\r\n# no final newline",
    ] {
        let text = install(Toml, raw, &path);
        if raw.contains("\r\n") {
            assert!(!text.replace("\r\n", "").contains('\n'));
        }
        let removed = edit_server(Toml, &text, &path, None).unwrap();
        assert_eq!(removed, raw);
    }
    let raw = "# before\nmcp_servers.olem.command='old'\nmodel = 'gpt-5'\nmcp_servers.olem.args = [\n  'mcp',\n]\n# footer\n";
    let text = install(Toml, raw, &path);
    assert_eq!(
        edit_server(Toml, &text, &path, None).unwrap(),
        "# before\nmodel = 'gpt-5'\n# footer\n"
    );
}

#[test]
fn deleting_inline_toml_preserves_interleaved_dotted_keys_and_comments() {
    let path = parse_pointer("/mcp_servers").unwrap();
    let raw = "mcp_servers = {\n  # keep\n  olem.command = 'old', a.command='x', olem.args = [], b.command='y', a.args=['serve'], olem.env = { X='true' } } # end\n";
    let removed = edit_server(Toml, raw, &path, None).unwrap();
    assert!(removed.contains("# keep"));
    assert!(removed.contains("a.command='x', b.command='y', a.args=['serve']"));
    assert!(removed.ends_with("} # end\n"));
    assert!(!removed.contains("olem"));
}

#[test]
fn pruning_respects_existing_or_edited_parents() {
    let path = parse_pointer("/workspace/tools/servers").unwrap();
    for (format, raw) in [
        (Jsonc, r#"{"workspace":{},"other":true}"#),
        (Toml, "workspace = {}\n"),
        (Toml, "[workspace]\n"),
    ] {
        let depth = existing_depth(format, raw, &path).unwrap();
        assert_eq!(depth, 1);
        let installed = install(format, raw, &path);
        let removed = edit_server(format, &installed, &path, None).unwrap();
        assert_eq!(prune_empty(format, &removed, &path, depth).unwrap(), raw);
    }
    for updated in [
        r#"{"workspace":{"tools":{"servers":{/* new */}}}}"#,
        r#"{"workspace":{"tools":{"servers":{"extra":{}}}}}"#,
    ] {
        assert_eq!(prune_empty(Jsonc, updated, &path, 1).unwrap(), updated);
    }
}

#[test]
fn invalid_or_ambiguous_servers_do_not_get_overwritten() {
    let path = parse_pointer("/servers").unwrap();
    for (format, raw, name) in [
        (Json, r#"{"servers":[]}"#, "/servers"),
        (
            Json,
            r#"{"servers":{"browser":"launch"}}"#,
            "/servers/browser",
        ),
        (
            Jsonc,
            r#"{"servers":{"docs":{"run":"local"}}}"#,
            "/servers/docs",
        ),
        (Toml, "[servers.tool]\ncmd = 'local'", "/servers/tool"),
        (Jsonc, r#"{"servers":{"olem":[]}}"#, "/servers/olem"),
        (
            Json,
            r#"{"servers":{"olem":{},"ol\u0065m":{}}}"#,
            "/servers/olem",
        ),
        (
            Jsonc,
            r#"{"servers":{"other":{"command":["cmd"]}}}"#,
            "/servers/other/command",
        ),
        (
            Toml,
            "[servers.olem]\ncommand = ['old']",
            "/servers/olem/command",
        ),
        (
            Toml,
            "servers = { olem = { args = ['mcp', 1] } }",
            "/servers/olem/args",
        ),
        (Toml, "[servers.olem]\nstart = 2026-12-01", "/servers/olem"),
    ] {
        let error = edit_server(format, raw, &path, Some(&server())).unwrap_err();
        assert!(error.to_string().contains(name), "{error}");
    }
    for raw in [
        r#"{"servers":{},}"#,
        r#"{"servers":{} "x":true}"#,
        "{bad:1}",
        "[]",
        "{\"x\":\"a\nb\"}",
    ] {
        assert!(
            edit_server(Json, raw, &path, Some(&server())).is_err(),
            "{raw}"
        );
    }
    for invalid in [json!([]), json!({"args": [1]}), json!({"command": ["cmd"]})] {
        assert!(edit_server(Json, "", &path, Some(&invalid)).is_err());
    }
}

#[test]
fn json_hooks_preserve_other_handlers_and_deduplicate_repeated_edits() {
    let raw = r#"{
  "hooks": {
    "SessionStart": [
      {"matcher":"startup","hooks":[{"type":"command","command":"old"}, /* keep */ {"type":"prompt","command":"old"}, {"type":"command","command":"old "}]},
      {"hooks": [{"type":"command","command":"old"},{"type":"command","command":"old"}]},
      // retain the new user's group
      {"hooks": [{"type":"command","command":"mine"}]},
    ],
    "PreCompact" : [  ],
  },
}"#;
    let event = "SessionStart";
    assert_eq!(
        json_hook_commands(raw, event).unwrap(),
        ["old", "old ", "old", "old", "mine"]
    );
    let text = edit_json_hook(raw, event, Some("old"), Some("new")).unwrap();
    assert_eq!(
        json_hook_commands(&text, event).unwrap(),
        ["old ", "mine", "new"]
    );
    assert!(text.contains(r#"/* keep */ {"type":"prompt","command":"old"}"#));
    assert!(text.contains("// retain the new user's group"));
    assert!(text.contains(r#""PreCompact" : [  ]"#));
    assert_eq!(
        edit_json_hook(&text, event, Some("old"), Some("new")).unwrap(),
        text
    );
    assert_eq!(
        edit_json_hook(&text, event, Some("new"), Some("new")).unwrap(),
        text
    );
    let removed = edit_json_hook(&text, event, Some("new"), None).unwrap();
    assert_eq!(
        json_hook_commands(&removed, event).unwrap(),
        ["old ", "mine"]
    );
    assert_eq!(
        edit_json_hook(&removed, event, Some("new"), None).unwrap(),
        removed
    );
}

#[test]
fn hooks_create_missing_paths_and_reject_malformed_handlers() {
    for raw in ["", "{}", r#"{"hooks":{}}"#, r#"{"hooks":{"E":[]}}"#] {
        let text = edit_json_hook(raw, "E", None, Some("test")).unwrap();
        assert_eq!(json_hook_commands(&text, "E").unwrap(), ["test"]);
        let removed = edit_json_hook(&text, "E", Some("test"), None).unwrap();
        assert!(json_hook_commands(&removed, "E").unwrap().is_empty());
    }
    let raw = r#"{"hooks":{"E":[{"hooks":[{"type":"command","command":123}]}]}}"#;
    assert!(
        edit_json_hook(raw, "E", None, Some("test"))
            .unwrap_err()
            .to_string()
            .contains("hooks.E[0].hooks[0].command")
    );
}
