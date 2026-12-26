use crate::statistics::MCP_TOOLS;
use serde_json::{Value, json};

// 同一次调用的请求和完成记录共用调用 ID，交给会话扫描器去重。
pub(crate) fn requests(
    event: &Value,
    mut visit: impl FnMut(&Value, &str, &Value),
) -> serde_json::Result<()> {
    let payload = &event["payload"];
    let (id, call, name) = match (event["type"].as_str(), payload["type"].as_str()) {
        (Some("response_item"), Some("function_call")) => {
            let name = payload["name"].as_str();
            let name = match payload.get("namespace") {
                Some(namespace) if !namespace.is_null() => namespace
                    .as_str()
                    .and_then(|namespace| namespace.strip_prefix("mcp__"))
                    .and_then(|server| mcp_tool(server, name)),
                _ => name,
            };
            (&payload["call_id"], payload, name)
        }
        (Some("event_msg"), Some("item_completed")) => {
            let item = &payload["item"];
            match item["type"].as_str() {
                Some("McpToolCall") => (&item["id"], item, invocation_tool(item)),
                Some("CommandExecution") => {
                    if let Some(cmd) = shell_command(item) {
                        let cwd = item["cwd"]
                            .as_str()
                            .and_then(olem_proto::parse_file_uri_or_path);
                        let args = json!({"cmd":cmd, "workdir":cwd});
                        visit(&item["id"], "exec_command", &args);
                    }
                    return Ok(());
                }
                _ => return Ok(()),
            }
        }
        (Some("event_msg"), Some("mcp_tool_call_end")) => {
            let call = &payload["invocation"];
            (&payload["call_id"], call, invocation_tool(call))
        }
        _ => return Ok(()),
    };
    if let Some(name) = name {
        let args = &call["arguments"];
        if let Some(encoded) = args.as_str() {
            if encoded.trim().is_empty() {
                let empty = json!({});
                visit(id, name, &empty);
            } else if let Ok(decoded) = serde_json::from_str(encoded) {
                visit(id, name, &decoded);
            } else {
                visit(id, name, args);
            }
        } else {
            visit(id, name, args);
        }
    }
    Ok(())
}

fn invocation_tool(call: &Value) -> Option<&str> {
    mcp_tool(call["server"].as_str()?, call["tool"].as_str())
}

fn mcp_tool<'a>(server: &str, name: Option<&'a str>) -> Option<&'a str> {
    let name = name?;
    match server {
        "olem" if MCP_TOOLS.contains(&name) => Some(name),
        "magpie" if name == "call_tool" => Some(name),
        "magpie"
            if name
                .strip_prefix("olem__")
                .is_some_and(|tool| MCP_TOOLS.contains(&tool)) =>
        {
            Some(name)
        }
        _ => None,
    }
}

// 只从 Codex 启动的 Shell 参数中取命令，不读取输出、用户终端或后续输入。
fn shell_command(item: &Value) -> Option<&str> {
    if !matches!(item["source"].as_str()?, "agent" | "unified_exec_startup") {
        return None;
    }
    let [shell, flags @ .., cmd] = item["command"].as_array()?.as_slice() else {
        return None;
    };
    let exe = shell
        .as_str()?
        .rsplit(['/', '\\'])
        .next()?
        .to_ascii_lowercase();
    let valid = match exe.strip_suffix(".exe").unwrap_or(&exe) {
        "sh" | "bash" | "zsh" => {
            matches!(flags, [Value::String(flag)] if flag.eq_ignore_ascii_case("-lc") || flag.eq_ignore_ascii_case("-c"))
        }
        "cmd" => matches!(flags, [Value::String(flag)] if flag.eq_ignore_ascii_case("/c")),
        "powershell" | "pwsh" => {
            matches!(flags, [Value::String(flag)] if flag.eq_ignore_ascii_case("-command"))
                || matches!(flags, [Value::String(profile), Value::String(flag)] if profile.eq_ignore_ascii_case("-noprofile") && flag.eq_ignore_ascii_case("-command"))
        }
        _ => false,
    };
    valid.then_some(cmd.as_str()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_json_arguments_are_recorded_as_an_empty_object() {
        let event = json!({
            "type": "response_item",
            "payload": {
                "type": "function_call",
                "namespace": "mcp__olem",
                "name": "olem_explore",
                "call_id": "call-1",
                "arguments": ""
            }
        });
        let mut seen = None;
        requests(&event, |_, name, args| {
            seen = Some((name.to_owned(), args.clone()))
        })
        .unwrap();
        assert_eq!(seen, Some(("olem_explore".to_owned(), json!({}))));
    }

    #[test]
    fn malformed_string_arguments_are_recorded_without_failing_the_event() {
        let event = json!({
            "type": "response_item",
            "payload": {
                "type": "function_call",
                "namespace": "mcp__olem",
                "name": "olem_explore",
                "call_id": "call-2",
                "arguments": "not-json"
            }
        });
        let mut seen = None;
        requests(&event, |_, name, args| {
            seen = Some((name.to_owned(), args.clone()))
        })
        .unwrap();
        assert_eq!(seen, Some(("olem_explore".to_owned(), json!("not-json"))));
    }

    #[test]
    fn unknown_namespaces_are_not_treated_as_native_tool_names() {
        let unknown_namespace = json!({
            "type": "response_item",
            "payload": {
                "type": "function_call",
                "namespace": "functions",
                "name": "exec_command",
                "call_id": "call-3",
                "arguments": {}
            }
        });
        let mut seen = false;
        requests(&unknown_namespace, |_, _, _| seen = true).unwrap();
        assert!(!seen);

        let native = json!({
            "type": "response_item",
            "payload": {
                "type": "function_call",
                "name": "exec_command",
                "call_id": "call-4",
                "arguments": {}
            }
        });
        requests(&native, |_, name, _| {
            assert_eq!(name, "exec_command");
            seen = true;
        })
        .unwrap();
        assert!(seen);
    }

    #[test]
    fn unknown_magpie_tools_are_ignored() {
        assert_eq!(mcp_tool("magpie", Some("olem__unknown")), None);
    }

    #[test]
    fn null_namespace_preserves_native_tool_calls() {
        let event = json!({
            "type": "response_item",
            "payload": {
                "type": "function_call",
                "namespace": null,
                "name": "exec_command",
                "call_id": "call-null-namespace",
                "arguments": {}
            }
        });
        let mut seen = false;
        requests(&event, |_, name, _| {
            assert_eq!(name, "exec_command");
            seen = true;
        })
        .unwrap();
        assert!(seen);
    }

    #[test]
    fn windows_shell_flags_are_case_insensitive() {
        let item = json!({
            "source": "agent",
            "command": ["pwsh.exe", "-NoProfile", "-COMMAND", "echo ok"]
        });
        assert_eq!(shell_command(&item), Some("echo ok"));
    }
}
