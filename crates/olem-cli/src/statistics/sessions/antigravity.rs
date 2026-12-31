use crate::statistics::{decode_arguments, mcp_root_for_tool, olem_call};
use serde_json::{Value, json};
use std::borrow::Cow;

// Antigravity 可以将参数逐个编码为 JSON 字符串，包括 cwd 本身。
fn text(value: &Value) -> Cow<'_, str> {
    let raw = value.as_str().unwrap_or_default();
    if raw.starts_with('"')
        && let Ok(decoded) = serde_json::from_str::<String>(raw)
    {
        return Cow::Owned(decoded);
    }
    Cow::Borrowed(raw)
}

pub(super) fn is_model_step(event: &Value) -> bool {
    event["source"]
        .as_str()
        .is_some_and(|s| s.eq_ignore_ascii_case("MODEL"))
        && !event["type"]
            .as_str()
            .is_some_and(|s| s.eq_ignore_ascii_case("CHECKPOINT"))
}

pub(super) fn requests(
    event: &Value,
    mut visit: impl FnMut(&Value, &str, &Value),
) -> serde_json::Result<()> {
    if !is_model_step(event) {
        return Ok(());
    }
    let mut result = Ok(());
    for call in event["tool_calls"].as_array().into_iter().flatten() {
        // 单个调用的参数损坏时，同一步里的其他调用依然有效。
        if let Err(error) = visit_call(call, &mut visit) {
            result = Err(error);
        }
    }
    result
}

fn visit_call(
    call: &Value,
    visit: &mut impl FnMut(&Value, &str, &Value),
) -> serde_json::Result<()> {
    let args = &call["args"];
    let id = call.get("id").unwrap_or(&call["call_id"]);
    let Some(name) = call["name"].as_str() else {
        return Ok(());
    };
    let tool;
    let (name, args) = match name {
        "call_mcp_tool" => {
            if !matches!(text(&args["ServerName"]).as_ref(), "olem" | "olem_olem") {
                return Ok(());
            }
            tool = text(&args["ToolName"]);
            (tool.as_ref(), &args["Arguments"])
        }
        "run_command" => {
            let command = json!({"command":text(&args["CommandLine"]), "cwd":text(&args["Cwd"])});
            visit(id, "shell_command", &command);
            return Ok(());
        }
        _ => {
            let direct = name
                .strip_prefix("mcp_olem_olem_")
                .filter(|s| s.starts_with("olem_"))
                .or_else(|| name.strip_prefix("mcp_olem_"))
                .unwrap_or(name);
            (direct, args)
        }
    };
    let Some((tool, inner)) = olem_call(name, args) else {
        if call["name"] == name {
            visit(id, name, args);
        }
        return Ok(());
    };
    let inner = decode_arguments(inner)?;
    if let Some(root) = mcp_root_for_tool(tool, &inner).filter(|s| s.starts_with('"')) {
        let path = serde_json::from_str::<String>(root)?;
        visit(id, tool, &json!({"cwd": path}));
    } else {
        visit(id, tool, &inner);
    }
    Ok(())
}
