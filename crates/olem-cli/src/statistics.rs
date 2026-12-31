//! Shared accounting and structured session records for Gain and Desktop.
pub mod sessions;

use anyhow::{Context, Result};
use olem_store::ToolTelemetryTotals;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::path::Path;

pub const BYTES_PER_TOKEN_ESTIMATE: u64 = 4;

pub fn net_saved_tokens(bytes: i128) -> i128 {
    bytes.signum()
        * bytes
            .unsigned_abs()
            .div_ceil(BYTES_PER_TOKEN_ESTIMATE.into()) as i128
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LocalOlemGain {
    pub db_path: Option<String>,
    pub event_count: usize,
    pub duplicate_read_saved_bytes: u64,
    pub raw_log_bytes: u64,
    pub folded_log_bytes: u64,
    pub log_saved_bytes: u64,
    pub expanded_log_bytes: u64,
    pub expanded_log_events: usize,
    pub spill_reads: usize,
    pub spill_read_bytes: u64,
    /// Gross savings retain the published positive-only metric.
    pub total_saved_bytes: u64,
    pub net_saved_bytes: i128,
    pub redaction_count: u64,
    pub by_tool: BTreeMap<String, ToolTelemetryTotals>,
}

pub fn local_totals(
    by_tool: BTreeMap<String, ToolTelemetryTotals>,
    db_path: Option<String>,
) -> Result<LocalOlemGain> {
    let mut total = ToolTelemetryTotals::default();
    let mut spill_reads = 0;
    let mut spill_read_bytes = 0;
    for (name, tool) in &by_tool {
        if name == olem_store::SPILL_READ_TOOL {
            spill_reads = tool.events;
            spill_read_bytes = tool.folded_bytes;
        } else {
            total.add(tool)?;
        }
    }
    let gross = total
        .saved_read_bytes
        .checked_add(total.saved_log_bytes)
        .context("telemetry_events total saved bytes overflow")?;
    Ok(LocalOlemGain {
        db_path,
        event_count: total
            .events
            .checked_add(spill_reads)
            .context("telemetry_events count overflow")?,
        duplicate_read_saved_bytes: total.saved_read_bytes,
        raw_log_bytes: total.raw_bytes,
        folded_log_bytes: total.folded_bytes,
        log_saved_bytes: total.saved_log_bytes,
        expanded_log_bytes: total.expanded_log_bytes,
        expanded_log_events: total.expanded_log_events,
        spill_reads,
        spill_read_bytes,
        redaction_count: total.redaction_count,
        total_saved_bytes: gross,
        net_saved_bytes: i128::from(gross)
            - i128::from(total.expanded_log_bytes)
            - i128::from(spill_read_bytes),
        by_tool,
    })
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenUsage {
    pub entries: usize,
    pub missing: usize,
    pub input: u64,
    pub cache_read: u64,
    pub cache_create: u64,
    pub output: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum JsonlHost {
    Claude,
    Codex,
    Pi,
}

impl JsonlHost {
    pub fn name(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Pi => "pi",
        }
    }

    pub fn directory(self, event: &Value) -> Option<&Path> {
        let kind = event["type"].as_str().unwrap_or_default();
        match self {
            Self::Codex if matches!(kind, "session_meta" | "turn_context") => {
                &event["payload"]["cwd"]
            }
            Self::Claude => &event["cwd"],
            Self::Pi if kind == "session" => &event["cwd"],
            _ => return None,
        }
        .as_str()
        .map(Path::new)
    }

    /// Only structured tool requests. The callback never sees message text or tool output.
    pub fn requests(
        self,
        event: &Value,
        mut visit: impl FnMut(&Value, &str, &Value),
    ) -> serde_json::Result<()> {
        let kind = event["type"].as_str().unwrap_or_default();
        let message = &event["message"];
        let (tag, arguments) = match self {
            Self::Codex => return sessions::codex::requests(event, visit),
            Self::Claude if kind == "assistant" => ("tool_use", "input"),
            Self::Pi if kind == "message" && message["role"] == "assistant" => {
                ("toolCall", "arguments")
            }
            _ => return Ok(()),
        };
        for part in message["content"].as_array().into_iter().flatten() {
            if part["type"] == tag
                && let Some(name) = part["name"].as_str()
            {
                let args = &part[arguments];
                let (name, args) = if self == Self::Pi {
                    let Some(request) = pi_request(name, args) else {
                        continue;
                    };
                    request
                } else {
                    (name, args)
                };
                visit(&part["id"], name, args);
            }
        }
        Ok(())
    }
}

// 宿主和 Magpie 都可能把工具参数序列化为字符串。已有 JSON 对象直接借用。
pub fn decode_arguments(args: &Value) -> serde_json::Result<Cow<'_, Value>> {
    match args.as_str() {
        Some(raw) if !raw.trim().is_empty() => serde_json::from_str(raw).map(Cow::Owned),
        _ => Ok(Cow::Borrowed(args)),
    }
}

pub const MCP_TOOLS: [&str; 6] = [
    "olem_explore",
    "olem_impact",
    "olem_apply",
    "olem_verify",
    "olem_code_mode",
    "olem_exec",
];

#[derive(Debug, Clone, Serialize)]
pub struct ToolUsage {
    pub name: String,
    pub calls: Option<usize>,
    pub net_saved_tokens: Option<i128>,
    pub net_saved_bytes: Option<i128>,
    pub by_host: BTreeMap<String, usize>,
}

pub fn tool_usage<'a>(
    counts: impl Iterator<Item = (&'a str, &'a str, usize)>,
    observed: usize,
    complete: bool,
    local: Option<&LocalOlemGain>,
) -> Result<Vec<ToolUsage>> {
    let mut calls: BTreeMap<String, BTreeMap<String, usize>> = MCP_TOOLS
        .into_iter()
        .map(|name| (name.to_owned(), BTreeMap::new()))
        .collect();
    let mut classified = 0;
    for (host, tool, n) in counts {
        *calls
            .entry(tool.to_owned())
            .or_default()
            .entry(host.to_owned())
            .or_default() += n;
        classified += n;
    }
    // 旧历史可能只保留按宿主的次数。只在无法重读原会话时单列。
    if observed > classified {
        calls.entry("unknown".into()).or_default();
    }
    let mut savings = BTreeMap::<String, BTreeMap<String, ToolTelemetryTotals>>::new();
    if let Some(local) = local {
        for (name, values) in &local.by_tool {
            let tool = match name.as_str() {
                olem_store::SPILL_READ_TOOL => "olem_explore".to_owned(),
                "explore" | "verify" | "apply" | "impact" | "exec" | "code_mode" => {
                    format!("olem_{name}")
                }
                _ => name.clone(),
            };
            calls.entry(tool.clone()).or_default();
            savings
                .entry(tool)
                .or_default()
                .insert(name.clone(), values.clone());
        }
    }
    let mut tools = Vec::new();
    for (name, by_host) in calls {
        let bytes = savings
            .remove(&name)
            .map(|group| local_totals(group, None).map(|v| v.net_saved_bytes))
            .transpose()?;
        let count = if name == "unknown" {
            Some(observed - classified)
        } else if !by_host.is_empty() || (observed == classified && complete) {
            Some(by_host.values().sum())
        } else {
            None
        };
        tools.push(ToolUsage {
            name,
            calls: count,
            net_saved_bytes: bytes,
            net_saved_tokens: bytes.map(net_saved_tokens),
            by_host,
        });
    }
    tools.sort_by(|a, b| {
        b.calls
            .cmp(&a.calls)
            .then_with(|| b.net_saved_tokens.cmp(&a.net_saved_tokens))
    });
    Ok(tools)
}

// pi-mcp-adapter 支持通用代理和单个服务的代理。两者都只统计外层请求一次。
fn pi_request<'a>(name: &'a str, args: &'a Value) -> Option<(&'a str, &'a Value)> {
    let proxy = matches!(name, "mcp" | "mcp__olem");
    let (name, args) = if proxy {
        if args.get("server").is_some_and(|server| server != "olem")
            || args.get("action").is_some()
            || args.get("cancelTask").is_some()
        {
            return None;
        }
        (args["tool"].as_str()?, &args["args"])
    } else {
        (name, args)
    };
    // 适配器可为工具加上服务名前缀。只还原已知 Olem 工具，避免把代理内的 read 等算作原生操作。
    let tool = ["olem_", "mcp__olem_", "mcp__olem__"]
        .into_iter()
        .filter_map(|prefix| name.strip_prefix(prefix))
        .find(|tool| MCP_TOOLS.contains(tool))
        .unwrap_or(name);
    (!proxy || MCP_TOOLS.contains(&tool)).then_some((tool, args))
}

pub fn olem_call<'a>(name: &str, args: &'a Value) -> Option<(&'static str, &'a Value)> {
    let (tool, args) = match name {
        "mcp__magpie__call_tool" | "mcp__magpie.call_tool" | "call_tool" => (
            args["name"].as_str()?.trim().strip_prefix("olem__")?,
            &args["arguments"],
        ),
        _ => (
            [
                "mcp__olem__",
                "mcp__olem.",
                "mcp__magpie__olem__",
                "mcp__magpie.olem__",
                "olem__",
            ]
            .into_iter()
            .find_map(|prefix| name.strip_prefix(prefix))
            .unwrap_or(name),
            args,
        ),
    };
    MCP_TOOLS
        .into_iter()
        .find(|&n| n == tool)
        .map(|name| (name, args))
}

pub fn mcp_root_for_tool<'a>(tool: &str, args: &'a Value) -> Option<&'a str> {
    std::iter::once("worktree_root")
        .chain(olem_proto::query_args::ROOT_ALIASES)
        .filter(|&key| !(tool == "olem_exec" && key == "workdir"))
        .filter_map(|key| args[key].as_str().map(str::trim))
        .find(|dir| !dir.is_empty())
}

// Only shell separators before the command can be discarded. A final space
// or tab may be escaped and belong to the last argument.
pub fn standalone_bash_command(input: &str) -> Option<&str> {
    let cmd = input.trim_start_matches([' ', '\t']);
    if cmd.is_empty()
        || cmd.contains(['|', '>', '<', '&', ';', '\n', '\r', '`'])
        || cmd.contains("$(")
    {
        return None;
    }
    Some(cmd)
}

impl TokenUsage {
    pub fn add(&mut self, other: &Self) -> Result<()> {
        self.entries += other.entries;
        self.missing += other.missing;
        self.input = self
            .input
            .checked_add(other.input)
            .context("input token total overflow")?;
        self.cache_read = self
            .cache_read
            .checked_add(other.cache_read)
            .context("cache read token total overflow")?;
        self.cache_create = self
            .cache_create
            .checked_add(other.cache_create)
            .context("cache write token total overflow")?;
        self.output = self
            .output
            .checked_add(other.output)
            .context("output token total overflow")?;
        Ok(())
    }

    pub fn observe(&mut self, host: JsonlHost, v: &Value) -> Result<()> {
        let event = v.get("type").and_then(Value::as_str);
        let (usage, expected) = match host {
            JsonlHost::Pi => {
                if event != Some("message")
                    || v.pointer("/message/role").and_then(Value::as_str) != Some("assistant")
                {
                    return Ok(());
                }
                (v.pointer("/message/usage"), true)
            }
            JsonlHost::Claude => {
                if matches!(event, Some("result" | "summary" | "system" | "user")) {
                    return Ok(());
                }
                (
                    v.pointer("/message/usage").or_else(|| v.get("usage")),
                    event == Some("assistant"),
                )
            }
            JsonlHost::Codex => (
                v.pointer("/payload/info/last_token_usage")
                    .or_else(|| v.get("usage")),
                event == Some("token_count"),
            ),
        };
        let Some(u) = usage else {
            self.missing += usize::from(expected);
            return Ok(());
        };
        let number = |key: &str| u.get(key).and_then(Value::as_u64).unwrap_or(0);
        let (input, cache_read, cache_create, output) = match host {
            JsonlHost::Codex => {
                let Some(cached) = u
                    .get("cached_input_tokens")
                    .or_else(|| u.get("cached_tokens"))
                    .or_else(|| u.pointer("/input_tokens_details/cached_tokens"))
                    .and_then(Value::as_u64)
                else {
                    self.missing += 1;
                    return Ok(());
                };
                // Codex includes cached input in its input total. Claude and Pi already exclude it.
                (
                    number("input_tokens").saturating_sub(cached),
                    cached,
                    0,
                    number("output_tokens"),
                )
            }
            JsonlHost::Claude | JsonlHost::Pi => {
                let (input, read, write, output) = if matches!(host, JsonlHost::Pi) {
                    ("input", "cacheRead", "cacheWrite", "output")
                } else {
                    (
                        "input_tokens",
                        "cache_read_input_tokens",
                        "cache_creation_input_tokens",
                        "output_tokens",
                    )
                };
                if u.get(read).and_then(Value::as_u64).is_none()
                    && u.get(write).and_then(Value::as_u64).is_none()
                {
                    self.missing += 1;
                    return Ok(());
                }
                (number(input), number(read), number(write), number(output))
            }
        };
        self.add(&Self {
            entries: 1,
            missing: 0,
            input,
            cache_read,
            cache_create,
            output,
        })
    }
}

fn looks_like_windows_command(input: &str) -> bool {
    input.split_whitespace().any(|word| {
        let word = word.trim_matches(['\'', '"']);
        let bytes = word.as_bytes();
        let drive_path = bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && bytes[2] == b'\\';
        word.to_ascii_lowercase().ends_with(".exe")
            || drive_path
            || word.starts_with("\\\\")
            || word.starts_with(".\\")
            || word.starts_with("..\\")
    })
}

fn split_windows_command_words(input: &str) -> Option<Vec<String>> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut quote = None;
    let mut in_word = false;
    for ch in input.chars() {
        match ch {
            '\'' | '"' if quote.is_none() => {
                quote = Some(ch);
                in_word = true;
            }
            ch if quote == Some(ch) => quote = None,
            ' ' | '\t' | '\n' | '\r' if quote.is_none() => {
                if in_word {
                    words.push(std::mem::take(&mut current));
                    in_word = false;
                }
            }
            ch => {
                current.push(ch);
                in_word = true;
            }
        }
    }
    if quote.is_some() {
        return None;
    }
    if in_word {
        words.push(current);
    }
    Some(words)
}

/// Parses a standalone `olem explore|apply|verify|exec|exec-slice` shell command line
/// without instantiating the full clap command tree. Stops flag scanning before the
/// child command so `--root` inside `exec` or quoted `verify --cmd` cannot redirect attribution.
pub fn parse_olem_cli_call(command: &str) -> Option<(String, Option<String>)> {
    let command = standalone_bash_command(command)?;
    if !command.contains("olem") {
        return None;
    }
    let words = if looks_like_windows_command(command) {
        split_windows_command_words(command)?
    } else {
        olem_proto::split_posix_shell_words(command)?
    };
    let mut words = words.into_iter();
    let exe = words.next()?;
    let executable = exe.rsplit(['/', '\\']).next()?;
    if !executable.eq_ignore_ascii_case("olem") && !executable.eq_ignore_ascii_case("olem.exe") {
        return None;
    }
    let subcommand = words.next()?;
    if !matches!(
        subcommand.as_str(),
        "explore" | "apply" | "verify" | "exec" | "exec-slice"
    ) {
        return None;
    }
    let mut root = None;
    while let Some(word) = words.next() {
        if word == "--" || !word.starts_with('-') {
            break;
        }
        if word == "--root" {
            root = Some(words.next()?);
            continue;
        }
        if let Some(value) = word.strip_prefix("--root=") {
            root = Some(value.to_owned());
            continue;
        }
        let option = word.split_once('=').map_or(word.as_str(), |(name, _)| name);
        let value_flag = match subcommand.as_str() {
            "explore" => matches!(
                option,
                "--git-ref"
                    | "--svn-rev"
                    | "--svn"
                    | "--read"
                    | "--files"
                    | "--lexical"
                    | "--regex"
                    | "--ast"
                    | "--lang"
                    | "--outline"
                    | "--spill-id"
                    | "--spill-query"
                    | "--spill-offset"
                    | "--spill-limit"
            ),
            "apply" => option == "--request-json",
            "verify" => matches!(option, "--scope" | "--changed" | "--cmd"),
            "exec" => option == "--cwd",
            "exec-slice" => matches!(option, "--path" | "--line" | "--var"),
            _ => false,
        };
        let boolean_flag = match subcommand.as_str() {
            "verify" => matches!(option, "--rules" | "--local" | "--allow-network"),
            _ => false,
        };
        if value_flag {
            if !word.contains('=') {
                words.next()?;
            }
        } else if !boolean_flag {
            // Everything after the first unknown exec/verify option belongs to
            // the child command or a different CLI invocation.
            break;
        }
    }
    Some((subcommand, root))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn pi_proxies_only_forward_explicit_olem_requests() {
        let call = |name: &str, args: Value| json!({"type":"toolCall","id":"request","name":name,"arguments":args});
        let event = json!({"type":"message","message":{"role":"assistant","content":[
            call("mcp", json!({"search":"olem_impact"})),
            call("mcp", json!({"server":"olem","describe":"olem_impact"})),
            call("mcp", json!({"server":"other","tool":"olem_impact"})),
            call("mcp__other", json!({"tool":"olem_impact"})),
            call("mcp", json!({"action":"install","tool":"olem_apply"})),
            call("mcp", json!({"cancelTask":"olem/1","tool":"olem_verify"})),
            call("mcp", json!({"tool":"read","args":{"path":"file"}})),
            call("mcp__olem", json!({"tool":"olem_unknown"})),
            call("mcp", json!({"tool":"mcp__other__olem_exec"})),
            call("mcp", json!({"tool":"olem_explore","args":{"cwd":"a"}})),
            call("mcp__olem", json!({"tool":"olem_impact","args":"{}"})),
        ]}});
        let mut found = Vec::new();
        JsonlHost::Pi
            .requests(&event, |id, name, args| {
                assert_ne!(name, "read");
                if let Some((tool, input)) = olem_call(name, args) {
                    found.push(json!([id, tool, input]));
                }
            })
            .unwrap();
        assert_eq!(
            found,
            [
                json!(["request", "olem_explore", {"cwd":"a"}]),
                json!(["request", "olem_impact", "{}"]),
            ]
        );
        for tool in MCP_TOOLS {
            for prefix in ["", "olem_", "mcp__olem_", "mcp__olem__"] {
                let name = format!("{prefix}{tool}");
                let args = json!({"tool":name,"args":{}});
                assert_eq!(pi_request("mcp", &args), Some((tool, &args["args"])));
                assert_eq!(pi_request(&name, &args), Some((tool, &args)));
            }
        }
        assert!(olem_call("mcp", &json!({"tool":"olem_impact"})).is_none());
    }

    #[test]
    fn windows_cli_paths_preserve_backslashes_and_root_attribution() {
        assert_eq!(
            parse_olem_cli_call(r#"C:\Users\alice\.local\bin\olem.exe verify --root C:\work\repo"#),
            Some(("verify".to_string(), Some(r#"C:\work\repo"#.to_string())))
        );
        assert_eq!(
            parse_olem_cli_call(r#""C:\work\olem.exe" verify --root "C:\work\repo\""#),
            Some(("verify".to_string(), Some(r#"C:\work\repo\"#.to_string())))
        );
        assert_eq!(
            parse_olem_cli_call(r#".\olem.exe explore --root ..\repo"#),
            Some(("explore".to_string(), Some(r#"..\repo"#.to_string())))
        );
        assert_eq!(
            parse_olem_cli_call(r#"\\server\share\olem.exe verify --root \\server\share\repo"#),
            Some((
                "verify".to_string(),
                Some(r#"\\server\share\repo"#.to_string()),
            ))
        );
    }

    #[test]
    fn posix_escapes_and_leading_options_keep_root_attribution() {
        assert_eq!(
            parse_olem_cli_call(r#"olem verify --scope affected --root /tmp/repo"#),
            Some(("verify".to_string(), Some("/tmp/repo".to_string())))
        );
        assert_eq!(
            parse_olem_cli_call(r#"olem verify --root /tmp/repo\ with\ spaces"#),
            Some((
                "verify".to_string(),
                Some("/tmp/repo with spaces".to_string()),
            ))
        );
        assert_eq!(
            parse_olem_cli_call(r#"olem verify --cmd "cargo test" --root /tmp/repo"#),
            Some(("verify".to_string(), Some("/tmp/repo".to_string())))
        );
        assert_eq!(
            parse_olem_cli_call(r#"olem verify --cmd=pytest --root /tmp/repo"#),
            Some(("verify".to_string(), Some("/tmp/repo".to_string())))
        );
    }

    #[test]
    fn exec_child_flags_do_not_override_the_outer_root() {
        assert_eq!(
            parse_olem_cli_call("olem exec --local --root /child -- cargo test"),
            Some(("exec".to_string(), None))
        );
        assert_eq!(
            parse_olem_cli_call("olem exec --cwd /tmp --root /repo cargo test --root /child"),
            Some(("exec".to_string(), Some("/repo".to_string())))
        );
    }

    #[test]
    fn claude_jsonl_ignores_result_summary_double_count_and_null_cache_fields() {
        let mut usage = TokenUsage::default();
        usage
            .observe(
                JsonlHost::Claude,
                &json!({"type":"assistant","message":{"usage":{"input_tokens":100,"output_tokens":50,"cache_read_input_tokens":200,"cache_creation_input_tokens":0}}}),
            )
            .unwrap();
        usage
            .observe(
                JsonlHost::Claude,
                &json!({"type":"result","usage":{"input_tokens":100,"output_tokens":50,"cache_read_input_tokens":200,"cache_creation_input_tokens":0}}),
            )
            .unwrap();
        usage
            .observe(
                JsonlHost::Claude,
                &json!({"type":"assistant","message":{"usage":{"input_tokens":80,"output_tokens":40,"cache_read_input_tokens":null,"cache_creation_input_tokens":null}}}),
            )
            .unwrap();
        assert_eq!(usage.input, 100);
        assert_eq!(usage.output, 50);
        assert_eq!(usage.cache_read, 200);
        assert_eq!(usage.missing, 1);
    }
}
