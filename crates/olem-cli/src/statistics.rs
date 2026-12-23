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
        let payload = &event["payload"];
        let message = &event["message"];
        let (tag, arguments) = match self {
            Self::Codex if kind == "response_item" && payload["type"] == "function_call" => {
                if let Some(name) = payload["name"].as_str() {
                    let parsed;
                    let args = if let Some(encoded) = payload["arguments"].as_str() {
                        parsed = serde_json::from_str::<Value>(encoded)?;
                        &parsed
                    } else {
                        &payload["arguments"]
                    };
                    visit(&payload["call_id"], name, args);
                }
                return Ok(());
            }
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
                visit(&part["id"], name, &part[arguments]);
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

pub const MCP_TOOLS: [&str; 5] = [
    "olem_explore",
    "olem_impact",
    "olem_apply",
    "olem_verify",
    "olem_code_mode",
];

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

pub fn mcp_root(args: &Value) -> Option<&str> {
    std::iter::once("worktree_root")
        .chain(olem_proto::query_args::ROOT_ALIASES)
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
            JsonlHost::Claude => (
                v.pointer("/message/usage").or_else(|| v.get("usage")),
                event == Some("assistant"),
            ),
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
                if u.get(read).is_none() && u.get(write).is_none() {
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
