//! Gain 和桌面端共用会话格式，分别按滚动时间窗口和本地日期统计。
use super::JsonlHost;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

mod antigravity;
pub(super) mod codex;
mod dsh;
pub use dsh::dsh_frames;

// 按会话去重。请求缺少工作目录时先保留原始时间，完成记录可能补全目录。
#[derive(Default)]
pub struct CallIds<T> {
    seen: HashSet<String>,
    pending: HashMap<String, T>,
}

impl<T> CallIds<T> {
    pub fn resolve(&mut self, id: Option<String>, dir: &Path, data: T) -> Option<T> {
        let Some(id) = id else { return Some(data) };
        if !dir.is_absolute() {
            if !self.seen.contains(&id) {
                self.pending.entry(id).or_insert(data);
            }
            return None;
        }
        let original = self.pending.remove(&id).unwrap_or(data);
        self.seen.insert(id).then_some(original)
    }

    pub fn unassigned(&self) -> impl Iterator<Item = &T> {
        self.pending.values()
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Source {
    Jsonl(JsonlHost),
    Antigravity,
    Dsh,
}

// Pi 先记录一轮请求，再逐条记录结果。只看路由元数据排除同名脚本和其他服务，
// 不从结果新增调用。旧日志缺少结果时仍按请求统计。
pub enum PiEvent<'a> {
    Assistant,
    OtherTool(&'a str),
}

impl Source {
    pub fn pi_event(self, event: &Value) -> Option<PiEvent<'_>> {
        if self != Self::Jsonl(JsonlHost::Pi) || event["type"] != "message" {
            return None;
        }
        let message = &event["message"];
        match message["role"].as_str()? {
            "assistant" => Some(PiEvent::Assistant),
            "toolResult" if message["toolName"] == "mcp" => {
                let details = &message["details"];
                let id = message["toolCallId"].as_str()?;
                let other = details["mode"] == "script_tool"
                    || (details["mode"] == "call"
                        && details["server"].as_str().is_some_and(|s| s != "olem"));
                other.then_some(PiEvent::OtherTool(id))
            }
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Jsonl(host) => host.name(),
            Self::Antigravity => "agy",
            Self::Dsh => "dsh",
        }
    }

    pub fn accepts(self, path: &Path) -> bool {
        match self {
            Self::Antigravity => path.file_name().is_some_and(|s| s == "transcript.jsonl"),
            Self::Dsh => path.file_name().is_some_and(|s| {
                let name = s.to_string_lossy();
                name.ends_with(".jsonl.zstd") || name.ends_with(".jsonl")
            }),
            Self::Jsonl(_) => path.extension().is_some_and(|s| s == "jsonl"),
        }
    }

    // Codex 归档会话时保留 rollout 文件名，移动前后属于同一份日志。
    pub fn log_key(self, path: &Path) -> &std::ffi::OsStr {
        if self == Self::Jsonl(JsonlHost::Codex)
            && let Some(name) = path.file_name()
            && name.as_encoded_bytes().starts_with(b"rollout-")
        {
            name
        } else {
            path.as_os_str()
        }
    }

    pub fn dedup_rollouts(self, files: &mut Vec<PathBuf>) {
        if self != Self::Jsonl(JsonlHost::Codex) {
            return;
        }
        files.sort_by(|a, b| self.log_key(a).cmp(self.log_key(b)));
        files.dedup_by(|next, kept| {
            if self.log_key(next) != self.log_key(kept) {
                return false;
            }
            // 会话日志按行追加。只在同名副本并存时比较长度，保留较长的一份。
            let size = |path: &Path| path.metadata().ok().map(|m| m.len());
            if size(next) > size(kept) {
                std::mem::swap(next, kept);
            }
            true
        });
    }

    pub fn directory(self, event: &Value) -> Option<&Path> {
        match self {
            Self::Jsonl(host) => host.directory(event),
            Self::Dsh if event["type"] == "session" => event["cwd"].as_str().map(Path::new),
            _ => None,
        }
    }

    pub fn timestamp<T>(self, event: &Value, parse: impl Fn(&Value) -> Option<T>) -> Option<T> {
        match self {
            // 跨日或跨越统计窗口的工具调用按发起时间归属。
            Self::Jsonl(JsonlHost::Codex)
                if event["type"] == "event_msg"
                    && event["payload"]["type"] == "item_completed"
                    && matches!(
                        event["payload"]["item"]["type"].as_str(),
                        Some("McpToolCall" | "CommandExecution")
                    ) =>
            {
                parse(&event["payload"]["started_at_ms"]).or_else(|| parse(&event["timestamp"]))
            }
            Self::Jsonl(_) => {
                parse(&event["timestamp"]).or_else(|| parse(&event["message"]["timestamp"]))
            }
            Self::Dsh => parse(&event["time"]),
            Self::Antigravity if antigravity::is_model_step(event) => parse(&event["created_at"]),
            Self::Antigravity => None,
        }
    }

    pub fn requests(
        self,
        event: &Value,
        visit: impl FnMut(&Value, &str, &Value),
    ) -> serde_json::Result<()> {
        match self {
            Self::Jsonl(host) => host.requests(event, visit),
            Self::Dsh => dsh::requests(event, visit),
            Self::Antigravity => antigravity::requests(event, visit),
        }
    }
}
