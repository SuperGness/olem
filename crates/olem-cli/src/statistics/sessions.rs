//! Gain 和桌面端共用会话格式，分别按滚动时间窗口和本地日期统计。
use super::JsonlHost;
use serde_json::Value;
use std::path::Path;

mod antigravity;
mod dsh;
pub use dsh::dsh_frames;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Jsonl(JsonlHost),
    Antigravity,
    Dsh,
}

impl Source {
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

    pub fn directory(self, event: &Value) -> Option<&Path> {
        match self {
            Self::Jsonl(host) => host.directory(event),
            Self::Dsh if event["type"] == "session" => event["cwd"].as_str().map(Path::new),
            _ => None,
        }
    }

    pub fn timestamp<T>(self, event: &Value, parse: impl Fn(&Value) -> Option<T>) -> Option<T> {
        match self {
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
