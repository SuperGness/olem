use crate::sync_id::Lock;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const FLIGHT_RING_CAP: usize = 256;
const FLIGHT_LOG_ROTATE_BYTES: u64 = 4 * 1024 * 1024;

static REQ_ID_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DegradeNotice {
    pub code: String,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhaseTimers {
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub queue_ms: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub lock_ms: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub io_ms: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub compute_ms: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub sqlite_ms: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub verify_ms: u32,
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlightEntry {
    pub ts_ms: u64,
    pub req_id: u64,
    pub tool: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub op_id: Option<String>,
    pub worktree: String,
    pub status: String,
    pub dur_ms: u64,
    #[serde(default)]
    pub phases: PhaseTimers,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub degraded: Vec<DegradeNotice>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
}

#[derive(Default)]
struct FlightState {
    ring: VecDeque<FlightEntry>,
    log_path: Option<PathBuf>,
    log_file: Option<File>,
    log_bytes: u64,
}

static FLIGHT_RECORDER: OnceLock<Lock<FlightState>> = OnceLock::new();

fn recorder() -> &'static Lock<FlightState> {
    FLIGHT_RECORDER.get_or_init(|| Lock::new(FlightState::default()))
}

#[inline]
pub fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[inline]
pub fn next_req_id() -> u64 {
    REQ_ID_SEQ.fetch_add(1, Ordering::Relaxed)
}

/// Initializes the rotating JSONL flight log file. Must only be called AFTER acquiring `LeaderLock`.
pub fn init_flight_log_file(path: impl AsRef<Path>) -> std::io::Result<()> {
    let path = path.as_ref().to_path_buf();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let file = OpenOptions::new().create(true).append(true).open(&path)?;
    let size = file.metadata()?.len();
    let mut state = recorder().lock();
    state.log_path = Some(path);
    state.log_file = Some(file);
    state.log_bytes = size;
    Ok(())
}

fn append_jsonl_locked(state: &mut FlightState, mut line: String) {
    let Some(path) = &state.log_path else {
        return;
    };
    line.push('\n');
    let result = (|| -> std::io::Result<()> {
        if state.log_bytes >= FLIGHT_LOG_ROTATE_BYTES {
            state.log_file.take();
            match fs::rename(path, path.with_extension("jsonl.1")) {
                Ok(()) => state.log_bytes = 0,
                Err(_) => {
                    // If rename fails (e.g. Windows handle contention or directory permissions),
                    // truncate or continue appending instead of failing every future log record.
                    let reopened = OpenOptions::new()
                        .create(true)
                        .write(true)
                        .truncate(true)
                        .open(path)?;
                    state.log_file = Some(reopened);
                    state.log_bytes = 0;
                }
            }
        }
        let file = match &mut state.log_file {
            Some(file) => file,
            slot => slot.insert(OpenOptions::new().create(true).append(true).open(path)?),
        };
        file.write_all(line.as_bytes())?;
        state.log_bytes = state.log_bytes.saturating_add(line.len() as u64);
        Ok(())
    })();
    if let Err(err) = result {
        let trimmed = line.trim_end_matches('\n');
        let _ = writeln!(
            std::io::stderr(),
            "flight_log_write_failed path={} error={err}\n{trimmed}",
            path.display()
        );
    }
}

pub fn record_flight(entry: FlightEntry) {
    let serialized = serde_json::to_string(&entry).ok();
    let mut state = recorder().lock();
    if state.ring.len() >= FLIGHT_RING_CAP {
        state.ring.pop_front();
    }
    state.ring.push_back(entry);
    if let Some(line) = serialized {
        append_jsonl_locked(&mut state, line);
    }
}

pub fn recent_flights(limit: usize) -> Vec<FlightEntry> {
    let state = recorder().lock();
    let take = limit.min(state.ring.len());
    state.ring.range(state.ring.len() - take..).cloned().collect()
}

pub fn log_daemon_event(level: &str, event: &str, detail: &str) {
    let line = serde_json::json!({
        "ts_ms": now_epoch_ms(),
        "level": level,
        "event": event,
        "detail": detail,
        "pid": std::process::id(),
    })
    .to_string();
    let mut state = recorder().lock();
    if state.log_path.is_some() {
        append_jsonl_locked(&mut state, line);
    } else {
        let _ = writeln!(std::io::stderr(), "{line}");
    }
}
