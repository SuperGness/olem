use crate::sync_id::Lock;
use serde::{Deserialize, Serialize};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::future::Future;
use std::io::Write;
use std::marker::PhantomData;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

const FLIGHT_RING_CAP: usize = 256;
const FLIGHT_LOG_ROTATE_BYTES: u64 = 4 * 1024 * 1024;
const FLIGHT_LOG_ROTATE_RETRY_BYTES: u64 = 256 * 1024;

static REQ_ID_SEQ: AtomicU64 = AtomicU64::new(1);
static DISK_READ_FILES: AtomicU64 = AtomicU64::new(0);
static DISK_READ_BYTES: AtomicU64 = AtomicU64::new(0);
static DISK_WRITE_FILES: AtomicU64 = AtomicU64::new(0);
static DISK_WRITE_BYTES: AtomicU64 = AtomicU64::new(0);
static DISK_SKIPPED_OVERSIZE: AtomicU64 = AtomicU64::new(0);
static DISK_SKIPPED_BINARY: AtomicU64 = AtomicU64::new(0);

#[inline]
fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskIoCounters {
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub read_files: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub read_bytes: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub write_files: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub write_bytes: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub skipped_oversize: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub skipped_binary: u64,
}

impl DiskIoCounters {
    #[inline]
    pub fn delta_since(self, before: Self) -> Self {
        Self {
            read_files: self.read_files.saturating_sub(before.read_files),
            read_bytes: self.read_bytes.saturating_sub(before.read_bytes),
            write_files: self.write_files.saturating_sub(before.write_files),
            write_bytes: self.write_bytes.saturating_sub(before.write_bytes),
            skipped_oversize: self
                .skipped_oversize
                .saturating_sub(before.skipped_oversize),
            skipped_binary: self.skipped_binary.saturating_sub(before.skipped_binary),
        }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.read_files == 0
            && self.read_bytes == 0
            && self.write_files == 0
            && self.write_bytes == 0
            && self.skipped_oversize == 0
            && self.skipped_binary == 0
    }

    #[inline]
    pub fn total_bytes(&self) -> u64 {
        self.read_bytes.saturating_add(self.write_bytes)
    }
}

#[derive(Debug, Default)]
pub struct DiskIoBucket {
    read_files: AtomicU64,
    read_bytes: AtomicU64,
    write_files: AtomicU64,
    write_bytes: AtomicU64,
    skipped_oversize: AtomicU64,
    skipped_binary: AtomicU64,
}

impl DiskIoBucket {
    #[inline]
    pub fn snapshot(&self) -> DiskIoCounters {
        DiskIoCounters {
            read_files: self.read_files.load(Ordering::Relaxed),
            read_bytes: self.read_bytes.load(Ordering::Relaxed),
            write_files: self.write_files.load(Ordering::Relaxed),
            write_bytes: self.write_bytes.load(Ordering::Relaxed),
            skipped_oversize: self.skipped_oversize.load(Ordering::Relaxed),
            skipped_binary: self.skipped_binary.load(Ordering::Relaxed),
        }
    }

    #[inline]
    fn record_read(&self, bytes: u64) {
        self.read_files.fetch_add(1, Ordering::Relaxed);
        self.read_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    #[inline]
    fn record_write(&self, bytes: u64) {
        self.write_files.fetch_add(1, Ordering::Relaxed);
        self.write_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    #[inline]
    fn record_skip_oversize(&self) {
        self.skipped_oversize.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    fn record_skip_binary(&self) {
        self.skipped_binary.fetch_add(1, Ordering::Relaxed);
    }
}

tokio::task_local! {
    static TASK_DISK_IO: Arc<DiskIoBucket>;
}

thread_local! {
    static THREAD_DISK_IO: RefCell<Option<Arc<DiskIoBucket>>> = const { RefCell::new(None) };
}

/// Returns the active per-request disk I/O bucket for the current thread or Tokio task, if any.
#[inline]
pub fn current_disk_io_bucket() -> Option<Arc<DiskIoBucket>> {
    if let Some(bucket) = THREAD_DISK_IO.with(|cell| cell.borrow().clone()) {
        return Some(bucket);
    }
    TASK_DISK_IO.try_with(Arc::clone).ok()
}

/// Runs `fut` with `bucket` installed as the task-local per-request disk I/O accumulator.
pub async fn with_request_disk_io<F: Future>(bucket: Arc<DiskIoBucket>, fut: F) -> F::Output {
    TASK_DISK_IO.scope(bucket, fut).await
}

/// RAII guard binding an optional per-request `DiskIoBucket` to the current OS thread
/// (restoring any outer bucket on drop so Rayon work-stealing stays re-entrant and panic-safe).
pub struct DiskIoThreadGuard {
    prev: Option<Arc<DiskIoBucket>>,
    _not_send: PhantomData<*mut ()>,
}

impl Drop for DiskIoThreadGuard {
    fn drop(&mut self) {
        let prev = self.prev.take();
        THREAD_DISK_IO.with(|cell| {
            *cell.borrow_mut() = prev;
        });
    }
}

#[inline]
pub fn attach_disk_io_bucket(bucket: Option<Arc<DiskIoBucket>>) -> DiskIoThreadGuard {
    let prev = THREAD_DISK_IO.with(|cell| std::mem::replace(&mut *cell.borrow_mut(), bucket));
    DiskIoThreadGuard {
        prev,
        _not_send: PhantomData,
    }
}

/// `tokio::task::spawn_blocking` wrapper that propagates the caller's per-request `DiskIoBucket`.
pub fn spawn_blocking_with_disk_io<F, R>(f: F) -> tokio::task::JoinHandle<R>
where
    F: FnOnce() -> R + Send + 'static,
    R: Send + 'static,
{
    let bucket = current_disk_io_bucket();
    tokio::task::spawn_blocking(move || {
        let _guard = attach_disk_io_bucket(bucket);
        f()
    })
}

#[inline]
fn record_in_active_bucket(f: impl Fn(&DiskIoBucket)) {
    let handled = THREAD_DISK_IO.with(|cell| {
        if let Some(bucket) = cell.borrow().as_ref() {
            f(bucket);
            true
        } else {
            false
        }
    });
    if !handled {
        let _ = TASK_DISK_IO.try_with(|bucket| f(bucket));
    }
}

#[inline]
pub fn record_disk_read(bytes: u64) {
    DISK_READ_FILES.fetch_add(1, Ordering::Relaxed);
    DISK_READ_BYTES.fetch_add(bytes, Ordering::Relaxed);
    record_in_active_bucket(|b| b.record_read(bytes));
}

#[inline]
pub fn record_disk_write(bytes: u64) {
    DISK_WRITE_FILES.fetch_add(1, Ordering::Relaxed);
    DISK_WRITE_BYTES.fetch_add(bytes, Ordering::Relaxed);
    record_in_active_bucket(|b| b.record_write(bytes));
}

#[inline]
pub fn record_disk_skip_oversize() {
    DISK_SKIPPED_OVERSIZE.fetch_add(1, Ordering::Relaxed);
    record_in_active_bucket(DiskIoBucket::record_skip_oversize);
}

#[inline]
pub fn record_disk_skip_binary() {
    DISK_SKIPPED_BINARY.fetch_add(1, Ordering::Relaxed);
    record_in_active_bucket(DiskIoBucket::record_skip_binary);
}

#[inline]
pub fn snapshot_disk_io() -> DiskIoCounters {
    DiskIoCounters {
        read_files: DISK_READ_FILES.load(Ordering::Relaxed),
        read_bytes: DISK_READ_BYTES.load(Ordering::Relaxed),
        write_files: DISK_WRITE_FILES.load(Ordering::Relaxed),
        write_bytes: DISK_WRITE_BYTES.load(Ordering::Relaxed),
        skipped_oversize: DISK_SKIPPED_OVERSIZE.load(Ordering::Relaxed),
        skipped_binary: DISK_SKIPPED_BINARY.load(Ordering::Relaxed),
    }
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shape: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub io: Option<DiskIoCounters>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queue_wait_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_detail: Option<String>,
}

/// Formats an `anyhow::Error` cause chain into a concise, deduplicated single line
/// so root OS/SQLite/IPC causes are never lost across boundaries.
pub fn format_concise_error(err: &anyhow::Error) -> String {
    let mut parts: Vec<String> = Vec::new();
    for cause in err.chain() {
        let s = cause.to_string();
        let trimmed = s.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(prev) = parts.last_mut() {
            if *prev == trimmed
                || prev.contains(trimmed)
                || (trimmed.starts_with("Error code ") && trimmed.ends_with(prev.as_str()))
            {
                continue;
            }
            if trimmed.starts_with(prev.as_str()) {
                *prev = trimmed.to_string();
                continue;
            }
        }
        parts.push(trimmed.to_string());
    }
    if parts.is_empty() {
        err.to_string()
    } else {
        parts.join(": ")
    }
}

/// Extracts a human-readable message from a caught panic payload.
pub fn panic_payload_message(payload: &(dyn std::any::Any + Send)) -> String {
    payload
        .downcast_ref::<&str>()
        .map(|s| (*s).to_string())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "unknown panic payload".to_string())
}
#[derive(Default)]
struct FlightState {
    ring: VecDeque<FlightEntry>,
    log_path: Option<PathBuf>,
    log_file: Option<File>,
    log_bytes: u64,
    next_rotate_retry_bytes: u64,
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
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let file = OpenOptions::new().create(true).append(true).open(&path)?;
    let size = file.metadata()?.len();
    let mut state = recorder().lock();
    state.log_path = Some(path);
    state.log_file = Some(file);
    state.log_bytes = size;
    state.next_rotate_retry_bytes = 0;
    Ok(())
}

fn append_jsonl_locked(state: &mut FlightState, mut line: String) {
    let Some(path) = &state.log_path else {
        return;
    };
    line.push('\n');
    let result = (|| -> std::io::Result<()> {
        if state.log_bytes >= FLIGHT_LOG_ROTATE_BYTES
            && state.log_bytes >= state.next_rotate_retry_bytes
        {
            state.log_file.take();
            match fs::rename(path, path.with_extension("jsonl.1")) {
                Ok(()) => {
                    state.log_bytes = 0;
                    state.next_rotate_retry_bytes = 0;
                }
                Err(rename_err) => {
                    // Never truncate and destroy incident history if rotation fails
                    // (e.g. Windows handle contention). Try a PID-qualified backup,
                    // otherwise keep appending and warn on stderr.
                    let alt = path.with_extension(format!("jsonl.{}.1", std::process::id()));
                    match fs::rename(path, &alt) {
                        Ok(()) => {
                            state.log_bytes = 0;
                            state.next_rotate_retry_bytes = 0;
                        }
                        Err(alt_err) => {
                            let _ = writeln!(
                                std::io::stderr(),
                                "flight_log_rotate_failed path={} rename_err={rename_err} alt_err={alt_err}; continuing append without truncating",
                                path.display()
                            );
                            state.next_rotate_retry_bytes = state
                                .log_bytes
                                .saturating_add(FLIGHT_LOG_ROTATE_RETRY_BYTES);
                        }
                    }
                    let reopened = OpenOptions::new().create(true).append(true).open(path)?;
                    state.log_file = Some(reopened);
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
    state
        .ring
        .range(state.ring.len() - take..)
        .cloned()
        .collect()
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disk_io_counters_delta_and_flight_entry_json_compat() {
        let before = DiskIoCounters {
            read_files: 10,
            read_bytes: 1_000,
            write_files: 2,
            write_bytes: 200,
            skipped_oversize: 1,
            skipped_binary: 3,
        };
        let after = DiskIoCounters {
            read_files: 14,
            read_bytes: 5_096,
            write_files: 3,
            write_bytes: 700,
            skipped_oversize: 2,
            skipped_binary: 5,
        };
        let delta = after.delta_since(before);
        assert_eq!(delta.read_files, 4);
        assert_eq!(delta.read_bytes, 4_096);
        assert_eq!(delta.write_files, 1);
        assert_eq!(delta.write_bytes, 500);
        assert_eq!(delta.skipped_oversize, 1);
        assert_eq!(delta.skipped_binary, 2);
        assert_eq!(delta.total_bytes(), 4_596);
        assert!(!delta.is_empty());
        assert!(before.delta_since(before).is_empty());

        // Legacy JSON without `io` deserializes cleanly and `io: None` is omitted.
        let legacy_json = r#"{"ts_ms":1,"req_id":2,"tool":"olem_explore","worktree":"/repo","status":"ok","dur_ms":5}"#;
        let legacy: FlightEntry = serde_json::from_str(legacy_json).expect("legacy decode");
        assert_eq!(legacy.io, None);
        let reencoded = serde_json::to_string(&legacy).expect("legacy encode");
        assert!(!reencoded.contains("\"io\""), "{reencoded}");

        // Non-empty `io` omits zero sub-fields to keep JSONL compact.
        let with_io = FlightEntry {
            io: Some(DiskIoCounters {
                read_files: 2,
                read_bytes: 8_192,
                ..Default::default()
            }),
            ..legacy
        };
        let encoded = serde_json::to_string(&with_io).expect("io encode");
        assert!(encoded.contains("\"read_files\":2"), "{encoded}");
        assert!(encoded.contains("\"read_bytes\":8192"), "{encoded}");
        assert!(!encoded.contains("\"write_bytes\""), "{encoded}");
        let roundtrip: FlightEntry = serde_json::from_str(&encoded).expect("io decode");
        assert_eq!(roundtrip, with_io);
    }

    #[tokio::test]
    async fn per_request_disk_io_buckets_isolate_overlapping_concurrent_requests() {
        let proc_before = snapshot_disk_io();
        let heavy_bucket = Arc::new(DiskIoBucket::default());
        let light_bucket = Arc::new(DiskIoBucket::default());

        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let b1 = Arc::clone(&barrier);
        let b2 = Arc::clone(&barrier);
        let hb = Arc::clone(&heavy_bucket);
        let lb = Arc::clone(&light_bucket);

        let heavy = tokio::spawn(with_request_disk_io(hb, async move {
            b1.wait().await;
            spawn_blocking_with_disk_io(|| {
                record_disk_read(70 * 1024 * 1024);
                record_disk_skip_binary();
            })
            .await
            .unwrap();
            b1.wait().await;
        }));
        let light = tokio::spawn(with_request_disk_io(lb, async move {
            b2.wait().await;
            spawn_blocking_with_disk_io(|| {
                record_disk_read(512);
            })
            .await
            .unwrap();
            b2.wait().await;
        }));

        heavy.await.unwrap();
        light.await.unwrap();

        let heavy_snap = heavy_bucket.snapshot();
        let light_snap = light_bucket.snapshot();
        assert_eq!(heavy_snap.read_files, 1);
        assert_eq!(heavy_snap.read_bytes, 70 * 1024 * 1024);
        assert_eq!(heavy_snap.skipped_binary, 1);
        assert_eq!(light_snap.read_files, 1);
        assert_eq!(light_snap.read_bytes, 512);
        assert_eq!(light_snap.skipped_binary, 0);

        let proc_delta = snapshot_disk_io().delta_since(proc_before);
        assert!(proc_delta.read_bytes >= 70 * 1024 * 1024 + 512);
    }

    #[test]
    fn format_concise_error_preserves_full_cause_chain_and_panic_message() {
        let root = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "access denied");
        let wrapped = anyhow::Error::new(root)
            .context("open sqlite db")
            .context("startup failed");
        let concise = format_concise_error(&wrapped);
        assert!(concise.contains("startup failed"), "{concise}");
        assert!(concise.contains("open sqlite db"), "{concise}");
        assert!(concise.contains("access denied"), "{concise}");
        let msg: Box<dyn std::any::Any + Send> = Box::new("boom!");
        assert_eq!(panic_payload_message(msg.as_ref()), "boom!");
    }
}
