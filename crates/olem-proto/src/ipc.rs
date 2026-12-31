use anyhow::{Context, Result};
use std::io::{self, ErrorKind, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, PermissionsExt};
use std::path::Path;
#[cfg(unix)]
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::protocol::{DaemonRequest, DaemonResponse};

pub const MAX_IPC_REQUEST_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_IPC_RESPONSE_BYTES: usize = 32 * 1024 * 1024;
const STACK_IPC_FRAME_BYTES: usize = 4096;
const EAGER_IPC_ALLOC_CAP: usize = 64 * 1024;

#[cfg(unix)]
fn default_socket_name() -> String {
    format!(
        "olem-p{}-{}.sock",
        crate::DAEMON_PROTOCOL_VERSION,
        "f".repeat(16)
    )
}

#[cfg(unix)]
fn private_socket_dir_candidate(base: &Path, uid: u32, socket_name: &str) -> Option<PathBuf> {
    if !base.is_absolute() {
        return None;
    }
    let dir = base.join(format!("olem-ipc-{uid}"));
    let create = std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir);
    let usable = match create {
        Ok(()) => true,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => true,
        Err(_) => false,
    };
    if usable
        && check_private_socket_dir(&dir).is_ok()
        && std::os::unix::net::SocketAddr::from_pathname(dir.join(socket_name)).is_ok()
    {
        Some(dir)
    } else {
        None
    }
}

#[cfg(unix)]
fn short_socket_dir() -> &'static Path {
    static DIR: std::sync::LazyLock<PathBuf> = std::sync::LazyLock::new(|| {
        // Keep the endpoint independent from TMPDIR whenever a stable runtime
        // directory is writable. Fall back to the process temp directory only
        // for restricted environments such as sandboxes.
        let uid = unsafe { libc::geteuid() };
        let socket_name = default_socket_name();
        let mut candidates = Vec::new();
        if let Some(runtime) = std::env::var_os("XDG_RUNTIME_DIR").filter(|value| !value.is_empty())
        {
            candidates.push(PathBuf::from(runtime));
        }
        if let Some(home) = std::env::var_os("HOME").filter(|value| !value.is_empty()) {
            candidates.push(PathBuf::from(home).join(".cache"));
        }
        if let Some(parent) = std::env::temp_dir().parent() {
            candidates.push(parent.to_path_buf());
        }
        candidates.push(std::env::temp_dir());
        candidates.push(PathBuf::from("/tmp"));
        for base in candidates {
            if let Some(dir) = private_socket_dir_candidate(&base, uid, &socket_name) {
                return dir;
            }
        }
        PathBuf::from("/tmp").join(format!("olem-ipc-{uid}"))
    });
    &DIR
}

#[cfg(unix)]
pub(crate) fn unix_socket_path(_tmp: &Path, name: &str) -> PathBuf {
    // New daemon endpoints always live in the per-user private directory. The
    // Published shared-temp paths are retained as legacy candidates.
    short_socket_dir().join(name)
}

#[cfg(unix)]
fn check_private_socket_dir(dir: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let meta = dir
        .symlink_metadata()
        .with_context(|| format!("failed to inspect Olem socket directory {}", dir.display()))?;
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
    anyhow::ensure!(
        meta.is_dir() && meta.uid() == uid && meta.mode() & 0o777 == 0o700,
        "unsafe Olem socket directory {} (expected a private directory owned by uid {uid} with mode 0700)",
        dir.display()
    );
    Ok(())
}

#[cfg(unix)]
fn check_socket_parent(endpoint: &Path) -> Result<()> {
    if endpoint.parent() == Some(short_socket_dir()) {
        check_private_socket_dir(short_socket_dir())?;
    }
    Ok(())
}

#[cfg(unix)]
fn endpoint_lock_path(endpoint: &Path) -> PathBuf {
    let mut os = endpoint.as_os_str().to_os_string();
    os.push(".lock");
    PathBuf::from(os)
}

fn frame_len(len: usize, limit: usize, kind: ErrorKind) -> io::Result<usize> {
    let max = limit.min(u32::MAX as usize).min(usize::MAX - 4);
    if len == 0 || len > max {
        return Err(io::Error::new(
            kind,
            format!("stage=ipc_header IPC frame length {len} out of bounds (1..={max})"),
        ));
    }
    Ok(len)
}

fn encode_frame<'a>(
    payload: &[u8],
    max_bytes: usize,
    scratch: &'a mut [u8; STACK_IPC_FRAME_BYTES],
) -> io::Result<std::borrow::Cow<'a, [u8]>> {
    use std::borrow::Cow;
    let len = frame_len(payload.len(), max_bytes, ErrorKind::InvalidInput)?;
    let header = (len as u32).to_le_bytes();
    if let Some(buf) = scratch.get_mut(..4 + len) {
        buf[..4].copy_from_slice(&header);
        buf[4..].copy_from_slice(payload);
        Ok(Cow::Borrowed(buf))
    } else {
        let mut buf = Vec::with_capacity(4 + len);
        buf.extend_from_slice(&header);
        buf.extend_from_slice(payload);
        Ok(Cow::Owned(buf))
    }
}

/// Write one length-prefixed frame in one write_all, then flush.
pub fn write_ipc_frame_sync(
    writer: &mut impl Write,
    payload: &[u8],
    max_bytes: usize,
) -> io::Result<()> {
    let mut scratch = [0; STACK_IPC_FRAME_BYTES];
    writer.write_all(&encode_frame(payload, max_bytes, &mut scratch)?)?;
    writer.flush()
}

pub async fn write_ipc_frame_async<W: AsyncWrite + Unpin>(
    writer: &mut W,
    payload: &[u8],
    max_bytes: usize,
) -> io::Result<()> {
    let mut scratch = [0; STACK_IPC_FRAME_BYTES];
    writer
        .write_all(&encode_frame(payload, max_bytes, &mut scratch)?)
        .await?;
    writer.flush().await
}

fn frame_error(stage: &str, received: usize, expected: usize, err: io::Error) -> io::Error {
    let detail = if err.kind() == ErrorKind::UnexpectedEof {
        "unexpected EOF".to_string()
    } else {
        err.to_string()
    };
    io::Error::new(
        err.kind(),
        format!("stage=ipc_{stage} received={received} expected={expected} error={detail}"),
    )
}

fn complete_frame(
    payload: Vec<u8>,
    len: usize,
    result: io::Result<usize>,
) -> io::Result<Option<Vec<u8>>> {
    match result {
        Ok(n) if n == len => Ok(Some(payload)),
        Ok(n) => Err(frame_error(
            "payload",
            n,
            len,
            ErrorKind::UnexpectedEof.into(),
        )),
        Err(err) => Err(frame_error("payload", payload.len(), len, err)),
    }
}

/// Only a clean EOF before byte zero of the header ends a stream.
fn advance_header(filled: &mut usize, read: io::Result<usize>) -> io::Result<bool> {
    match read {
        Ok(0) if *filled == 0 => return Ok(false),
        Ok(0) => {
            return Err(frame_error(
                "header",
                *filled,
                4,
                ErrorKind::UnexpectedEof.into(),
            ));
        }
        Ok(n) => *filled += n,
        Err(err) if err.kind() == ErrorKind::Interrupted => {}
        Err(err) => return Err(frame_error("header", *filled, 4, err)),
    }
    Ok(true)
}

fn frame_payload(header: [u8; 4], max_bytes: usize) -> io::Result<(Vec<u8>, usize)> {
    let len = frame_len(
        u32::from_le_bytes(header) as usize,
        max_bytes,
        ErrorKind::InvalidData,
    )?;
    Ok((Vec::with_capacity(len.min(EAGER_IPC_ALLOC_CAP)), len))
}

pub fn read_ipc_frame_sync(
    reader: &mut impl Read,
    max_bytes: usize,
) -> io::Result<Option<Vec<u8>>> {
    let mut header = [0; 4];
    let mut filled = 0;
    while filled < header.len() {
        let read = reader.read(&mut header[filled..]);
        if !advance_header(&mut filled, read)? {
            return Ok(None);
        }
    }
    let (mut payload, len) = frame_payload(header, max_bytes)?;
    let read = reader.take(len as u64).read_to_end(&mut payload);
    complete_frame(payload, len, read)
}

pub async fn read_ipc_frame_async<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> io::Result<Option<Vec<u8>>> {
    let mut header = [0; 4];
    let mut filled = 0;
    while filled < header.len() {
        let read = reader.read(&mut header[filled..]).await;
        if !advance_header(&mut filled, read)? {
            return Ok(None);
        }
    }
    let (mut payload, len) = frame_payload(header, max_bytes)?;
    let read = reader.take(len as u64).read_to_end(&mut payload).await;
    complete_frame(payload, len, read)
}

#[cfg(any(windows, test))]
pub(crate) fn normalize_windows_pipe_name_str(raw: &str) -> String {
    let slash_norm = raw.replace('/', r"\");
    if slash_norm
        .as_bytes()
        .get(..9)
        .is_some_and(|p| p.eq_ignore_ascii_case(br"\\.\pipe\"))
    {
        return format!(r"\\.\pipe\{}", &slash_norm[9..]);
    }
    let stripped = crate::strip_windows_verbatim_prefix_str(&slash_norm).unwrap_or(slash_norm);
    let lowered = stripped.to_ascii_lowercase();
    let hash = blake3::hash(lowered.as_bytes()).to_hex();
    format!(r"\\.\pipe\olem-ep-{}", &hash.as_str()[..20])
}

#[cfg(windows)]
pub fn to_windows_pipe_name(endpoint: &Path) -> String {
    normalize_windows_pipe_name_str(&endpoint.to_string_lossy())
}

pub enum IpcStream {
    #[cfg(unix)]
    Unix(tokio::net::UnixStream),
    #[cfg(windows)]
    NamedPipeServer(tokio::net::windows::named_pipe::NamedPipeServer),
    #[cfg(windows)]
    NamedPipeClient(tokio::net::windows::named_pipe::NamedPipeClient),
}

impl IpcStream {
    pub async fn connect(endpoint: &Path) -> Result<Self> {
        #[cfg(unix)]
        {
            check_socket_parent(endpoint)?;
            let s = tokio::net::UnixStream::connect(endpoint)
                .await
                .with_context(|| {
                    format!("failed to connect to daemon socket {}", endpoint.display())
                })?;
            Ok(Self::Unix(s))
        }
        #[cfg(windows)]
        {
            use tokio::net::windows::named_pipe::ClientOptions;
            use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PIPE_BUSY};

            let pipe_name = to_windows_pipe_name(endpoint);
            let deadline = std::time::Instant::now() + Duration::from_millis(500);
            loop {
                match ClientOptions::new().open(&pipe_name) {
                    Ok(client) => return Ok(Self::NamedPipeClient(client)),
                    Err(err)
                        if matches!(
                            err.raw_os_error(),
                            Some(x) if x == ERROR_PIPE_BUSY as i32 || x == ERROR_FILE_NOT_FOUND as i32
                        ) =>
                    {
                        if std::time::Instant::now() >= deadline {
                            return Err(err).with_context(|| {
                                format!("failed to connect to daemon pipe {pipe_name}")
                            });
                        }
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    Err(err) => {
                        return Err(err).with_context(|| {
                            format!("failed to connect to daemon socket {}", endpoint.display())
                        });
                    }
                }
            }
        }
    }
}

impl AsyncRead for IpcStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            #[cfg(unix)]
            IpcStream::Unix(s) => Pin::new(s).poll_read(cx, buf),
            #[cfg(windows)]
            IpcStream::NamedPipeServer(s) => Pin::new(s).poll_read(cx, buf),
            #[cfg(windows)]
            IpcStream::NamedPipeClient(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl IpcStream {
    fn writer(self: Pin<&mut Self>) -> Pin<&mut (dyn AsyncWrite + Unpin)> {
        match self.get_mut() {
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s),
            #[cfg(windows)]
            Self::NamedPipeServer(s) => Pin::new(s),
            #[cfg(windows)]
            Self::NamedPipeClient(s) => Pin::new(s),
        }
    }
}

impl AsyncWrite for IpcStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.writer().poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.writer().poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.writer().poll_shutdown(cx)
    }
}

pub struct IpcListener {
    #[cfg(unix)]
    inner: tokio::net::UnixListener,
    #[cfg(unix)]
    _socket_lock: crate::LeaderLock,
    #[cfg(unix)]
    endpoint: PathBuf,
    #[cfg(windows)]
    pipe_name: String,
    #[cfg(windows)]
    current: tokio::net::windows::named_pipe::NamedPipeServer,
    #[cfg(windows)]
    standby: Option<tokio::net::windows::named_pipe::NamedPipeServer>,
}

#[cfg(unix)]
impl Drop for IpcListener {
    fn drop(&mut self) {
        // Keep the companion lock file inode stable across restarts so concurrent
        // stale-socket sweepers never acquire a lock on an unlinked inode and
        // unlink a newly started daemon's live socket.
        if is_socket(&self.endpoint) {
            let _ = std::fs::remove_file(&self.endpoint);
        }
    }
}

impl IpcListener {
    /// Validate before launching a detached daemon so configuration errors
    /// reach the caller even when the daemon's stderr goes to a log file.
    pub fn prepare_endpoint(endpoint: &Path) -> Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::{DirBuilderExt, FileTypeExt};
            std::os::unix::net::SocketAddr::from_pathname(endpoint).map_err(|error| {
                anyhow::anyhow!(
                    "invalid Olem daemon Unix socket path ({} bytes) {}: {error}. Use a shorter --socket path",
                    endpoint.as_os_str().len(), endpoint.display()
                )
            })?;
            if endpoint.parent() == Some(short_socket_dir()) {
                let dir = short_socket_dir();
                if let Err(error) = std::fs::DirBuilder::new().mode(0o700).create(dir)
                    && error.kind() != ErrorKind::AlreadyExists
                {
                    anyhow::bail!(
                        "failed to create Olem socket directory {}: {error}",
                        dir.display()
                    );
                }
                check_private_socket_dir(dir)?;
            }
            match endpoint.symlink_metadata() {
                Ok(meta) if !meta.file_type().is_socket() => {
                    anyhow::bail!(
                        "Olem daemon socket path {} already exists and is not a Unix socket",
                        endpoint.display()
                    );
                }
                Err(error) if error.kind() != ErrorKind::NotFound => {
                    anyhow::bail!(
                        "cannot inspect Olem daemon socket {}: {error}",
                        endpoint.display()
                    );
                }
                _ => {}
            }
        }
        #[cfg(windows)]
        let _ = endpoint;
        Ok(())
    }

    pub fn bind(endpoint: &Path) -> Result<Self> {
        Self::prepare_endpoint(endpoint)?;
        #[cfg(unix)]
        {
            let socket_lock =
                crate::try_lock_file(&endpoint_lock_path(endpoint))?.with_context(|| {
                    format!("daemon socket {} is already in use", endpoint.display())
                })?;
            let inner = tokio::net::UnixListener::bind(endpoint).with_context(|| {
                format!(
                    "failed to bind Olem daemon Unix socket {}",
                    endpoint.display()
                )
            })?;
            // Unix socket creation honors the process umask. Enforce owner-only access
            // so a permissive umask cannot expose mutating daemon APIs.
            let finalize = (|| -> Result<()> {
                let metadata = endpoint.symlink_metadata().with_context(|| {
                    format!(
                        "failed to inspect Olem daemon socket {}",
                        endpoint.display()
                    )
                })?;
                anyhow::ensure!(
                    metadata.file_type().is_socket(),
                    "Olem daemon socket {} was replaced while binding",
                    endpoint.display()
                );
                std::fs::set_permissions(endpoint, std::fs::Permissions::from_mode(0o600))
                    .with_context(|| {
                        format!(
                            "failed to restrict Olem daemon socket {}",
                            endpoint.display()
                        )
                    })?;
                Ok(())
            })();
            if let Err(err) = finalize {
                if is_socket(endpoint) {
                    let _ = std::fs::remove_file(endpoint);
                }
                return Err(err);
            }
            Ok(Self {
                inner,
                _socket_lock: socket_lock,
                endpoint: endpoint.to_owned(),
            })
        }
        #[cfg(windows)]
        {
            use tokio::net::windows::named_pipe::ServerOptions;
            let pipe_name = to_windows_pipe_name(endpoint);
            let current = ServerOptions::new()
                .first_pipe_instance(true)
                .reject_remote_clients(true)
                .create(&pipe_name)
                .with_context(|| format!("failed to bind Olem daemon Named Pipe {pipe_name}"))?;
            // Pre-create a standby pipe instance so there is never a 0-listener handoff gap.
            let standby = ServerOptions::new()
                .reject_remote_clients(true)
                .create(&pipe_name)
                .with_context(|| {
                    format!("failed to create standby Olem daemon Named Pipe {pipe_name}")
                })?;
            Ok(Self {
                pipe_name,
                current,
                standby: Some(standby),
            })
        }
    }

    pub async fn accept(&mut self) -> std::io::Result<IpcStream> {
        #[cfg(unix)]
        {
            let (stream, _) = self.inner.accept().await?;
            Ok(IpcStream::Unix(stream))
        }
        #[cfg(windows)]
        {
            use tokio::net::windows::named_pipe::ServerOptions;
            // Keep the standby owned by the listener across cancellation of connect().
            if self.standby.is_none() {
                self.standby = Some(
                    ServerOptions::new()
                        .reject_remote_clients(true)
                        .create(&self.pipe_name)?,
                );
            }
            self.current.connect().await?;
            let next_current = self.standby.take().expect("standby pipe was just ensured");
            let connected = std::mem::replace(&mut self.current, next_current);
            if let Ok(fresh_standby) = ServerOptions::new()
                .reject_remote_clients(true)
                .create(&self.pipe_name)
            {
                self.standby = Some(fresh_standby);
            }
            Ok(IpcStream::NamedPipeServer(connected))
        }
    }
}

pub fn endpoint_exists(endpoint: &Path) -> bool {
    #[cfg(unix)]
    {
        endpoint.exists()
    }
    #[cfg(windows)]
    {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Foundation::{ERROR_PIPE_BUSY, ERROR_SEM_TIMEOUT, GetLastError};
        use windows_sys::Win32::System::Pipes::WaitNamedPipeW;

        let pipe_name = to_windows_pipe_name(endpoint);
        let wide: Vec<u16> = OsStr::new(&pipe_name)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        // SAFETY: `wide` is NUL-terminated UTF-16; `WaitNamedPipeW(..., 1)` probes pipe existence
        // without opening/consuming a listening pipe server instance.
        let ok = unsafe { WaitNamedPipeW(wide.as_ptr(), 1) };
        if ok != 0 {
            return true;
        }
        let err = unsafe { GetLastError() };
        err == ERROR_SEM_TIMEOUT || err == ERROR_PIPE_BUSY
    }
}

#[cfg(unix)]
fn is_socket(endpoint: &Path) -> bool {
    use std::os::unix::fs::FileTypeExt;
    check_socket_parent(endpoint).is_ok()
        && endpoint
            .symlink_metadata()
            .is_ok_and(|m| m.file_type().is_socket())
}

/// Remove a stale endpoint only while its companion is locked by this process.
#[cfg(unix)]
fn remove_stale_socket(endpoint: &Path) -> bool {
    if !is_socket(endpoint) {
        return false;
    }
    let path = endpoint_lock_path(endpoint);
    let Ok(Some(_lease)) = crate::try_lock_file(&path) else {
        return false;
    };
    if std::fs::remove_file(endpoint).is_err() {
        return false;
    }
    true
}

pub fn cleanup_endpoint_file(endpoint: &Path) {
    #[cfg(unix)]
    remove_stale_socket(endpoint);
    #[cfg(windows)]
    let _ = endpoint;
}

/// Sweep only Olem endpoints with a companion lock. Never connect to a live listener.
pub fn sweep_stale_ipc_endpoints() -> usize {
    #[cfg(unix)]
    {
        let tmp = std::env::temp_dir();
        let short = short_socket_dir();
        let fallback = (short != tmp && check_private_socket_dir(short).is_ok()).then_some(short);
        std::iter::once(tmp.as_path())
            .chain(fallback)
            .filter_map(|dir| std::fs::read_dir(dir).ok())
            .flatten()
            .flatten()
            .filter(|entry| {
                let name = entry.file_name();
                let Some(name) = name.to_str() else {
                    return false;
                };
                name.starts_with("olem-")
                    && name.ends_with(".sock")
                    && endpoint_lock_path(&entry.path()).exists()
                    && remove_stale_socket(&entry.path())
            })
            .count()
    }
    #[cfg(not(unix))]
    {
        0
    }
}

/// Encode the length and JSON in one allocation. Clients track dispatch
/// immediately after writing these bytes, before flushing the stream.
pub fn encode_framed_ipc_request(req: &DaemonRequest) -> Result<Vec<u8>> {
    let mut framed = Vec::with_capacity(256);
    framed.extend_from_slice(&[0u8; 4]);
    serde_json::to_writer(&mut framed, req)?;
    let payload_len = frame_len(
        framed.len() - 4,
        MAX_IPC_REQUEST_BYTES,
        ErrorKind::InvalidInput,
    )?;
    framed[..4].copy_from_slice(&(payload_len as u32).to_le_bytes());
    Ok(framed)
}

const SYNC_CANCEL_POLL_SLICE: Duration = Duration::from_millis(25);

fn sync_wait_slice(deadline: Instant, cancel: Option<&AtomicBool>) -> std::io::Result<Duration> {
    if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
        return Err(std::io::Error::new(
            // read_to_end, read_exact and write_all retry Interrupted forever.
            ErrorKind::ConnectionAborted,
            "daemon IPC cancelled at cooperative deadline",
        ));
    }
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "daemon IPC deadline expired",
        ));
    }
    let slice = if cancel.is_some() {
        remaining.min(SYNC_CANCEL_POLL_SLICE)
    } else {
        remaining
    };
    // A sub-microsecond timeout can round to zero (infinite) on a Unix socket.
    Ok(slice.max(Duration::from_millis(1)))
}

#[cfg(unix)]
struct UnixTimedStream<'a> {
    stream: std::os::unix::net::UnixStream,
    deadline: Instant,
    cancel: Option<&'a AtomicBool>,
}

#[cfg(unix)]
impl UnixTimedStream<'_> {
    fn transfer(
        &mut self,
        mut op: impl FnMut(&mut std::os::unix::net::UnixStream, Duration) -> io::Result<usize>,
    ) -> io::Result<usize> {
        loop {
            let slice = sync_wait_slice(self.deadline, self.cancel)?;
            match op(&mut self.stream, slice) {
                Err(err)
                    if matches!(
                        err.kind(),
                        ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                result => return result,
            }
        }
    }
}

#[cfg(unix)]
impl Read for UnixTimedStream<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.transfer(|stream, timeout| {
            stream.set_read_timeout(Some(timeout))?;
            stream.read(buf)
        })
    }
}

#[cfg(unix)]
impl Write for UnixTimedStream<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.transfer(|stream, timeout| {
            stream.set_write_timeout(Some(timeout))?;
            stream.write(buf)
        })
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

#[cfg(unix)]
fn connect_sync<'a>(
    endpoint: &Path,
    deadline: Instant,
    cancel: Option<&'a AtomicBool>,
) -> Result<UnixTimedStream<'a>> {
    sync_wait_slice(deadline, cancel)?;
    check_socket_parent(endpoint)?;
    let stream = std::os::unix::net::UnixStream::connect(endpoint)
        .with_context(|| format!("failed to connect daemon socket {}", endpoint.display()))?;
    Ok(UnixTimedStream {
        stream,
        deadline,
        cancel,
    })
}

/// Synchronous single-request IPC helper used inside QuickJS `olem-sandbox` worker and sync CLI hooks.
pub fn send_daemon_sync(
    endpoint: &Path,
    req: &DaemonRequest,
    timeout: Duration,
) -> Result<DaemonResponse> {
    send_daemon_sync_cancellable(endpoint, req, Instant::now() + timeout, None)
}

/// Absolute-deadline synchronous IPC helper that responds promptly (`<= 25ms`) to `cancel`
/// while enforcing a single shared `deadline` across connect, request write, response read, and ack.
pub fn send_daemon_sync_cancellable(
    endpoint: &Path,
    req: &DaemonRequest,
    deadline: Instant,
    cancel: Option<&AtomicBool>,
) -> Result<DaemonResponse> {
    let mut stream = connect_sync(endpoint, deadline, cancel)?;
    let mut exchange = |request: &DaemonRequest| -> Result<DaemonResponse> {
        stream.write_all(&encode_framed_ipc_request(request)?)?;
        stream.flush()?;
        let Some(resp_bytes) = read_ipc_frame_sync(&mut stream, MAX_IPC_RESPONSE_BYTES)? else {
            anyhow::bail!("daemon closed connection");
        };
        Ok(serde_json::from_slice(&resp_bytes)?)
    };
    let mut response = exchange(req)?;
    if let Some(ack) = response.take_explore_ack(req)
        && sync_wait_slice(deadline, cancel).is_ok()
    {
        match exchange(&ack) {
            Ok(DaemonResponse::SessionAck { .. }) => {}
            Ok(_) => crate::log_daemon_event(
                "warn",
                "explore_ack_failed",
                "unexpected acknowledgement response",
            ),
            Err(err) => crate::log_daemon_event("warn", "explore_ack_failed", &format!("{err:#}")),
        }
    }
    Ok(response)
}

#[cfg(windows)]
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
#[cfg(windows)]
use windows_sys::Win32::System::IO::OVERLAPPED;

#[cfg(windows)]
struct WindowsTimedPipe<'a> {
    handle: OwnedHandle,
    deadline: Instant,
    cancel: Option<&'a AtomicBool>,
}

#[cfg(windows)]
impl WindowsTimedPipe<'_> {
    fn wait_overlapped(&self, ov: &mut OVERLAPPED) -> io::Result<usize> {
        use windows_sys::Win32::Foundation::{WAIT_OBJECT_0, WAIT_TIMEOUT};
        use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult};
        use windows_sys::Win32::System::Threading::WaitForSingleObject;

        let handle = self.handle.as_raw_handle();
        let mut transferred = 0;
        let error = loop {
            let slice = match sync_wait_slice(self.deadline, self.cancel) {
                Ok(slice) => slice,
                Err(err) => break err,
            };
            let wait_ms = slice.as_millis().min(u32::MAX as u128 - 1) as u32;
            match unsafe { WaitForSingleObject(ov.hEvent, wait_ms) } {
                WAIT_TIMEOUT => continue,
                WAIT_OBJECT_0 => {
                    let ok = unsafe { GetOverlappedResult(handle, ov, &mut transferred, 0) };
                    return if ok != 0 {
                        Ok(transferred as usize)
                    } else {
                        Err(io::Error::last_os_error())
                    };
                }
                _ => break io::Error::last_os_error(),
            }
        };
        // CancelIoEx only requests cancellation. Wait until Windows releases the
        // buffer and OVERLAPPED before either can go out of scope.
        unsafe {
            CancelIoEx(handle, ov);
            GetOverlappedResult(handle, ov, &mut transferred, 1);
        }
        Err(error)
    }

    fn transfer(
        &self,
        len: usize,
        start: impl FnOnce(u32, &mut u32, &mut OVERLAPPED) -> i32,
    ) -> io::Result<usize> {
        use windows_sys::Win32::Foundation::ERROR_IO_PENDING;
        use windows_sys::Win32::System::Threading::CreateEventW;
        if len == 0 {
            return Ok(0);
        }
        sync_wait_slice(self.deadline, self.cancel)?;
        let event = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
        if event.is_null() {
            return Err(io::Error::last_os_error());
        }
        let event = unsafe { OwnedHandle::from_raw_handle(event) };
        let mut ov = OVERLAPPED {
            hEvent: event.as_raw_handle(),
            ..Default::default()
        };
        let mut bytes = 0;
        if start(len.min(u32::MAX as usize) as u32, &mut bytes, &mut ov) != 0 {
            return Ok(bytes as usize);
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(ERROR_IO_PENDING as i32) {
            return Err(err);
        }
        self.wait_overlapped(&mut ov)
    }
}

#[cfg(windows)]
impl Read for WindowsTimedPipe<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        use windows_sys::Win32::Foundation::ERROR_BROKEN_PIPE;
        use windows_sys::Win32::Storage::FileSystem::ReadFile;
        let result = self.transfer(buf.len(), |len, bytes, ov| unsafe {
            ReadFile(
                self.handle.as_raw_handle(),
                buf.as_mut_ptr(),
                len,
                bytes,
                ov,
            )
        });
        match result {
            Err(err) if err.raw_os_error() == Some(ERROR_BROKEN_PIPE as i32) => Ok(0),
            other => other,
        }
    }
}

#[cfg(windows)]
impl Write for WindowsTimedPipe<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        use windows_sys::Win32::Storage::FileSystem::WriteFile;
        self.transfer(buf.len(), |len, bytes, ov| unsafe {
            WriteFile(self.handle.as_raw_handle(), buf.as_ptr(), len, bytes, ov)
        })
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(windows)]
fn connect_sync<'a>(
    endpoint: &Path,
    deadline: Instant,
    cancel: Option<&'a AtomicBool>,
) -> Result<WindowsTimedPipe<'a>> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{
        ERROR_PIPE_BUSY, GENERIC_READ, GENERIC_WRITE, GetLastError, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_OVERLAPPED, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::Pipes::WaitNamedPipeW;

    let pipe_name = to_windows_pipe_name(endpoint);
    let wide: Vec<u16> = OsStr::new(&pipe_name)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let connect_deadline = deadline.min(Instant::now() + Duration::from_millis(250));
    loop {
        sync_wait_slice(deadline, cancel)?;
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED,
                std::ptr::null_mut(),
            )
        };
        if handle != INVALID_HANDLE_VALUE && !handle.is_null() {
            return Ok(WindowsTimedPipe {
                handle: unsafe { OwnedHandle::from_raw_handle(handle) },
                deadline,
                cancel,
            });
        }
        let code = unsafe { GetLastError() };
        if code == ERROR_PIPE_BUSY {
            let now = Instant::now();
            if now >= connect_deadline {
                return Err(std::io::Error::from_raw_os_error(code as i32))
                    .with_context(|| format!("daemon pipe busy: {pipe_name}"));
            }
            let wait_ms = connect_deadline
                .saturating_duration_since(now)
                .as_millis()
                .clamp(1, 15) as u32;
            unsafe {
                let _ = WaitNamedPipeW(wide.as_ptr(), wait_ms);
            }
        } else {
            return Err(std::io::Error::from_raw_os_error(code as i32))
                .with_context(|| format!("failed to connect daemon pipe {pipe_name}"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[tokio::test]
    async fn cancelled_accept_keeps_the_standby_pipe_instance() {
        use std::os::windows::io::AsRawHandle;
        let dir = crate::TempDirGuard::new("ipc-cancel-accept").unwrap();
        let endpoint = dir.path().join("daemon.sock");
        let mut listener = IpcListener::bind(&endpoint).unwrap();
        let standby = listener.standby.as_ref().unwrap().as_raw_handle();
        for _ in 0..8 {
            tokio::select! {
                biased;
                _ = listener.accept() => panic!("accepted without a client"),
                _ = tokio::task::yield_now() => {}
            }
            assert_eq!(listener.standby.as_ref().unwrap().as_raw_handle(), standby);
        }
        let _client = IpcStream::connect(&endpoint).await.unwrap();
        listener.accept().await.unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn socket_paths_use_private_directory_and_preserve_the_filename() {
        use std::os::unix::net::SocketAddr;
        let name = "olem-p4-0123456789abcdef.sock";
        let mut dir = PathBuf::from("/tmp/临时");
        let private = short_socket_dir().join(name);
        assert_eq!(unix_socket_path(&dir, name), private);
        while SocketAddr::from_pathname(dir.join(name)).is_ok() {
            dir.as_mut_os_string().push("x");
        }
        let too_long = dir.join(name);
        assert!(too_long.to_str().unwrap().chars().count() < too_long.as_os_str().len());
        assert_eq!(unix_socket_path(&dir, name), private);
        assert!(SocketAddr::from_pathname(&private).is_ok());
        assert_eq!(unix_socket_path(&dir.join("longer"), name), private);
        let error = IpcListener::prepare_endpoint(&too_long)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("Unix socket") && error.contains("bytes") && error.contains("--socket"),
            "{error}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn private_socket_directory_skips_overlong_endpoint_candidates() {
        use std::os::unix::net::SocketAddr;

        let root = crate::TempDirGuard::new("ipc-path-length").unwrap();
        let long_base = root.path().join("x".repeat(90));
        let short_base = std::env::temp_dir()
            .parent()
            .unwrap()
            .join(crate::next_unique_id(""));
        let uid = unsafe { libc::geteuid() };
        let name = "olem.sock";

        assert!(private_socket_dir_candidate(&long_base, uid, name).is_none());
        let selected = private_socket_dir_candidate(&short_base, uid, name).unwrap();
        assert_eq!(selected, short_base.join(format!("olem-ipc-{uid}")));
        assert!(SocketAddr::from_pathname(selected.join(name)).is_ok());
        std::fs::remove_dir_all(&short_base).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn private_socket_directory_rejects_symlinks_and_shared_permissions() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let dir = crate::TempDirGuard::new("ipc-private").unwrap();
        check_private_socket_dir(dir.path()).unwrap();
        let link = dir.path().join("link");
        symlink(dir.path(), &link).unwrap();
        assert!(check_private_socket_dir(&link).is_err());
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(check_private_socket_dir(dir.path()).is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn stale_socket_cleanup_preserves_live_endpoints_and_non_socket_files() {
        let dir = crate::TempDirGuard::new("ipc-ownership").unwrap();
        let path = dir.path().join("custom.sock");
        let listener = IpcListener::bind(&path).unwrap();
        cleanup_endpoint_file(&path);
        assert!(tokio::net::UnixStream::connect(&path).await.is_ok());
        drop(listener);
        cleanup_endpoint_file(&path);
        assert!(!path.exists());
        std::fs::write(&path, "project data").unwrap();
        let err = IpcListener::prepare_endpoint(&path).unwrap_err();
        assert!(err.to_string().contains("not a Unix socket"));
        let companion = endpoint_lock_path(&path);
        std::fs::write(&companion, "unrelated lock").unwrap();
        cleanup_endpoint_file(&path);
        assert_eq!(std::fs::read_to_string(path).unwrap(), "project data");
        assert_eq!(
            std::fs::read_to_string(companion).unwrap(),
            "unrelated lock"
        );
    }
    #[cfg(unix)]
    #[tokio::test]
    async fn bound_socket_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = crate::TempDirGuard::new("ipc-mode").unwrap();
        let path = dir.path().join("custom.sock");
        let listener = IpcListener::bind(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "socket mode must stay owner-only");
        drop(listener);
    }

    use std::future::Future;
    use std::task::Waker;

    #[derive(Default)]
    struct CountingWriter {
        buf: Vec<u8>,
        write_calls: usize,
        flush_calls: usize,
    }

    impl Write for CountingWriter {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            self.write_calls += 1;
            self.buf.extend_from_slice(data);
            Ok(data.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            self.flush_calls += 1;
            Ok(())
        }
    }

    impl AsyncWrite for CountingWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut TaskContext<'_>,
            data: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            self.write_calls += 1;
            self.buf.extend_from_slice(data);
            Poll::Ready(Ok(data.len()))
        }

        fn poll_flush(
            mut self: Pin<&mut Self>,
            _cx: &mut TaskContext<'_>,
        ) -> Poll<std::io::Result<()>> {
            self.flush_calls += 1;
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: Pin<&mut Self>,
            _cx: &mut TaskContext<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    fn block_on_ready<F: Future>(fut: F) -> F::Output {
        let waker = Waker::noop();
        let mut cx = TaskContext::from_waker(waker);
        let mut pinned = Box::pin(fut);
        match pinned.as_mut().poll(&mut cx) {
            Poll::Ready(out) => out,
            Poll::Pending => panic!("in-memory IPC test future unexpectedly returned Pending"),
        }
    }

    #[test]
    fn ipc_frame_sync_and_async_use_single_write_and_roundtrip_large_and_small() {
        for len in [1usize, 128, 4092, 4093, 96 * 1024] {
            let payload: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let mut expected = Vec::with_capacity(4 + len);
            expected.extend_from_slice(&(len as u32).to_le_bytes());
            expected.extend_from_slice(&payload);

            let mut sync_w = CountingWriter::default();
            write_ipc_frame_sync(&mut sync_w, &payload, MAX_IPC_RESPONSE_BYTES).unwrap();
            assert_eq!(sync_w.write_calls, 1, "sync write_calls for len={len}");
            assert_eq!(sync_w.flush_calls, 1);
            assert_eq!(sync_w.buf, expected);
            let mut sync_cursor = std::io::Cursor::new(&sync_w.buf);
            assert_eq!(
                read_ipc_frame_sync(&mut sync_cursor, MAX_IPC_RESPONSE_BYTES).unwrap(),
                Some(payload.clone())
            );
            assert_eq!(
                read_ipc_frame_sync(&mut sync_cursor, MAX_IPC_RESPONSE_BYTES).unwrap(),
                None
            );

            let mut async_w = CountingWriter::default();
            block_on_ready(write_ipc_frame_async(
                &mut async_w,
                &payload,
                MAX_IPC_RESPONSE_BYTES,
            ))
            .unwrap();
            assert_eq!(async_w.write_calls, 1, "async write_calls for len={len}");
            assert_eq!(async_w.flush_calls, 1);
            assert_eq!(async_w.buf, expected);
            let mut async_slice: &[u8] = &async_w.buf;
            assert_eq!(
                block_on_ready(read_ipc_frame_async(
                    &mut async_slice,
                    MAX_IPC_RESPONSE_BYTES
                ))
                .unwrap(),
                Some(payload)
            );
            assert_eq!(
                block_on_ready(read_ipc_frame_async(
                    &mut async_slice,
                    MAX_IPC_RESPONSE_BYTES
                ))
                .unwrap(),
                None
            );
        }

        // Truncated large payload (> 64 KiB) returns UnexpectedEof without allocating full claimed 8 MiB
        let mut truncated = Vec::new();
        truncated.extend_from_slice(&(8u32 * 1024 * 1024).to_le_bytes());
        truncated.extend_from_slice(&[b'x'; 32]);
        let err = read_ipc_frame_sync(
            &mut std::io::Cursor::new(&truncated),
            MAX_IPC_RESPONSE_BYTES,
        )
        .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
        let mut async_trunc: &[u8] = &truncated;
        let aerr = block_on_ready(read_ipc_frame_async(
            &mut async_trunc,
            MAX_IPC_RESPONSE_BYTES,
        ))
        .unwrap_err();
        assert_eq!(aerr.kind(), std::io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn partial_header_and_payload_errors_identify_the_exact_disconnect() {
        let frame = [3u8, 0, 0, 0, 10, 20, 30];
        for cut in 1..frame.len() {
            let bytes = &frame[..cut];
            let sync = read_ipc_frame_sync(&mut &*bytes, 3).unwrap_err();
            let asynchronous = block_on_ready(read_ipc_frame_async(&mut &*bytes, 3)).unwrap_err();
            let (stage, received, expected) = if cut < 4 {
                ("header", cut, 4)
            } else {
                ("payload", cut - 4, 3)
            };
            assert_eq!(sync.kind(), ErrorKind::UnexpectedEof);
            assert_eq!(asynchronous.kind(), sync.kind());
            assert_eq!(asynchronous.to_string(), sync.to_string());
            assert!(sync.to_string().contains(&format!(
                "stage=ipc_{stage} received={received} expected={expected}"
            )));
        }
    }

    #[test]
    fn windows_pipe_name_normalizes_prefix_case_and_separators() {
        assert_eq!(
            normalize_windows_pipe_name_str(r"\\.\PIPE\olem-p3-abc"),
            r"\\.\pipe\olem-p3-abc"
        );
        assert_eq!(
            normalize_windows_pipe_name_str("//./pipe/olem-p3-abc"),
            r"\\.\pipe\olem-p3-abc"
        );
        let a = normalize_windows_pipe_name_str(r"C:\Temp\Olem.sock");
        let b = normalize_windows_pipe_name_str("c:/temp/olem.sock");
        let c = normalize_windows_pipe_name_str(r"\\?\C:\Temp\Olem.sock");
        assert_eq!(a, b);
        assert_eq!(b, c);
        assert!(a.starts_with(r"\\.\pipe\olem-ep-"));
    }

    #[tokio::test]
    async fn cancellation_after_a_fragmented_header_stops_small_and_large_payload_reads() {
        for len in [48u32, 128 * 1024] {
            let dir = tempfile::tempdir().unwrap();
            let endpoint = dir.path().join("ipc.sock");
            let mut listener = IpcListener::bind(&endpoint).unwrap();
            let cancel = std::sync::Arc::new(AtomicBool::new(false));
            let flag = cancel.clone();
            let ep = endpoint.clone();
            let mut client = tokio::task::spawn_blocking(move || {
                send_daemon_sync_cancellable(
                    &ep,
                    &DaemonRequest::Ping,
                    Instant::now() + Duration::from_secs(5),
                    Some(&flag),
                )
            });
            let mut peer = listener.accept().await.unwrap();
            let request = read_ipc_frame_async(&mut peer, MAX_IPC_REQUEST_BYTES)
                .await
                .unwrap()
                .unwrap();
            assert!(matches!(
                serde_json::from_slice(&request),
                Ok(DaemonRequest::Ping)
            ));
            let header = len.to_le_bytes();
            for part in [&header[..1], &header[1..3], &header[3..], b"abc"] {
                peer.write_all(part).await.unwrap();
                tokio::task::yield_now().await;
            }
            tokio::time::sleep(Duration::from_millis(60)).await;
            cancel.store(true, Ordering::Release);
            let response = tokio::time::timeout(Duration::from_millis(600), &mut client).await;
            // Release a regressed client even if it is retrying Interrupted.
            cancel.store(false, Ordering::Release);
            drop(peer);
            cleanup_endpoint_file(&endpoint);
            let err = response
                .expect("cancellation stalled in payload read")
                .unwrap()
                .unwrap_err();
            let message = format!("{err:#}");
            assert!(
                message.contains("cancelled")
                    && message.contains(&format!("received=3 expected={len}")),
                "{message}"
            );
        }
    }

    #[tokio::test]
    async fn send_daemon_sync_cancellable_aborts_blocked_read_promptly_on_cancel_flag() {
        let dir = tempfile::tempdir().unwrap();
        let endpoint = dir.path().join("ipc.sock");
        let mut listener = IpcListener::bind(&endpoint).unwrap();
        let server = tokio::spawn(async move {
            // Accept connection and intentionally withhold response to simulate a stalled daemon scan.
            if let Ok(stream) = listener.accept().await {
                tokio::time::sleep(Duration::from_secs(3)).await;
                drop(stream);
            }
        });

        // Already-expired deadline fails immediately without waiting.
        let expired_err =
            send_daemon_sync_cancellable(&endpoint, &DaemonRequest::Ping, Instant::now(), None)
                .unwrap_err();
        assert!(
            format!("{expired_err:#}").contains("deadline"),
            "unexpected expired error: {expired_err:#}"
        );

        let cancel = std::sync::Arc::new(AtomicBool::new(false));
        let cancel_trigger = std::sync::Arc::clone(&cancel);
        let cancel_thread = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(60));
            cancel_trigger.store(true, Ordering::Release);
        });

        let ep = endpoint.clone();
        let t0 = Instant::now();
        let err = tokio::task::spawn_blocking(move || {
            send_daemon_sync_cancellable(
                &ep,
                &DaemonRequest::Ping,
                Instant::now() + Duration::from_secs(5),
                Some(&cancel),
            )
            .unwrap_err()
        })
        .await
        .unwrap();
        let elapsed = t0.elapsed();
        cancel_thread.join().unwrap();
        server.abort();
        cleanup_endpoint_file(&endpoint);

        assert!(
            elapsed < Duration::from_millis(600),
            "cancellable sync IPC took too long ({elapsed:?}); err={err:#}"
        );
        assert!(
            format!("{err:#}").contains("cancelled"),
            "expected cancellation error, got: {err:#}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn stale_socket_cleanup_cannot_delete_replacement_live_socket() {
        let tmp = crate::TempDirGuard::new("ipc-race").unwrap();
        let endpoint = tmp.path().join("d.sock");
        let lock_path = endpoint_lock_path(&endpoint);
        for _ in 0..50 {
            let listener_a = IpcListener::bind(&endpoint).unwrap();
            // Simulate a concurrent sweeper holding an fd to the lock file before A drops.
            let stale_fd = std::fs::File::options()
                .read(true)
                .write(true)
                .open(&lock_path)
                .unwrap();
            drop(listener_a);
            let _listener_c = IpcListener::bind(&endpoint).unwrap();
            // Lockfile inode must remain identical so stale_fd cannot bypass C's exclusive lock.
            assert!(stale_fd.try_lock().is_err());
            assert!(endpoint_exists(&endpoint));
        }
    }
}
