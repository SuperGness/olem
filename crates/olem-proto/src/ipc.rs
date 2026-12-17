use anyhow::{Context, Result};
use std::io::{Read, Write};
use std::path::Path;
#[cfg(unix)]
use std::path::PathBuf;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::protocol::{DaemonRequest, DaemonResponse};

pub const MAX_IPC_REQUEST_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_IPC_RESPONSE_BYTES: usize = 32 * 1024 * 1024;
const STACK_IPC_FRAME_BYTES: usize = 4096;
const EAGER_IPC_ALLOC_CAP: usize = 64 * 1024;

#[cfg(unix)]
fn endpoint_lock_path(endpoint: &Path) -> PathBuf {
    let mut os = endpoint.as_os_str().to_os_string();
    os.push(".lock");
    PathBuf::from(os)
}

#[cfg(unix)]
fn try_flock_exclusive(file: &std::fs::File) -> bool {
    use std::os::fd::AsRawFd;
    unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) == 0 }
}

/// Writes a length-prefixed `[u32_le_len][payload]` frame synchronously in a single `write_all`.
pub fn write_ipc_frame_sync(
    writer: &mut impl Write,
    payload: &[u8],
    max_bytes: usize,
) -> std::io::Result<()> {
    if payload.is_empty() || payload.len() > max_bytes || payload.len() > u32::MAX as usize {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "IPC frame length {} out of bounds (1..={max_bytes})",
                payload.len()
            ),
        ));
    }
    let header = (payload.len() as u32).to_le_bytes();
    let total = 4 + payload.len();
    if total <= STACK_IPC_FRAME_BYTES {
        let mut buf = [0u8; STACK_IPC_FRAME_BYTES];
        buf[..4].copy_from_slice(&header);
        buf[4..total].copy_from_slice(payload);
        writer.write_all(&buf[..total])?;
    } else {
        let mut buf = Vec::with_capacity(total);
        buf.extend_from_slice(&header);
        buf.extend_from_slice(payload);
        writer.write_all(&buf)?;
    }
    writer.flush()
}

/// Reads a length-prefixed `[u32_le_len][payload]` frame synchronously.
/// Returns `Ok(None)` ONLY on a clean EOF at byte 0 of the header; any truncated header or
/// truncated payload returns `Err(UnexpectedEof)`.
pub fn read_ipc_frame_sync(
    reader: &mut impl Read,
    max_bytes: usize,
) -> std::io::Result<Option<Vec<u8>>> {
    let mut header = [0u8; 4];
    let mut filled = 0usize;
    while filled < 4 {
        let n = reader.read(&mut header[filled..])?;
        if n == 0 {
            if filled == 0 {
                return Ok(None);
            }
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "truncated IPC frame header",
            ));
        }
        filled += n;
    }
    let len = u32::from_le_bytes(header) as usize;
    if len == 0 || len > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("IPC frame length {len} out of bounds (1..={max_bytes})"),
        ));
    }
    if len <= EAGER_IPC_ALLOC_CAP {
        let mut payload = vec![0u8; len];
        reader.read_exact(&mut payload)?;
        return Ok(Some(payload));
    }
    let mut payload = Vec::with_capacity(EAGER_IPC_ALLOC_CAP);
    reader.take(len as u64).read_to_end(&mut payload)?;
    if payload.len() < len {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "truncated IPC frame payload",
        ));
    }
    Ok(Some(payload))
}

/// Writes a length-prefixed `[u32_le_len][payload]` frame asynchronously in a single `write_all`.
pub async fn write_ipc_frame_async<W: AsyncWrite + Unpin>(
    writer: &mut W,
    payload: &[u8],
    max_bytes: usize,
) -> std::io::Result<()> {
    if payload.is_empty() || payload.len() > max_bytes || payload.len() > u32::MAX as usize {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "IPC frame length {} out of bounds (1..={max_bytes})",
                payload.len()
            ),
        ));
    }
    let header = (payload.len() as u32).to_le_bytes();
    let total = 4 + payload.len();
    if total <= STACK_IPC_FRAME_BYTES {
        let mut buf = [0u8; STACK_IPC_FRAME_BYTES];
        buf[..4].copy_from_slice(&header);
        buf[4..total].copy_from_slice(payload);
        writer.write_all(&buf[..total]).await?;
    } else {
        let mut buf = Vec::with_capacity(total);
        buf.extend_from_slice(&header);
        buf.extend_from_slice(payload);
        writer.write_all(&buf).await?;
    }
    writer.flush().await
}

/// Reads a length-prefixed `[u32_le_len][payload]` frame asynchronously.
/// Returns `Ok(None)` ONLY on a clean EOF at byte 0 of the header; any partial frame fails
/// loudly with `ErrorKind::UnexpectedEof`.
pub async fn read_ipc_frame_async<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> std::io::Result<Option<Vec<u8>>> {
    let mut header = [0u8; 4];
    let mut filled = 0usize;
    while filled < 4 {
        let n = reader.read(&mut header[filled..]).await?;
        if n == 0 {
            if filled == 0 {
                return Ok(None);
            }
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "truncated IPC frame header",
            ));
        }
        filled += n;
    }
    let len = u32::from_le_bytes(header) as usize;
    if len == 0 || len > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("IPC frame length {len} out of bounds (1..={max_bytes})"),
        ));
    }
    if len <= EAGER_IPC_ALLOC_CAP {
        let mut payload = vec![0u8; len];
        reader.read_exact(&mut payload).await?;
        return Ok(Some(payload));
    }
    let mut payload = Vec::with_capacity(EAGER_IPC_ALLOC_CAP);
    reader.take(len as u64).read_to_end(&mut payload).await?;
    if payload.len() < len {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "truncated IPC frame payload",
        ));
    }
    Ok(Some(payload))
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

impl AsyncWrite for IpcStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            #[cfg(unix)]
            IpcStream::Unix(s) => Pin::new(s).poll_write(cx, buf),
            #[cfg(windows)]
            IpcStream::NamedPipeServer(s) => Pin::new(s).poll_write(cx, buf),
            #[cfg(windows)]
            IpcStream::NamedPipeClient(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            #[cfg(unix)]
            IpcStream::Unix(s) => Pin::new(s).poll_flush(cx),
            #[cfg(windows)]
            IpcStream::NamedPipeServer(s) => Pin::new(s).poll_flush(cx),
            #[cfg(windows)]
            IpcStream::NamedPipeClient(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            #[cfg(unix)]
            IpcStream::Unix(s) => Pin::new(s).poll_shutdown(cx),
            #[cfg(windows)]
            IpcStream::NamedPipeServer(s) => Pin::new(s).poll_shutdown(cx),
            #[cfg(windows)]
            IpcStream::NamedPipeClient(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

pub struct IpcListener {
    #[cfg(unix)]
    inner: tokio::net::UnixListener,
    #[cfg(unix)]
    _socket_lock: Option<(std::fs::File, PathBuf)>,
    #[cfg(windows)]
    pipe_name: String,
    #[cfg(windows)]
    current: tokio::net::windows::named_pipe::NamedPipeServer,
    #[cfg(windows)]
    standby: tokio::net::windows::named_pipe::NamedPipeServer,
}

#[cfg(unix)]
impl Drop for IpcListener {
    fn drop(&mut self) {
        if let Some((_, lock_path)) = self._socket_lock.take() {
            let _ = std::fs::remove_file(lock_path);
        }
    }
}

impl IpcListener {
    pub fn bind(endpoint: &Path) -> Result<Self> {
        #[cfg(unix)]
        {
            if let Some(parent) = endpoint.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let lock_path = endpoint_lock_path(endpoint);
            let socket_lock = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(&lock_path)
                .ok()
                .filter(try_flock_exclusive)
                .map(|f| (f, lock_path));
            let inner = tokio::net::UnixListener::bind(endpoint).with_context(|| {
                format!(
                    "failed to bind Olem daemon Unix socket {}",
                    endpoint.display()
                )
            })?;
            Ok(Self {
                inner,
                _socket_lock: socket_lock,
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
                standby,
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
            self.current.connect().await?;
            let fresh_standby = ServerOptions::new()
                .reject_remote_clients(true)
                .create(&self.pipe_name)?;
            let next_current = std::mem::replace(&mut self.standby, fresh_standby);
            let connected = std::mem::replace(&mut self.current, next_current);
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

pub fn cleanup_endpoint_file(endpoint: &Path) {
    #[cfg(unix)]
    {
        let _ = std::fs::remove_file(endpoint);
        let _ = std::fs::remove_file(endpoint_lock_path(endpoint));
    }
    #[cfg(windows)]
    {
        let _ = endpoint;
    }
}

/// Cleans up abandoned `olem-*.sock` files in `temp_dir()` left behind by SIGKILLed processes
/// using non-blocking `flock` on the companion `.sock.lock` file — never probing live sockets.
pub fn sweep_stale_ipc_endpoints() -> usize {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        let tmp = std::env::temp_dir();
        let Ok(entries) = std::fs::read_dir(&tmp) else {
            return 0;
        };
        let mut removed = 0usize;
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name_s) = name.to_str() else {
                continue;
            };
            if !name_s.starts_with("olem-") || !name_s.ends_with(".sock") {
                continue;
            }
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if !meta.file_type().is_socket() {
                continue;
            }
            let p = entry.path();
            let lock_p = endpoint_lock_path(&p);
            if lock_p.exists() {
                let Ok(lf) = std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(&lock_p)
                else {
                    continue;
                };
                if !try_flock_exclusive(&lf) {
                    // Companion lock is actively held by a live daemon; never probe the socket.
                    continue;
                }
                if std::fs::remove_file(&p).is_ok() {
                    let _ = std::fs::remove_file(&lock_p);
                    removed += 1;
                }
            }
        }
        removed
    }
    #[cfg(not(unix))]
    {
        0
    }
}

fn encode_framed_ipc_request(req: &DaemonRequest) -> Result<Vec<u8>> {
    let mut framed = Vec::with_capacity(256);
    framed.extend_from_slice(&[0u8; 4]);
    serde_json::to_writer(&mut framed, req)?;
    let payload_len = framed.len() - 4;
    if payload_len == 0 || payload_len > MAX_IPC_REQUEST_BYTES || payload_len > u32::MAX as usize {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("IPC frame length {payload_len} out of bounds (1..={MAX_IPC_REQUEST_BYTES})"),
        )
        .into());
    }
    framed[..4].copy_from_slice(&(payload_len as u32).to_le_bytes());
    Ok(framed)
}

/// Synchronous single-request IPC helper used inside QuickJS `olem-sandbox` worker and sync CLI hooks.
pub fn send_daemon_sync(
    endpoint: &Path,
    req: &DaemonRequest,
    timeout: Duration,
) -> Result<DaemonResponse> {
    #[cfg(unix)]
    let mut stream = {
        let stream = std::os::unix::net::UnixStream::connect(endpoint)
            .with_context(|| format!("failed to connect daemon socket {}", endpoint.display()))?;
        let _ = stream.set_write_timeout(Some(timeout));
        let _ = stream.set_read_timeout(Some(timeout));
        stream
    };
    #[cfg(windows)]
    let mut stream = open_windows_pipe_sync(endpoint, timeout)?;
    let mut exchange = |request: &DaemonRequest| -> Result<DaemonResponse> {
        stream.write_all(&encode_framed_ipc_request(request)?)?;
        stream.flush()?;
        let Some(resp_bytes) = read_ipc_frame_sync(&mut stream, MAX_IPC_RESPONSE_BYTES)? else {
            anyhow::bail!("daemon closed connection");
        };
        Ok(serde_json::from_slice(&resp_bytes)?)
    };
    let mut response = exchange(req)?;
    if let Some(ack) = response.take_explore_ack(req) {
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

/// Fire-and-forget synchronous IPC notification used by `<12ms` PreCompact hooks.
pub fn send_daemon_oneway_sync(endpoint: &Path, req: &DaemonRequest, timeout: Duration) {
    let Ok(framed) = encode_framed_ipc_request(req) else {
        return;
    };
    #[cfg(unix)]
    {
        if let Ok(mut stream) = std::os::unix::net::UnixStream::connect(endpoint) {
            let _ = stream.set_write_timeout(Some(timeout));
            let _ = stream.write_all(&framed);
            let _ = stream.flush();
        }
    }
    #[cfg(windows)]
    {
        if let Ok(mut file) = open_windows_pipe_sync(endpoint, timeout) {
            let _ = file.write_all(&framed);
            let _ = file.flush();
        }
    }
}

#[cfg(windows)]
struct WindowsTimedPipe {
    handle: windows_sys::Win32::Foundation::HANDLE,
    timeout: Duration,
}

#[cfg(windows)]
impl Drop for WindowsTimedPipe {
    fn drop(&mut self) {
        use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        if !self.handle.is_null() && self.handle != INVALID_HANDLE_VALUE {
            unsafe {
                let _ = CloseHandle(self.handle);
            }
            self.handle = std::ptr::null_mut();
        }
    }
}

#[cfg(windows)]
impl WindowsTimedPipe {
    fn wait_overlapped(
        &self,
        ov: &mut windows_sys::Win32::System::IO::OVERLAPPED,
        event: windows_sys::Win32::Foundation::HANDLE,
    ) -> std::io::Result<usize> {
        use windows_sys::Win32::Foundation::{WAIT_OBJECT_0, WAIT_TIMEOUT};
        use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult};
        use windows_sys::Win32::System::Threading::WaitForSingleObject;

        let wait_ms = self.timeout.as_millis().min(u32::MAX as u128 - 1) as u32;
        let wait_res = unsafe { WaitForSingleObject(event, wait_ms) };
        if wait_res == WAIT_OBJECT_0 {
            let mut transferred: u32 = 0;
            let ok = unsafe { GetOverlappedResult(self.handle, ov, &mut transferred, 0) };
            if ok != 0 {
                Ok(transferred as usize)
            } else {
                Err(std::io::Error::last_os_error())
            }
        } else {
            unsafe {
                let _ = CancelIoEx(self.handle, ov);
                let mut ignored: u32 = 0;
                let _ = GetOverlappedResult(self.handle, ov, &mut ignored, 1);
            }
            if wait_res == WAIT_TIMEOUT {
                Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "Windows named pipe I/O timed out",
                ))
            } else {
                Err(std::io::Error::last_os_error())
            }
        }
    }
}

#[cfg(windows)]
impl Read for WindowsTimedPipe {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        use windows_sys::Win32::Foundation::{
            CloseHandle, ERROR_BROKEN_PIPE, ERROR_IO_PENDING, GetLastError,
        };
        use windows_sys::Win32::Storage::FileSystem::ReadFile;
        use windows_sys::Win32::System::IO::OVERLAPPED;
        use windows_sys::Win32::System::Threading::CreateEventW;

        if buf.is_empty() {
            return Ok(0);
        }
        let event = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
        if event.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
        ov.hEvent = event;
        let to_read = buf.len().min(u32::MAX as usize) as u32;
        let mut read_now: u32 = 0;
        let ok = unsafe { ReadFile(self.handle, buf.as_mut_ptr(), to_read, &mut read_now, &mut ov) };
        let res = if ok != 0 {
            Ok(read_now as usize)
        } else {
            let code = unsafe { GetLastError() };
            if code == ERROR_IO_PENDING {
                self.wait_overlapped(&mut ov, event)
            } else if code == ERROR_BROKEN_PIPE {
                Ok(0)
            } else {
                Err(std::io::Error::from_raw_os_error(code as i32))
            }
        };
        unsafe {
            let _ = CloseHandle(event);
        }
        match res {
            Err(err) if err.raw_os_error() == Some(ERROR_BROKEN_PIPE as i32) => Ok(0),
            other => other,
        }
    }
}

#[cfg(windows)]
impl Write for WindowsTimedPipe {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        use windows_sys::Win32::Foundation::{CloseHandle, ERROR_IO_PENDING, GetLastError};
        use windows_sys::Win32::Storage::FileSystem::WriteFile;
        use windows_sys::Win32::System::IO::OVERLAPPED;
        use windows_sys::Win32::System::Threading::CreateEventW;

        if buf.is_empty() {
            return Ok(0);
        }
        let event = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
        if event.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
        ov.hEvent = event;
        let to_write = buf.len().min(u32::MAX as usize) as u32;
        let mut written_now: u32 = 0;
        let ok =
            unsafe { WriteFile(self.handle, buf.as_ptr(), to_write, &mut written_now, &mut ov) };
        let res = if ok != 0 {
            Ok(written_now as usize)
        } else {
            let code = unsafe { GetLastError() };
            if code == ERROR_IO_PENDING {
                self.wait_overlapped(&mut ov, event)
            } else {
                Err(std::io::Error::from_raw_os_error(code as i32))
            }
        };
        unsafe {
            let _ = CloseHandle(event);
        }
        res
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(windows)]
fn open_windows_pipe_sync(endpoint: &Path, timeout: Duration) -> Result<WindowsTimedPipe> {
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
    let deadline = std::time::Instant::now() + timeout.min(Duration::from_millis(250));
    loop {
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
            return Ok(WindowsTimedPipe { handle, timeout });
        }
        let code = unsafe { GetLastError() };
        if code == ERROR_PIPE_BUSY {
            if std::time::Instant::now() >= deadline {
                return Err(std::io::Error::from_raw_os_error(code as i32))
                    .with_context(|| format!("daemon pipe busy: {pipe_name}"));
            }
            unsafe {
                let _ = WaitNamedPipeW(wide.as_ptr(), 15);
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
}
