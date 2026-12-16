use anyhow::{Context, Result};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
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

#[cfg(windows)]
pub fn to_windows_pipe_name(endpoint: &Path) -> String {
    let raw = endpoint.to_string_lossy();
    if raw.starts_with(r"\\.\pipe\") {
        raw.into_owned()
    } else {
        let hash = blake3::hash(raw.as_bytes()).to_hex();
        format!(r"\\.\pipe\olem-ep-{}", &hash.as_str()[..20])
    }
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
        let pipe_name = to_windows_pipe_name(endpoint);
        Path::new(&pipe_name).exists()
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
fn open_windows_pipe_sync(endpoint: &Path, timeout: Duration) -> Result<std::fs::File> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::ERROR_PIPE_BUSY;
    use windows_sys::Win32::System::Pipes::WaitNamedPipeW;

    let pipe_name = to_windows_pipe_name(endpoint);
    let deadline = std::time::Instant::now() + timeout.min(Duration::from_millis(250));
    loop {
        match std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&pipe_name)
        {
            Ok(f) => return Ok(f),
            Err(err) if err.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                if std::time::Instant::now() >= deadline {
                    return Err(err).with_context(|| format!("daemon pipe busy: {pipe_name}"));
                }
                let wide: Vec<u16> = OsStr::new(&pipe_name)
                    .encode_wide()
                    .chain(std::iter::once(0))
                    .collect();
                unsafe {
                    let _ = WaitNamedPipeW(wide.as_ptr(), 15);
                }
            }
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("failed to connect daemon pipe {pipe_name}"));
            }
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
}
