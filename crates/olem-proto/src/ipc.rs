use anyhow::{Context, Result};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::protocol::{DaemonRequest, DaemonResponse};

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
            use windows_sys::Win32::Foundation::ERROR_PIPE_BUSY;

            let pipe_name = to_windows_pipe_name(endpoint);
            let deadline = std::time::Instant::now() + Duration::from_millis(250);
            loop {
                match ClientOptions::new().open(&pipe_name) {
                    Ok(client) => return Ok(Self::NamedPipeClient(client)),
                    Err(err) if err.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                        if std::time::Instant::now() >= deadline {
                            return Err(err).with_context(|| {
                                format!("failed to connect to busy daemon pipe {pipe_name}")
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
    #[cfg(windows)]
    pipe_name: String,
    #[cfg(windows)]
    current: tokio::net::windows::named_pipe::NamedPipeServer,
}

impl IpcListener {
    pub fn bind(endpoint: &Path) -> Result<Self> {
        #[cfg(unix)]
        {
            if let Some(parent) = endpoint.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let inner = tokio::net::UnixListener::bind(endpoint).with_context(|| {
                format!(
                    "failed to bind Olem daemon Unix socket {}",
                    endpoint.display()
                )
            })?;
            Ok(Self { inner })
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
            Ok(Self { pipe_name, current })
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
            let next = ServerOptions::new()
                .reject_remote_clients(true)
                .create(&self.pipe_name)?;
            let connected = std::mem::replace(&mut self.current, next);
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
    }
    #[cfg(windows)]
    {
        let _ = endpoint;
    }
}

/// Cleans up abandoned `olem-*.sock` files in `temp_dir()` left behind by SIGKILLed processes.
pub fn sweep_stale_ipc_endpoints() -> usize {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        let tmp = std::env::temp_dir();
        let Ok(entries) = std::fs::read_dir(&tmp) else {
            return 0;
        };
        let mut removed = 0usize;
        let now = std::time::SystemTime::now();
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
            if let Ok(modified) = meta.modified()
                && now.duration_since(modified).unwrap_or_default() < Duration::from_secs(10)
            {
                continue;
            }
            let p = entry.path();
            if let Err(err) = std::os::unix::net::UnixStream::connect(&p)
                && err.kind() == std::io::ErrorKind::ConnectionRefused
                && std::fs::remove_file(&p).is_ok()
            {
                removed += 1;
            }
        }
        removed
    }
    #[cfg(not(unix))]
    {
        0
    }
}

/// Synchronous single-request IPC helper used inside QuickJS `olem-sandbox` worker and sync CLI hooks.
pub fn send_daemon_sync(
    endpoint: &Path,
    req: &DaemonRequest,
    timeout: Duration,
) -> Result<DaemonResponse> {
    #[cfg(unix)]
    {
        let mut stream = std::os::unix::net::UnixStream::connect(endpoint)
            .with_context(|| format!("failed to connect daemon socket {}", endpoint.display()))?;
        let _ = stream.set_write_timeout(Some(timeout));
        let _ = stream.set_read_timeout(Some(timeout));

        let mut line = serde_json::to_string(req)?;
        line.push('\n');
        stream.write_all(line.as_bytes())?;
        stream.flush()?;

        let mut reader = BufReader::new(stream);
        let mut resp_line = String::new();
        let n = reader.read_line(&mut resp_line)?;
        if n == 0 {
            anyhow::bail!("daemon closed connection");
        }
        let resp: DaemonResponse = serde_json::from_str(resp_line.trim())?;
        Ok(resp)
    }
    #[cfg(windows)]
    {
        let mut file = open_windows_pipe_sync(endpoint, timeout)?;
        let mut line = serde_json::to_string(req)?;
        line.push('\n');
        file.write_all(line.as_bytes())?;
        file.flush()?;

        let mut reader = BufReader::new(file);
        let mut resp_line = String::new();
        let n = reader.read_line(&mut resp_line)?;
        if n == 0 {
            anyhow::bail!("daemon closed connection");
        }
        let resp: DaemonResponse = serde_json::from_str(resp_line.trim())?;
        Ok(resp)
    }
}

/// Fire-and-forget synchronous IPC notification used by `<12ms` PreCompact hooks.
pub fn send_daemon_oneway_sync(endpoint: &Path, req: &DaemonRequest, timeout: Duration) {
    #[cfg(unix)]
    {
        if let Ok(mut stream) = std::os::unix::net::UnixStream::connect(endpoint) {
            let _ = stream.set_write_timeout(Some(timeout));
            if let Ok(encoded) = serde_json::to_string(req) {
                let _ = writeln!(stream, "{encoded}");
                let _ = stream.flush();
            }
        }
    }
    #[cfg(windows)]
    {
        if let Ok(mut file) = open_windows_pipe_sync(endpoint, timeout) {
            if let Ok(encoded) = serde_json::to_string(req) {
                let _ = writeln!(file, "{encoded}");
                let _ = file.flush();
            }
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
