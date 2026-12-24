//! One lazily started `git cat-file --batch` per snapshot. Only the current
//! bounded batch is in flight, even when several outline workers share a tree.
use super::{GIT_TIMEOUT, SnapshotFile, git_command, output_error};
use crate::Lock;
use crate::proc_exec::{JobQuotaLimits, ProcessTreeGuard, capture_pipe, configure_no_window_std};
use anyhow::{Context, Result, bail, ensure};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

type Objects = Vec<(String, usize)>;
type Blobs = Vec<Vec<u8>>;

#[cfg(test)]
mod tests;

#[derive(Default)]
pub(super) struct Reader(Lock<Option<Process>>);

impl std::fmt::Debug for Reader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Reader").finish_non_exhaustive()
    }
}

impl Reader {
    pub(super) fn read(
        &self,
        root: &Path,
        files: &[&SnapshotFile],
        cancel: Option<&AtomicBool>,
    ) -> Result<Blobs> {
        let mut slot = self.0.lock();
        if slot.is_none() {
            check_cancel(cancel)?;
            *slot = Some(Process::spawn(git_command(root, &["cat-file", "--batch"]))?);
        }
        let process = slot.as_mut().unwrap();
        let result = process.read(files, cancel, GIT_TIMEOUT);
        if result.is_err() {
            // A partial frame cannot be reused by the next caller.
            let mut failed = slot.take().unwrap();
            failed.close(true);
            let stderr = output_error(&failed.stderr.lock().0);
            if !stderr.is_empty() {
                return result.with_context(|| format!("git cat-file: {stderr}"));
            }
        }
        result
    }
}

fn check_cancel(cancel: Option<&AtomicBool>) -> Result<()> {
    ensure!(
        !cancel.is_some_and(|flag| flag.load(Ordering::Relaxed)),
        "Git snapshot read cancelled"
    );
    Ok(())
}

struct Process {
    child: Child,
    guard: ProcessTreeGuard,
    input: Option<mpsc::Sender<Vec<u8>>>,
    expected: mpsc::Sender<Objects>,
    response: mpsc::Receiver<Result<Blobs>>,
    stderr: Arc<Lock<(Vec<u8>, usize)>>,
    stderr_done: mpsc::Receiver<Result<()>>,
}

impl Process {
    fn spawn(mut command: Command) -> Result<Self> {
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(unix)]
        std::os::unix::process::CommandExt::process_group(&mut command, 0);
        configure_no_window_std(&mut command, true);
        let mut child = command.spawn().context("start git cat-file --batch")?;
        let guard = ProcessTreeGuard::attach_std_child(&child, JobQuotaLimits::default());
        let mut stdin = child.stdin.take().unwrap();
        let mut stdout = BufReader::with_capacity(64 * 1024, child.stdout.take().unwrap());
        let (done, stderr_done) = mpsc::channel();
        let stderr = capture_pipe(
            child.stderr.take().unwrap(),
            "git cat-file stderr",
            8192,
            done,
        );
        let (input, writes) = mpsc::channel::<Vec<u8>>();
        let (expected, reads) = mpsc::channel::<Objects>();
        let (send, response) = mpsc::channel();
        let process = Self {
            child,
            guard,
            input: Some(input),
            expected,
            response,
            stderr,
            stderr_done,
        };
        // Both pipes can fill on the same batch. Drain stdout while writing
        // object IDs, and keep the caller free to enforce timeout/cancellation.
        let failed = send.clone();
        std::thread::Builder::new()
            .name("git-stdin".into())
            .spawn(move || {
                for bytes in writes {
                    if let Err(e) = stdin.write_all(&bytes) {
                        let _ = failed.send(Err(e).context("write git cat-file input"));
                        break;
                    }
                }
            })?;
        std::thread::Builder::new()
            .name("git-stdout".into())
            .spawn(move || {
                for objects in reads {
                    let result = read_objects(&mut stdout, &objects).and_then(|blobs| {
                        ensure!(
                            stdout.buffer().is_empty(),
                            "git cat-file returned unexpected trailing data"
                        );
                        Ok(blobs)
                    });
                    let failed = result.is_err();
                    if send.send(result).is_err() || failed {
                        break;
                    }
                }
            })?;
        Ok(process)
    }

    fn read(
        &mut self,
        files: &[&SnapshotFile],
        cancel: Option<&AtomicBool>,
        timeout: Duration,
    ) -> Result<Blobs> {
        let mut input = Vec::with_capacity(files.len() * 65);
        let mut objects = Vec::with_capacity(files.len());
        for file in files {
            input.extend_from_slice(file.oid.as_bytes());
            input.push(b'\n');
            objects.push((file.oid.clone(), file.size as usize));
        }
        self.expected
            .send(objects)
            .context("git cat-file reader stopped")?;
        self.input
            .as_ref()
            .unwrap()
            .send(input)
            .context("git cat-file writer stopped")?;
        let deadline = Instant::now() + timeout;
        loop {
            check_cancel(cancel)?;
            let left = deadline.saturating_duration_since(Instant::now());
            ensure!(!left.is_zero(), "git cat-file timed out");
            match self
                .response
                .recv_timeout(left.min(Duration::from_millis(25)))
            {
                Ok(result) => {
                    let blobs = result?;
                    if let Some(status) = self.child.try_wait()? {
                        bail!("git cat-file exited during a batch: {status}");
                    }
                    ensure!(
                        self.stderr.lock().1 == 0,
                        "git cat-file stderr exceeded the output limit"
                    );
                    return Ok(blobs);
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => bail!("git cat-file pipes closed"),
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
            }
        }
    }

    fn close(&mut self, abort: bool) {
        // Closing stdin ends a normal batch process. Drop the sender only once
        // and sweep the entire group even if its leader has already exited.
        if self.input.take().is_none() {
            return;
        }
        if !abort {
            let _ = self.stderr_done.recv_timeout(Duration::from_millis(50));
        }
        self.guard.kill_tree();
        let _ = self.child.kill();
        let _ = self.child.wait();
        if abort {
            let _ = self.stderr_done.recv_timeout(Duration::from_millis(50));
        }
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        self.close(false);
    }
}

fn read_objects(reader: &mut impl BufRead, objects: &[(String, usize)]) -> Result<Blobs> {
    let mut blobs = Vec::with_capacity(objects.len());
    let mut header = Vec::with_capacity(128);
    for (oid, size) in objects {
        header.clear();
        reader.by_ref().take(128).read_until(b'\n', &mut header)?;
        ensure!(
            header.ends_with(b"\n"),
            "git cat-file returned a truncated or oversized header"
        );
        let header =
            std::str::from_utf8(&header).context("git cat-file returned a non-UTF-8 header")?;
        let mut fields = header.split_ascii_whitespace();
        ensure!(
            fields.next() == Some(oid.as_str()),
            "git cat-file returned an unexpected object"
        );
        ensure!(
            fields.next() == Some("blob"),
            "git cat-file could not read blob {oid}"
        );
        let actual: usize = fields
            .next()
            .context("missing Git blob size")?
            .parse()
            .context("invalid Git blob size")?;
        ensure!(
            actual == *size && fields.next().is_none(),
            "git cat-file returned an unexpected size for {oid}"
        );
        let mut bytes = vec![0; *size];
        reader
            .read_exact(&mut bytes)
            .context("git cat-file returned a truncated blob")?;
        let mut separator = [0];
        reader
            .read_exact(&mut separator)
            .context("git cat-file omitted a blob separator")?;
        ensure!(
            separator == [b'\n'],
            "git cat-file returned an invalid blob separator"
        );
        blobs.push(bytes);
    }
    Ok(blobs)
}
