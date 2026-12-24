use super::*;
use crate::git_snapshot::SourceSnapshot;

#[test]
fn one_process_handles_many_batches_and_is_reaped_on_drop() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let git = |args: &[&str]| assert!(crate::test_git::run(root, args).success());
    git(&["init", "-q"]);
    let sample = b"payload\0\n".repeat(512);
    std::fs::write(root.join("sample"), &sample).unwrap();
    std::fs::write(root.join("empty"), []).unwrap();
    git(&["add", "-f", "."]);
    git(&[
        "-c",
        "user.name=Olem",
        "-c",
        "user.email=test@example.invalid",
        "commit",
        "-qm",
        "sample",
    ]);
    let tree = SourceSnapshot::open(root, "HEAD").unwrap();
    let crate::git_snapshot::Backend::Git(reader) = &tree.backend else {
        unreachable!()
    };
    assert!(reader.0.lock().is_none());
    assert!(tree.read("sample", 1).is_err());
    assert!(reader.0.lock().is_none());
    let first = tree.read("sample", sample.len()).unwrap();
    assert_eq!(first, sample);
    let pid = reader.0.lock().as_ref().unwrap().child.id();
    // More input than a pipe can hold, with a much larger response.
    let paths = ["empty", "sample"].repeat(1024);
    let blobs = tree.read_batch(&paths, sample.len()).unwrap();
    assert_eq!(blobs.len(), paths.len());
    assert!(
        blobs
            .chunks_exact(2)
            .all(|pair| pair[0].is_empty() && pair[1] == sample)
    );
    assert_eq!(tree.read("sample", sample.len()).unwrap(), sample);
    assert_eq!(reader.0.lock().as_ref().unwrap().child.id(), pid);
    drop(tree);
    assert!(!crate::is_pid_alive(pid));
}

#[test]
fn frames_require_the_requested_oid_size_and_separator() {
    let objects = [("abc".to_owned(), 3)];
    let ok = read_objects(&mut &b"abc blob 3\na\0b\n"[..], &objects).unwrap();
    assert_eq!(ok, [b"a\0b"]);
    for input in [
        "abc missing\n",
        "def blob 3\nabc\n",
        "abc tree 3\nabc\n",
        "abc blob 8\nabc\n",
        "abc blob 3\nab",
        "abc blob 3\nabc",
        "abc blob 3\nabc!",
        "abc blob 3 unexpected\nabc\n",
        &"x".repeat(500),
    ] {
        assert!(
            read_objects(&mut input.as_bytes(), &objects).is_err(),
            "{input}"
        );
    }
}

#[cfg(unix)]
#[test]
fn interrupted_batches_reap_the_child_and_discard_the_protocol_state() {
    let file = SnapshotFile {
        oid: "a".repeat(40),
        size: 1,
        sensitive: false,
        path: "test".into(),
    };
    for script in [
        "exec sleep 10",
        "read oid; printf 'invalid header\\n'; exit 2",
        "exit 1",
    ] {
        let mut command = Command::new("sh");
        command.args(["-c", script]);
        let process = Process::spawn(command).unwrap();
        let pid = process.child.id();
        let reader = Reader(Lock::new(Some(process)));
        let cancelled = AtomicBool::new(false);
        std::thread::scope(|scope| {
            if script.starts_with("exec") {
                scope.spawn(|| {
                    std::thread::sleep(Duration::from_millis(40));
                    cancelled.store(true, Ordering::Relaxed);
                });
            }
            let err = reader
                .read(Path::new("."), &[&file], Some(&cancelled))
                .unwrap_err();
            if script.starts_with("exec") {
                assert!(format!("{err:#}").contains("cancelled"));
            }
        });
        assert!(reader.0.lock().is_none());
        assert!(!crate::is_pid_alive(pid));
    }
    let mut command = Command::new("sleep");
    command.arg("10");
    let mut child = Process::spawn(command).unwrap();
    let pid = child.child.id();
    let err = child
        .read(&[&file], None, Duration::from_millis(30))
        .unwrap_err();
    assert!(err.to_string().contains("timed out"));
    drop(child);
    assert!(!crate::is_pid_alive(pid));
}
