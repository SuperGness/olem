//! Transaction & persistence benchmark for `olem-edit`.
//!
//! Run all scenarios:
//!   cargo run --release --locked -p olem-edit --example bench_tx_commit
//!
//! Run a single isolated scenario (e.g. for `/usr/bin/time -l` peak RSS measurement):
//!   cargo build --release --locked -p olem-edit --example bench_tx_commit
//!   /usr/bin/time -l target/release/examples/bench_tx_commit journal_20x5mb
//!   /usr/bin/time -l target/release/examples/bench_tx_commit large_1x64mb

use anyhow::{Context, Result};
use olem_edit::{
    TxCommitMeta, commit_prepared_edits_with_hooks, prepare_edits, recover_pending_journals,
};
use olem_proto::{ApplyRequest, EditStatus, FileEdit, TextBlock};
use std::fs;
use std::io::{BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const LINE_BYTES: usize = 64;
const JOURNAL_MAGIC: &[u8; 8] = b"OLEMJRN1";

fn main() -> Result<()> {
    let filter = std::env::args().nth(1);
    let matches_filter = |label: &str| -> bool {
        match filter.as_deref() {
            None => true,
            Some(f) => label.contains(f) || (f == "large_1x100mb" && label == "large_1x64mb"),
        }
    };

    let mut ran_any = false;

    if matches_filter("small_1x4kb") {
        ran_any = true;
        run_commit_scenario("small_1x4kb", 1, 4 * 1024, true, 9)?;
    }
    if matches_filter("multi_100x4kb") {
        ran_any = true;
        run_commit_scenario("multi_100x4kb", 100, 4 * 1024, true, 7)?;
    }
    if matches_filter("journal_20x5mb") {
        ran_any = true;
        run_commit_scenario("journal_20x5mb", 20, 5 * 1024 * 1024, false, 5)?;
    }
    if matches_filter("large_1x64mb") {
        ran_any = true;
        run_commit_scenario("large_1x64mb", 1, 64 * 1024 * 1024, false, 5)?;
    }
    if matches_filter("recovery_check") {
        ran_any = true;
        run_recovery_scenario("recovery_check", 9)?;
    }

    if !ran_any {
        anyhow::bail!(
            "no scenario matched filter {:?}; available: small_1x4kb, multi_100x4kb, journal_20x5mb, large_1x64mb, recovery_check",
            filter.unwrap_or_default()
        );
    }
    Ok(())
}

fn rust_marker_text(file_idx: usize, round: usize) -> String {
    let body = format!("pub const TX_STATE_{file_idx:03}: u32 = {round:04}; // marker");
    assert!(body.len() < LINE_BYTES);
    format!("{body:<width$}", width = LINE_BYTES - 1)
}

fn text_marker_text(file_idx: usize, round: usize) -> String {
    let body = format!("tx_marker_file_{file_idx:03}_round_{round:04}_state_token");
    assert!(body.len() < LINE_BYTES);
    format!("{body:<width$}", width = LINE_BYTES - 1)
}

fn marker_without_lf(is_rust: bool, file_idx: usize, round: usize) -> String {
    if is_rust {
        rust_marker_text(file_idx, round)
    } else {
        text_marker_text(file_idx, round)
    }
}

fn padding_line(is_rust: bool, line_idx: usize) -> [u8; LINE_BYTES] {
    let s = if is_rust {
        format!(
            "{:<width$}\n",
            format!("pub const PAD_{line_idx:05}: u64 = 0x0123_4567_89ab;"),
            width = LINE_BYTES - 1
        )
    } else {
        format!(
            "{:<width$}\n",
            "payload_alpha_bravo_charlie_delta_echo_foxtrot_0123456789",
            width = LINE_BYTES - 1
        )
    };
    s.as_bytes().try_into().expect("exact 64-byte line")
}

/// Streams a deterministic fixture file of `target_bytes` directly to disk using a small
/// `BufWriter` and computes the expected post-benchmark BLAKE3 digest without ever holding
/// multi-megabyte fixture strings in benchmark harness heap memory.
fn write_streaming_fixture_and_expected_hash(
    path: &Path,
    file_idx: usize,
    target_bytes: usize,
    is_rust: bool,
    final_round: usize,
) -> Result<String> {
    assert_eq!(target_bytes % LINE_BYTES, 0);
    let total_lines = target_bytes / LINE_BYTES;
    let marker_line_idx = total_lines / 2;

    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let file = fs::File::create(path)?;
    let mut writer = BufWriter::with_capacity(64 * 1024, file);
    let mut expected_hasher = blake3::Hasher::new();

    let init_marker = format!("{}\n", marker_without_lf(is_rust, file_idx, 0));
    let final_marker = format!("{}\n", marker_without_lf(is_rust, file_idx, final_round));
    assert_eq!(init_marker.len(), LINE_BYTES);
    assert_eq!(final_marker.len(), LINE_BYTES);

    let const_txt_pad = padding_line(false, 0);
    for line_idx in 0..total_lines {
        if line_idx == marker_line_idx {
            writer.write_all(init_marker.as_bytes())?;
            expected_hasher.update(final_marker.as_bytes());
        } else if is_rust {
            let line = padding_line(true, line_idx);
            writer.write_all(&line)?;
            expected_hasher.update(&line);
        } else {
            writer.write_all(&const_txt_pad)?;
            expected_hasher.update(&const_txt_pad);
        }
    }
    writer.flush()?;
    let inner = writer.into_inner().map_err(|e| e.into_error())?;
    inner.sync_all()?;
    Ok(expected_hasher.finalize().to_hex().to_string())
}

fn stream_file_len_and_blake3(path: &Path) -> Result<(u64, String)> {
    let mut file = fs::File::open(path)?;
    let len = file.metadata()?.len();
    let mut hasher = blake3::Hasher::new();
    hasher.update_reader(&mut file)?;
    Ok((len, hasher.finalize().to_hex().to_string()))
}

fn assert_tx_dir_clean(tx_dir: &Path) -> Result<()> {
    if !tx_dir.exists() {
        return Ok(());
    }
    if let Some(entry) = fs::read_dir(tx_dir)?.next() {
        let p = entry?.path();
        anyhow::bail!("unexpected leftover artifact in tx_dir: {}", p.display());
    }
    Ok(())
}

fn run_commit_scenario(
    label: &str,
    file_count: usize,
    bytes_per_file: usize,
    is_rust: bool,
    timed_runs: usize,
) -> Result<()> {
    let temp = tempfile::tempdir()?;
    let worktree = temp.path().join("worktree");
    let tx_dir = temp.path().join("tx");
    fs::create_dir_all(&worktree)?;
    fs::create_dir_all(&tx_dir)?;

    let total_rounds = 1 + timed_runs; // 1 warmup + N timed runs
    let ext = if is_rust { "rs" } else { "txt" };
    let mut rel_paths = Vec::with_capacity(file_count);
    let mut abs_paths = Vec::with_capacity(file_count);
    let mut expected_final_hashes = Vec::with_capacity(file_count);

    for idx in 0..file_count {
        let rel = if file_count > 1 {
            format!("dir_{:02}/file_{idx:03}.{ext}", idx % 10)
        } else {
            format!("target_000.{ext}")
        };
        let abs = worktree.join(&rel);
        let expected_hash = write_streaming_fixture_and_expected_hash(
            &abs,
            idx,
            bytes_per_file,
            is_rust,
            total_rounds,
        )?;
        rel_paths.push(rel);
        abs_paths.push(abs);
        expected_final_hashes.push(expected_hash);
    }

    let mut prepare_samples = Vec::with_capacity(timed_runs);
    let mut commit_samples = Vec::with_capacity(timed_runs);
    let mut total_samples = Vec::with_capacity(timed_runs);

    for round in 0..total_rounds {
        let mut edits = Vec::with_capacity(file_count);
        for (idx, rel) in rel_paths.iter().enumerate() {
            edits.push(FileEdit::ReplaceBlocks {
                path: rel.clone(),
                rev: None,
                blocks: vec![TextBlock {
                    target: marker_without_lf(is_rust, idx, round),
                    replacement: marker_without_lf(is_rust, idx, round + 1),
                    start_line: None,
                    end_line: None,
                    replace_all: false,
                }],
            });
        }
        let op_id = format!("op-{label}-{round}");
        let req = ApplyRequest {
            op_id: Some(op_id.clone()),
            edits,
            ..Default::default()
        };
        let meta = TxCommitMeta {
            op_id,
            edits_fingerprint: format!("fp-{label}-{round}"),
            active_verify_instance: "bench-tx-commit".into(),
            active_verify_pid: std::process::id(),
            updated_at_secs: 1_700_000_000 + round as u64,
        };

        let t0 = Instant::now();
        let prepared = prepare_edits(&worktree, &req)?;
        let prep_dur = t0.elapsed();
        let t1 = Instant::now();
        let outcome =
            commit_prepared_edits_with_hooks(prepared, Some(&tx_dir), Some(&meta), None, None)?;
        let commit_dur = t1.elapsed();
        let total_dur = t0.elapsed();

        assert_eq!(
            outcome.response.edit_status,
            EditStatus::Committed,
            "{label} round {round} failed: {:?}",
            outcome.response.error
        );
        assert_eq!(outcome.response.files.len(), file_count);

        // Verify OLEMJRN1 committed journal + receipt durability and unlink just like host commit.
        let cpath: &PathBuf = outcome
            .committed_journal_path
            .as_ref()
            .context("expected committed_journal_path when TxCommitMeta is provided")?;
        let mut magic = [0u8; 8];
        fs::File::open(cpath)?.read_exact(&mut magic)?;
        assert_eq!(
            &magic, JOURNAL_MAGIC,
            "committed journal must carry OLEMJRN1 magic"
        );
        fs::remove_file(cpath)?;

        if round > 0 {
            prepare_samples.push(prep_dur);
            commit_samples.push(commit_dur);
            total_samples.push(total_dur);
        }
    }

    // Untimed end-to-end integrity verification via streaming BLAKE3 hash check.
    for (idx, abs) in abs_paths.iter().enumerate() {
        let (len, actual_hash) = stream_file_len_and_blake3(abs)?;
        assert_eq!(
            len, bytes_per_file as u64,
            "{label} size mismatch on file {idx}"
        );
        assert_eq!(
            actual_hash, expected_final_hashes[idx],
            "{label} final BLAKE3 content mismatch on file {idx}"
        );
    }
    assert_tx_dir_clean(&tx_dir)?;

    report_metrics(
        label,
        &mut prepare_samples,
        &mut commit_samples,
        &mut total_samples,
    );
    Ok(())
}

fn run_recovery_scenario(label: &str, timed_runs: usize) -> Result<()> {
    let temp = tempfile::tempdir()?;
    let worktree = temp.path().join("worktree");
    let tx_dir = temp.path().join("tx");
    fs::create_dir_all(&worktree)?;
    fs::create_dir_all(&tx_dir)?;

    let existing_path = worktree.join("existing.rs");
    let created_dir = worktree.join("nested_new");
    let created_path = created_dir.join("created.rs");
    let orig_content = b"pub fn baseline() -> u64 {\n    42\n}\n";
    let orig_hash = blake3::hash(orig_content).to_hex().to_string();
    fs::write(&existing_path, orig_content)?;

    let total_rounds = 1 + timed_runs;
    let mut prepare_samples = Vec::with_capacity(timed_runs);
    let mut recover_samples = Vec::with_capacity(timed_runs);
    let mut total_samples = Vec::with_capacity(timed_runs);

    for round in 0..total_rounds {
        let op_id = format!("op-recover-{round}");
        let req = ApplyRequest {
            op_id: Some(op_id.clone()),
            edits: vec![
                FileEdit::ReplaceBlocks {
                    path: "existing.rs".into(),
                    rev: None,
                    blocks: vec![TextBlock {
                        target: "42".into(),
                        replacement: "9999".into(),
                        start_line: None,
                        end_line: None,
                        replace_all: false,
                    }],
                },
                FileEdit::CreateFile {
                    path: "nested_new/created.rs".into(),
                    create: "pub fn transient() -> bool {\n    true\n}\n".into(),
                    overwrite: false,
                },
            ],
            ..Default::default()
        };
        let meta = TxCommitMeta {
            op_id,
            edits_fingerprint: format!("fp-recover-{round}"),
            active_verify_instance: "bench-recovery".into(),
            active_verify_pid: std::process::id(),
            updated_at_secs: 1_700_000_100 + round as u64,
        };

        // 1. Simulate leftover interrupted `.preparing-*.tmp` and `.committed-*.tmp` staging files.
        let orphan_prep = tx_dir.join(format!(".preparing-orphan-{round}.tmp"));
        let orphan_comm = tx_dir.join(format!(".committed-orphan-{round}.tmp"));
        fs::write(&orphan_prep, b"OLEMJRN1partial_unflushed_header")?;
        fs::write(&orphan_comm, b"partial_commit_marker")?;

        // 2. Prepare transaction and inject crash via post_rename_hook after both files are written
        //    on disk but BEFORE `prepared-*.journal` is renamed to `committed-*.journal`.
        let t_prep = Instant::now();
        let prepared = prepare_edits(&worktree, &req)?;
        let prep_dur = t_prep.elapsed();

        let abort_before_journal_commit = |idx: usize, rel: &str| -> Result<()> {
            if idx == 1 {
                anyhow::bail!("simulated crash after publishing '{rel}' before journal commit");
            }
            Ok(())
        };
        let crash_res = commit_prepared_edits_with_hooks(
            prepared,
            Some(&tx_dir),
            Some(&meta),
            Some(&abort_before_journal_commit),
            None,
        );
        assert!(crash_res.is_err(), "expected injected mid-commit crash");

        // Confirm dirty pre-recovery disk state: existing.rs modified, created.rs exists, journals pending.
        assert_ne!(fs::read(&existing_path)?, orig_content);
        assert!(
            created_path.exists(),
            "created.rs must exist on disk prior to rollback"
        );
        assert!(orphan_prep.exists() && orphan_comm.exists());

        // 3. Time `recover_pending_journals` rolling back uncommitted changes & unlinking tmp artifacts.
        let t_rec = Instant::now();
        let notes = recover_pending_journals(&tx_dir)?;
        let rec_dur = t_rec.elapsed();

        assert!(!notes.is_empty(), "expected recovery rollback note");
        let (_, restored_hash) = stream_file_len_and_blake3(&existing_path)?;
        assert_eq!(
            restored_hash, orig_hash,
            "existing.rs must roll back to exact original bytes"
        );
        assert!(
            !created_path.exists(),
            "created.rs must be removed on rollback"
        );
        assert!(
            !created_dir.exists(),
            "newly created directory nested_new must be removed on rollback"
        );
        assert!(
            !orphan_prep.exists() && !orphan_comm.exists(),
            "leftover .tmp files must be unlinked"
        );
        assert_tx_dir_clean(&tx_dir)?;

        if round > 0 {
            prepare_samples.push(prep_dur);
            recover_samples.push(rec_dur);
            total_samples.push(prep_dur + rec_dur);
        }
    }

    report_metrics(
        label,
        &mut prepare_samples,
        &mut recover_samples,
        &mut total_samples,
    );
    Ok(())
}

fn current_maxrss_bytes() -> u64 {
    #[cfg(unix)]
    unsafe {
        let mut usage: libc::rusage = std::mem::zeroed();
        if libc::getrusage(libc::RUSAGE_SELF, &mut usage) == 0 {
            #[cfg(target_os = "macos")]
            {
                return usage.ru_maxrss as u64;
            }
            #[cfg(not(target_os = "macos"))]
            {
                return (usage.ru_maxrss as u64) * 1024;
            }
        }
    }
    0
}

fn report_metrics(
    label: &str,
    prepare: &mut [Duration],
    commit: &mut [Duration],
    total: &mut [Duration],
) {
    prepare.sort_unstable();
    commit.sort_unstable();
    total.sort_unstable();
    let mid = total.len() / 2;
    let rss_bytes = current_maxrss_bytes();
    let rss_mib = rss_bytes as f64 / (1024.0 * 1024.0);
    println!(
        "{label:<16} prepare={:?} commit={:?} total={:?} total_range={:?}..{:?} ru_maxrss={rss_bytes}B ({rss_mib:.2}MiB)",
        prepare[mid],
        commit[mid],
        total[mid],
        total[0],
        total[total.len() - 1],
    );
}
