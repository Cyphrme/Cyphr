//! `backup` and `restore` make what they copied durable before they report.
//!
//! Counting syncs means tracing syscalls, so the binary runs under
//! `strace` (as `rs/cyphr-cli/tests/durable_commit.rs` does): every file the
//! copy wrote is fsynced, and so are the directories that hold the new
//! entries, before the command's report is written to stdout. A report that
//! says "backed up" over a copy a power cut can empty is a backup that was
//! never taken.

#![cfg(target_os = "linux")]

use std::path::Path;

mod common;
use common::ops::*;

const EVENTS: &str = "fsync,fdatasync,write,rename,renameat,renameat2";

/// `(line, path)` of every file or directory sync in the trace.
fn syncs(trace: &[String]) -> Vec<(usize, String)> {
    trace
        .iter()
        .enumerate()
        .filter(|(_, l)| l.starts_with("fsync(") || l.starts_with("fdatasync("))
        .filter_map(|(i, l)| fd_path(l).map(|p| (i, p.to_owned())))
        .collect()
}

/// The line of the first write to stdout that holds `needle`.
fn report_line(trace: &[String], needle: &str) -> Option<usize> {
    trace
        .iter()
        .position(|l| l.starts_with("write(1<") && l.contains(needle))
}

/// The line of the first rename whose text holds `needle`.
fn rename_line(trace: &[String], needle: &str) -> Option<usize> {
    trace
        .iter()
        .position(|l| l.starts_with("rename") && l.contains(needle))
}

/// The syncs and renames of a trace, for a failure message (the writes
/// are many and say nothing about durability).
fn digest(trace: &[String]) -> String {
    trace
        .iter()
        .filter(|l| !l.starts_with("write(") && !l.starts_with("+++"))
        .map(|l| l.chars().take(200).collect::<String>())
        .collect::<Vec<_>>()
        .join("\n")
}

fn canonical(p: &Path) -> String {
    p.canonicalize()
        .expect("canonicalize")
        .to_string_lossy()
        .into_owned()
}

/// The files of `record/` that the copy wrote: those present in both the
/// source and the copy (files the verification's own open created are not
/// the copy's).
fn copied_files(source: &Path, copy: &Path) -> Vec<String> {
    let copy_files = files_under(copy);
    files_under(source)
        .into_iter()
        .filter(|f| copy_files.contains(f))
        .collect()
}

/// Claim: `backup` fsyncs each file it copied and the directory holding the
/// published backup, all before it prints its report, and syncs the copied
/// files before it publishes. Red when: the trace holds no sync of the
/// copied files or of the parent directory. Integration: real binary under
/// strace.
#[tokio::test]
#[ignore = "RED(backup-syncs-before-report): backup copies record/ and publishes it with no fsync \
            of any copied file or directory"]
async fn backup_syncs_what_it_copied_before_it_reports() {
    let dir = tempfile::tempdir().expect("tempdir");
    let data = dir.path().join("data");
    let backup = dir.path().join("snap");
    let (_, first, _) = golden_chain().await;
    push_all(&data, vec![first]).await;

    let (out, trace) = traced(
        &data,
        &["backup"],
        &[backup.to_str().expect("utf8")],
        EVENTS,
    );
    assert!(
        out.status.success(),
        "backup: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let report = report_line(&trace, "backed up").expect("the report is written to stdout");
    let publish = rename_line(&trace, "/snap\"").expect("the backup is published by a rename");
    let synced = syncs(&trace);

    let missing: Vec<String> = copied_files(&data.join("record"), &backup.join("record"))
        .into_iter()
        .filter(|rel| {
            let tail = format!("snap.partial/record/{rel}");
            !synced
                .iter()
                .any(|(i, p)| p.ends_with(&tail) && *i < publish)
        })
        .collect();
    assert!(
        missing.is_empty(),
        "copied files never synced before publishing: {missing:?}\n{}",
        digest(&trace)
    );

    let partial_record = format!("{}/snap.partial/record", canonical(dir.path()));
    assert!(
        synced
            .iter()
            .any(|(i, p)| *p == partial_record && *i < publish),
        "the copied record/ directory was not synced before publishing\n{}",
        digest(&trace)
    );
    let parent = canonical(dir.path());
    assert!(
        synced
            .iter()
            .any(|(i, p)| *p == parent && *i > publish && *i < report),
        "the directory holding the backup was not synced between publishing and the report\n{}",
        digest(&trace)
    );
}

/// Claim: `restore` fsyncs each file it copied into `record/` and the data
/// directory holding the renamed `record/`, before it prints its report;
/// the directory sync comes after the displaced tree is set aside and
/// before the index is recreated. Red when: the trace holds no such sync.
/// Integration: real binary under strace.
#[tokio::test]
#[ignore = "RED(restore-syncs-before-report): restore copies the backup into record/ with no fsync \
            of any copied file or of the data directory"]
async fn restore_syncs_what_it_copied_before_it_reports() {
    let dir = tempfile::tempdir().expect("tempdir");
    let data = dir.path().join("data");
    let backup = dir.path().join("snap");
    let (_, first, second) = golden_chain().await;
    push_all(&data, vec![first]).await;
    let out = server(&data, &["backup"], &[backup.to_str().expect("utf8")]);
    assert!(
        out.status.success(),
        "backup: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    push_all(&data, vec![second]).await;

    let (out, trace) = traced(
        &data,
        &["restore"],
        &[backup.to_str().expect("utf8")],
        &format!("{EVENTS},openat,mkdir,mkdirat"),
    );
    assert!(
        out.status.success(),
        "restore: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let report = report_line(&trace, "restored").expect("the report is written to stdout");
    let displaced = rename_line(&trace, "record.pre-restore\"").expect("the record is set aside");
    let synced = syncs(&trace);
    let data_dir = canonical(&data);

    let missing: Vec<String> = copied_files(&backup.join("record"), &data.join("record"))
        .into_iter()
        .filter(|rel| {
            let tail = format!("/data/record/{rel}");
            !synced
                .iter()
                .any(|(i, p)| p.ends_with(&tail) && *i < report)
        })
        .collect();
    assert!(
        missing.is_empty(),
        "copied files never synced before the report: {missing:?}\n{}",
        digest(&trace)
    );

    // The index is recreated by the open that follows the copy.
    let index_open = trace
        .iter()
        .enumerate()
        .skip(displaced)
        .find(|(_, l)| l.contains("/data/index"))
        .map_or(report, |(i, _)| i);
    assert!(
        synced
            .iter()
            .any(|(i, p)| *p == data_dir && *i > displaced && *i < index_open),
        "the data directory was not synced after the record was renamed\n{}",
        digest(&trace)
    );
}
