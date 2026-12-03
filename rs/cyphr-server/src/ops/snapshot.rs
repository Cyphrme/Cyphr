//! `backup` and `restore`: a copy of the `record/` tree and its return.
//!
//! **Consistency.** `record/` holds every fjall database the server was
//! told (blobs with the EML keyspaces). Each is opened by
//! this command first, which takes fjall's exclusive lock (no server is
//! running) and replays its journal; the commit counts are taken, and the
//! stores are closed before the copy. The lock cannot be held across the
//! copy, so a server started mid-copy could tear it. The copy is therefore
//! checked: it must open and replay cleanly, and hold exactly the commit
//! counts and the key death records taken before the copy, or the backup
//! is refused and deleted. A naked revoke writes only a blob record (the
//! key death set) and adds no commit, so the death records are compared
//! apart from the counts. The check detects a torn copy, it does not
//! prevent one. The copy is fsynced (files, then directories) before it is
//! published, and the directory holding it after, so a report of a backup
//! is never over bytes a power cut can empty. `index/` is derived
//! (ADR-0002) and is neither copied nor trusted back: a restore drops it
//! and rebuilds from the restored blobs (I1).
//!
//! **Deaths.** A restore returns the store to an older state, but a key
//! this store recorded as revoked stays revoked (the guide: there is no
//! un-revoke). The death records of the displaced store are therefore
//! carried into the restored one, earliest cutoff of a key standing, and
//! the report names each key it carried.
//!
//! **Keys.** The copy is of `record/` only. The server's signing key
//! lives at `signing_key_path`; a backup refuses to run if that file sits
//! inside `record/`, so a backup never copies private key material.

use std::fmt;
use std::path::{Path, PathBuf};

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::PrincipalGenesis;
use cyphr::revoke::Cutoff;
use cyphr_storage::engine::{Record, RecordKind, decode_record};

use super::{
    OpsError, PrincipalWalk, Tally, for_each_death_record, open, sync_path, sync_tree,
};
use crate::config::ServerConfig;

/// Where a displaced `record/` goes on restore.
const DISPLACED: &str = "record.pre-restore";

/// The live counts a restore sets aside to compare the restored store with.
const SPILL: &str = "restore-counts.tmp";

/// The displaced store's key death records, one base64url record per line.
const DEATH_SPILL: &str = "restore-deaths.tmp";

/// A finished backup.
#[derive(Debug)]
pub struct BackupReport {
    pub dest: PathBuf,
    pub principals: usize,
    pub commits: u64,
}

impl fmt::Display for BackupReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "backed up {} principal(s), {} commit(s) to {}",
            self.principals,
            self.commits,
            self.dest.display()
        )
    }
}

/// What a restore took away: per principal, the commits the live store
/// held and the restored one holds.
#[derive(Debug)]
pub struct RestoreReport {
    pub displaced: Option<PathBuf>,
    pub lost: Vec<Lost>,
    /// Thumbprints of the keys whose death record came over from the
    /// displaced store: dead there, not dead in the backup.
    pub carried: Vec<String>,
}

/// A principal whose restored chain is shorter than the one it replaced.
#[derive(Debug, PartialEq, Eq)]
pub struct Lost {
    pub principal: PrincipalGenesis,
    pub had: u64,
    pub restored: u64,
}

impl fmt::Display for RestoreReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.lost.is_empty() {
            if self.carried.is_empty() {
                write!(f, "restored; no commits lost")?;
            } else {
                write!(f, "restored")?;
            }
        } else {
            let commits: u64 = self.lost.iter().map(|l| l.had - l.restored).sum();
            write!(
                f,
                "restored; lost window: {commits} commit(s) across {} principal(s); the \
                 principals re-push to fill it",
                self.lost.len()
            )?;
            for l in &self.lost {
                write!(
                    f,
                    "\nlost {}: had {}, restored {}",
                    l.principal, l.had, l.restored
                )?;
            }
        }
        if !self.carried.is_empty() {
            write!(
                f,
                "\ncarried {} key death row(s) over from the replaced record; these keys stay \
                 revoked",
                self.carried.len()
            )?;
            for tmb in &self.carried {
                write!(f, "\ndeath row carried: {tmb}")?;
            }
        }
        if let Some(d) = &self.displaced {
            write!(f, "\nthe replaced record is kept at {}", d.display())?;
        }
        Ok(())
    }
}

fn refuse_key_in_record(config: &ServerConfig) -> Result<(), OpsError> {
    let Some(key) = &config.signing_key_path else {
        return Ok(());
    };
    let record = config.record_dir();
    // An absent path cannot be canonicalized; an absent key file is not in
    // the tree either.
    if let (Ok(key), Ok(record)) = (key.canonicalize(), record.canonicalize())
        && key.starts_with(&record)
    {
        return Err(OpsError::KeyInRecord { key, record });
    }
    Ok(())
}

/// Copy `record/` of the stopped server at `config.data_dir` to `dest`
/// (which must not exist). The copy appears under `dest` only once whole
/// and verified against the commit counts taken before it.
pub async fn backup(config: &ServerConfig, dest: &Path) -> Result<BackupReport, OpsError> {
    backup_with(config, dest, std::future::ready(())).await
}

/// [`backup`], awaiting `between` after the counts are taken and the store
/// is closed, before the copy: the window in which a server could start.
/// Tests write into it; it is not part of the supported surface.
#[doc(hidden)]
pub async fn backup_with(
    config: &ServerConfig,
    dest: &Path,
    between: impl std::future::Future<Output = ()>,
) -> Result<BackupReport, OpsError> {
    refuse_key_in_record(config)?;
    if dest.exists() {
        return Err(OpsError::Refused(format!(
            "{} already exists",
            dest.display()
        )));
    }
    let counts = {
        let state = open(config)?;
        Tally::of(&state).await?
    };
    between.await;
    let mut partial = dest.as_os_str().to_owned();
    partial.push(".partial");
    let partial = PathBuf::from(partial);
    discard_partial(&partial);
    let verified = match verify_copy(config, &partial, &counts).await {
        Ok(()) => sync_tree(&partial),
        Err(e) => Err(e),
    };
    if let Err(e) = verified {
        discard_partial(&partial);
        return Err(e);
    }
    std::fs::rename(&partial, dest).map_err(OpsError::io("publishing the backup at", dest))?;
    sync_path(match dest.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    })?;
    Ok(BackupReport {
        dest: dest.to_owned(),
        principals: counts.principals,
        commits: counts.commits,
    })
}

/// Remove a partial backup. A failure is warned about, not returned: the
/// caller is already refusing or about to retry, and a leftover `.partial`
/// directory is what makes the next attempt's removal visible to the
/// operator.
fn discard_partial(partial: &Path) {
    if let Err(e) = std::fs::remove_dir_all(partial)
        && e.kind() != std::io::ErrorKind::NotFound
    {
        tracing::warn!(path = %partial.display(), error = %e, "could not remove a partial backup");
    }
}

/// Copy `record/` into `partial` and require the copy to open, replay and
/// hold exactly `expected` (commit counts and death records).
async fn verify_copy(
    config: &ServerConfig,
    partial: &Path,
    expected: &Tally,
) -> Result<(), OpsError> {
    copy_tree(&config.record_dir(), &partial.join("record"))?;
    let mut probe = config.clone();
    probe.data_dir = partial.to_owned();
    let held = {
        let state = open(&probe)?;
        Tally::of(&state).await?
    };
    // Opening built a derived index inside the backup; it is not part of it.
    let _ = std::fs::remove_dir_all(probe.index_dir());
    if &held != expected {
        return Err(OpsError::Refused(
            "the store changed while it was copied (a server started on it?); the backup was \
             discarded"
                .into(),
        ));
    }
    Ok(())
}

/// Replace `record/` of the stopped server at `config.data_dir` with the
/// backup at `from`, keeping the replaced tree beside it, and report the
/// window the restored store lost relative to the replaced one.
pub async fn restore(config: &ServerConfig, from: &Path) -> Result<RestoreReport, OpsError> {
    refuse_key_in_record(config)?;
    let source = from.join("record");
    if !source.join("blobs").is_dir() {
        return Err(OpsError::Refused(format!(
            "{} is not a backup: no record/blobs",
            from.display()
        )));
    }
    let record = config.record_dir();
    let displaced = config.data_dir.join(DISPLACED);
    let (before, kept): (Option<(Spill, Spill)>, Option<PathBuf>) = if record.exists() {
        if displaced.exists() {
            return Err(OpsError::Refused(format!(
                "{} exists from an earlier restore; remove it first",
                displaced.display()
            )));
        }
        // The live counts are spilled to a file in id order, so the walk of
        // the restored store below can be compared against them with one
        // entry of each in memory.
        let spill = Spill::new(config.data_dir.join(SPILL));
        let deaths = Spill::new(config.data_dir.join(DEATH_SPILL));
        {
            let state = open(config)?;
            spill.write(&state).await?;
            deaths.write_deaths(&state).await?;
        }
        std::fs::rename(&record, &displaced).map_err(OpsError::io("setting aside", &record))?;
        (Some((spill, deaths)), Some(displaced.clone()))
    } else {
        (None, None)
    };

    // A failed rollback is part of the error: the operator must know where
    // the displaced record is.
    let put_back = |why: OpsError| {
        let mut failed = Vec::new();
        if let Err(e) = std::fs::remove_dir_all(&record)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            failed.push(format!("removing the partial {}: {e}", record.display()));
        }
        if kept.is_some()
            && let Err(e) = std::fs::rename(&displaced, &record)
        {
            failed.push(format!("moving {} back: {e}", displaced.display()));
        }
        if failed.is_empty() {
            why
        } else {
            OpsError::Refused(format!(
                "{why}; the rollback also failed ({}); the replaced record is at {}",
                failed.join("; "),
                displaced.display()
            ))
        }
    };
    if let Err(e) = copy_tree(&source, &record)
        .and_then(|()| sync_tree(&record))
        // The data directory holds the entries of the new `record/` and of
        // the displaced one.
        .and_then(|()| sync_path(&config.data_dir))
    {
        return Err(put_back(e));
    }
    // The index belongs to the replaced record; it is derived, so drop it
    // and let the restored blobs rebuild it.
    let index = config.index_dir();
    if index.exists()
        && let Err(e) = std::fs::remove_dir_all(&index)
    {
        return Err(put_back(OpsError::io("dropping the stale index", &index)(
            e,
        )));
    }
    let (lost, carried) = match &before {
        None => (Vec::new(), Vec::new()),
        Some((spill, deaths)) => async {
            let state = open(config)?;
            let carried = deaths.carry_deaths(&state).await?;
            Ok((spill.lost_against(&state).await?, carried))
        }
        .await
        .map_err(put_back)?,
    };
    Ok(RestoreReport {
        displaced: kept,
        lost,
        carried,
    })
}

/// The live store's counts, written one `<id> <count>` line per principal in
/// id order to a file beside the data directory, and removed when this drops.
struct Spill(PathBuf);

impl Spill {
    fn new(path: PathBuf) -> Self {
        Self(path)
    }

    async fn write(&self, state: &crate::AppState) -> Result<(), OpsError> {
        use std::io::Write;
        let file = std::fs::File::create(&self.0).map_err(OpsError::io("creating", &self.0))?;
        let mut out = std::io::BufWriter::new(file);
        let mut walk = PrincipalWalk::start(state).await?;
        while let Some((id, count)) = walk.next().await? {
            writeln!(out, "{id} {count}").map_err(OpsError::io("writing", &self.0))?;
        }
        out.flush().map_err(OpsError::io("writing", &self.0))
    }

    /// Write every key death record of `state`, one base64url line each.
    async fn write_deaths(&self, state: &crate::AppState) -> Result<(), OpsError> {
        use std::io::Write;
        let file = std::fs::File::create(&self.0).map_err(OpsError::io("creating", &self.0))?;
        let mut out = std::io::BufWriter::new(file);
        for_each_death_record(state, |_, blob| {
            writeln!(out, "{}", Base64UrlUnpadded::encode_string(blob))
                .map_err(OpsError::io("writing", &self.0))
        })
        .await?;
        out.flush().map_err(OpsError::io("writing", &self.0))
    }

    /// Record each death of this spill in `state` (the earliest cutoff of a
    /// key stands, so the result is the union of both death sets) and return
    /// the thumbprints of the keys it changed.
    async fn carry_deaths(&self, state: &crate::AppState) -> Result<Vec<String>, OpsError> {
        use std::io::BufRead;
        let bad = |why: String| OpsError::Refused(format!("{}: {why}", self.0.display()));
        let file = std::fs::File::open(&self.0).map_err(OpsError::io("reading", &self.0))?;
        let mut carried = Vec::new();
        for line in std::io::BufReader::new(file).lines() {
            let line = line.map_err(OpsError::io("reading", &self.0))?;
            let blob = Base64UrlUnpadded::decode_vec(&line).map_err(|e| bad(e.to_string()))?;
            let Record::Revoke(row) = decode_record(RecordKind::Revoke, &blob)
                .map_err(|e| bad(format!("a death record: {e}")))?
            else {
                return Err(bad("a line that is not a death record".into()));
            };
            let revoke = cyphr::revoke::verify_naked_revoke(&row.evidence)
                .map_err(|e| bad(format!("a death record: {e}")))?;
            let held = state
                .engine
                .cutoff_of(&revoke.tmb)
                .await
                .map_err(OpsError::store("reading the death set"))?;
            let envelope = serde_json::to_vec(&row.evidence)
                .map_err(|e| bad(format!("a death record: {e}")))?;
            state
                .engine
                .note_revoke(&revoke.tmb, &envelope, Cutoff(row.wrt))
                .await
                .map_err(OpsError::store("carrying a key death row"))?;
            if held.is_none_or(|h| Cutoff(row.wrt) < h) {
                carried.push(revoke.tmb.to_b64());
            }
        }
        Ok(carried)
    }

    /// The principals of this spill whose count in `state` is lower, by one
    /// pass over both in id order.
    async fn lost_against(&self, state: &crate::AppState) -> Result<Vec<Lost>, OpsError> {
        use std::io::BufRead;
        let bad = |why: String| OpsError::Refused(format!("{}: {why}", self.0.display()));
        let file = std::fs::File::open(&self.0).map_err(OpsError::io("reading", &self.0))?;
        let mut walk = PrincipalWalk::start(state).await?;
        let mut held = walk.next().await?;
        let mut lost = Vec::new();
        for line in std::io::BufReader::new(file).lines() {
            let line = line.map_err(OpsError::io("reading", &self.0))?;
            let (id, had) = line
                .split_once(' ')
                .ok_or_else(|| bad("a line without a count".into()))?;
            let principal: PrincipalGenesis = id.parse().map_err(|e| bad(format!("{e}")))?;
            let had: u64 = had.parse().map_err(|e| bad(format!("{e}")))?;
            // The restored store lists principals in the same order; those
            // before this one are new to it.
            while held
                .as_ref()
                .is_some_and(|(id, _)| id.to_string() < principal.to_string())
            {
                held = walk.next().await?;
            }
            let restored = match &held {
                Some((id, count)) if *id == principal => *count,
                _ => 0,
            };
            if restored < had {
                lost.push(Lost {
                    principal,
                    had,
                    restored,
                });
            }
        }
        Ok(lost)
    }
}

impl Drop for Spill {
    fn drop(&mut self) {
        // A leftover file holds counts only and the next restore truncates it.
        if let Err(e) = std::fs::remove_file(&self.0)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(path = %self.0.display(), error = %e, "could not remove a restore spill");
        }
    }
}

fn copy_tree(from: &Path, to: &Path) -> Result<(), OpsError> {
    std::fs::create_dir_all(to).map_err(OpsError::io("creating", to))?;
    for entry in std::fs::read_dir(from).map_err(OpsError::io("reading", from))? {
        let entry = entry.map_err(OpsError::io("reading", from))?;
        let target = to.join(entry.file_name());
        let kind = entry
            .file_type()
            .map_err(OpsError::io("inspecting", &entry.path()))?;
        if kind.is_dir() {
            copy_tree(&entry.path(), &target)?;
        } else if kind.is_file() {
            std::fs::copy(entry.path(), &target).map_err(OpsError::io("copying", &entry.path()))?;
        }
        // Other kinds (a symlink) have no place in a fjall tree.
    }
    Ok(())
}
