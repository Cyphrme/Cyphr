//! Offline operator commands over a stopped server's data directory:
//! `backup`, `restore` ([`snapshot`]), `export`, `verify-all`
//! ([`chains`]), `unpin` ([`pins`]) and `init` ([`init`]).
//!
//! Peers are mirrors of principal-signed objects: a restored
//! peer holds an older prefix of every chain it lost and catches up by
//! re-push, and no signed statement of the server's names what it held.
//! These commands therefore keep no watermark and refuse nothing on
//! behalf of one.
//!
//! Every command opens the store itself, and fjall's exclusive directory
//! lock refuses the open while a server runs. That lock is the whole
//! "the server is stopped" check.

pub mod chains;
pub mod init;
pub mod pins;
pub mod snapshot;

use std::path::PathBuf;

use cyphr::PrincipalGenesis;
use cyphr_storage::blob::{Blake3Hash, BlobStore};
use cyphr_storage::engine::RecordKind;
use cyphr_storage::index::Indexer;

use crate::AppState;
use crate::config::ServerConfig;

/// Why an operator command could not complete.
#[derive(Debug, thiserror::Error)]
pub enum OpsError {
    /// A filesystem operation failed.
    #[error("{what} {}: {source}", path.display())]
    Io {
        what: &'static str,
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    /// The signing key file sits inside the tree a backup copies.
    #[error(
        "the signing key {} is inside {}, which the backup would copy; keep the key outside the \
         data directory's record/ tree (key storage is a separate decision)",
        key.display(), record.display()
    )]
    KeyInRecord { key: PathBuf, record: PathBuf },
    /// The command's precondition does not hold.
    #[error("{0}")]
    Refused(String),
    /// The store could not be opened (a running server holds its lock) or read.
    #[error("{what}: {source}")]
    Store {
        what: &'static str,
        source: Box<dyn std::error::Error>,
    },
}

impl OpsError {
    pub(crate) fn io(
        what: &'static str,
        path: &std::path::Path,
    ) -> impl FnOnce(std::io::Error) -> Self {
        let path = path.to_owned();
        move |source| Self::Io { what, path, source }
    }

    pub(crate) fn store<E: std::error::Error + 'static>(
        what: &'static str,
    ) -> impl FnOnce(E) -> Self {
        move |e| Self::Store {
            what,
            source: Box::new(e),
        }
    }
}

/// Refuse a data directory that holds no store, before anything is opened
/// or created. Opening a store creates it, so a mistyped `--data-dir` would
/// otherwise yield a fresh empty store and a command reporting success over
/// it. `serve` (a fresh store is its genesis case, D3) and `restore` (it
/// puts the store there) are the only commands that create one, and neither
/// calls this.
pub fn require_store(config: &ServerConfig) -> Result<(), OpsError> {
    if config.record_dir().is_dir() {
        return Ok(());
    }
    Err(OpsError::Refused(format!(
        "{} holds no store (no record/ directory); check --data-dir",
        config.data_dir.display()
    )))
}

/// Open the existing store of `config` for an offline command. The signing
/// key is never loaded: no operator command needs it, and not reading it
/// keeps private key material out of these commands entirely.
pub(crate) fn open(config: &ServerConfig) -> Result<AppState, OpsError> {
    require_store(config)?;
    let mut config = config.clone();
    config.signing_key_path = None;
    AppState::new(config).map_err(|e| OpsError::Store {
        what: "opening the data directory (is a server still running on it?)",
        source: e,
    })
}

/// Principals read per page of the index. Every walk over the stored
/// principals pages, so none holds the whole set at once.
pub(crate) const PRINCIPAL_PAGE: usize = 256;

/// The stored principals and their commit counts, read in id order a page at
/// a time after healing the index from the durable manifests (the index is a
/// cache, I1). It holds one page, however many principals are stored.
pub(crate) struct PrincipalWalk<'a> {
    state: &'a AppState,
    after: Option<PrincipalGenesis>,
    page: std::vec::IntoIter<cyphr_storage::index::PrincipalSummary>,
    done: bool,
}

impl<'a> PrincipalWalk<'a> {
    /// Heal the index and start at the first principal.
    pub(crate) async fn start(state: &'a AppState) -> Result<Self, OpsError> {
        state
            .engine
            .rebuild_index_from_manifests()
            .await
            .map_err(OpsError::store("healing the index"))?;
        Ok(Self {
            state,
            after: None,
            page: Vec::new().into_iter(),
            done: false,
        })
    }

    /// The next principal and its commit count, or `None` at the end.
    pub(crate) async fn next(&mut self) -> Result<Option<(PrincipalGenesis, u64)>, OpsError> {
        loop {
            if let Some(p) = self.page.next() {
                return Ok(Some((p.principal_id, p.commit_count)));
            }
            if self.done {
                return Ok(None);
            }
            let page = self
                .state
                .engine
                .indexer()
                .principals_after(self.after.as_ref(), PRINCIPAL_PAGE)
                .await
                .map_err(OpsError::store("listing principals"))?;
            match page.last() {
                Some(last) => self.after = Some(last.principal_id.clone()),
                None => self.done = true,
            }
            self.page = page.into_iter();
        }
    }
}

/// Call `each` with the hash and bytes of every naked-revoke record in the
/// blob store: the key death set, which no commit carries.
pub(crate) async fn for_each_death_record(
    state: &AppState,
    mut each: impl FnMut(&Blake3Hash, &[u8]) -> Result<(), OpsError>,
) -> Result<(), OpsError> {
    let blobs = state.engine.blob_store();
    let hashes = blobs
        .iter()
        .await
        .map_err(OpsError::store("listing the stored records"))?;
    for hash in hashes {
        let hash = hash.map_err(OpsError::store("listing the stored records"))?;
        let Some(blob) = blobs
            .get(&hash)
            .await
            .map_err(OpsError::store("reading a stored record"))?
        else {
            continue;
        };
        if RecordKind::of(&blob) == Some(RecordKind::Revoke) {
            each(&hash, &blob)?;
        }
    }
    Ok(())
}

/// Make `path` (a file or a directory) durable: a file's bytes, or a
/// directory's entries.
pub(crate) fn sync_path(path: &std::path::Path) -> Result<(), OpsError> {
    std::fs::File::open(path)
        .and_then(|f| f.sync_all())
        .map_err(OpsError::io("syncing", path))
}

/// Make every file and directory under `root`, and `root` itself, durable,
/// so a report that follows holds across a power cut.
pub(crate) fn sync_tree(root: &std::path::Path) -> Result<(), OpsError> {
    for entry in std::fs::read_dir(root).map_err(OpsError::io("reading", root))? {
        let entry = entry.map_err(OpsError::io("reading", root))?;
        let kind = entry
            .file_type()
            .map_err(OpsError::io("inspecting", &entry.path()))?;
        if kind.is_dir() {
            sync_tree(&entry.path())?;
        } else if kind.is_file() {
            sync_path(&entry.path())?;
        }
    }
    sync_path(root)
}

/// What a store holds, as a fixed-size summary: how many principals and
/// commits, how many key death records, and a digest of every principal's
/// id and count in order and of the death records. Two stores with equal
/// tallies hold the same counts and the same death set, with nothing kept
/// per principal.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Tally {
    pub(crate) principals: usize,
    pub(crate) commits: u64,
    deaths: u64,
    digest: [u8; 32],
}

impl Tally {
    /// Walk the store of `state`.
    pub(crate) async fn of(state: &AppState) -> Result<Self, OpsError> {
        let mut walk = PrincipalWalk::start(state).await?;
        let (mut principals, mut commits) = (0usize, 0u64);
        let mut hasher = blake3::Hasher::new();
        while let Some((id, count)) = walk.next().await? {
            principals += 1;
            commits += count;
            hasher.update(id.to_string().as_bytes());
            hasher.update(&[0]);
            hasher.update(&count.to_be_bytes());
        }
        // A naked revoke adds no commit, so the counts above cannot see it.
        let mut deaths = 0u64;
        for_each_death_record(state, |hash, _| {
            deaths += 1;
            hasher.update(hash.as_bytes());
            Ok(())
        })
        .await?;
        Ok(Self {
            principals,
            commits,
            deaths,
            digest: *hasher.finalize().as_bytes(),
        })
    }
}
