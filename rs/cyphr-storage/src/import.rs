//! Import utilities for loading Principals from stored commit bundles.
//!
//! This module reconstructs a `Principal` by replaying bundle lines from
//! genesis: one commit per line (SPEC §4.2.1, §7.3.1), or the data actions
//! recorded between two commits (an action-only line, SPEC 4.8.1).

use cyphr::{Key, Principal};

use crate::CommitEntry;

// ============================================================================
// Types
// ============================================================================

/// How the principal was created (genesis mode).
///
/// Per SPEC §5, principals can be created implicitly (single key, no coz)
/// or explicitly (multiple keys with genesis cozies).
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum Genesis {
    /// Implicit genesis: single key, no coz required.
    ///
    /// Per SPEC §5.1: "Identity emerges from first key possession"
    /// - `PR = AR = KR = tmb` (PG is None at L1/L2)
    Implicit(Key),

    /// Disclosed genesis: the genesis key first, then the keys its genesis
    /// commit creates, as the blobs disclose them.
    ///
    /// Per SPEC §5.1: the genesis key adds itself and every further key by
    /// `key/create`, and `principal/create` establishes PG. The principal
    /// is constructed from the genesis key alone; replaying the genesis
    /// commit adds the rest.
    Disclosed(Vec<Key>),
}

impl Genesis {
    /// The genesis key, the one a principal is constructed from; `None`
    /// for a disclosed genesis listing no key.
    #[must_use]
    pub fn key(&self) -> Option<&Key> {
        match self {
            Genesis::Implicit(key) => Some(key),
            Genesis::Disclosed(keys) => keys.first(),
        }
    }
}

/// Where in a stored history a coz sits: the line (commit) and the coz's
/// position in that line's bundle order (actions, then transactions). Two
/// numbers, not one: a line may carry 1024 cozies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CozPosition {
    /// The line's position in the history.
    pub commit: usize,
    /// The coz's position in the line's bundle order.
    pub coz: usize,
}

impl std::fmt::Display for CozPosition {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "commit {}, coz {}", self.commit, self.coz)
    }
}

/// Errors that can occur during import.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum LoadError {
    /// No keys provided for genesis.
    #[error("genesis requires at least one key")]
    NoGenesisKeys,

    /// Signature verification failed.
    #[error("invalid signature at {at}: {message}")]
    InvalidSignature { at: CozPosition, message: String },

    /// Unknown signer key.
    #[error("unknown signer at {at}: {tmb}")]
    UnknownSigner { at: CozPosition, tmb: String },

    /// Protocol error from cyphr.
    #[error("protocol error: {0}")]
    Protocol(#[from] cyphr::Error),

    /// A coz that is no coz a stored line can hold: not JSON, no `pay`, a
    /// pay missing `tmb`, `now` or `typ`, no or an undecodable `sig`, or a
    /// coz in the wrong part of the line. The same defect `submit_commit`
    /// refuses as
    /// [`EngineError::MalformedBlob`](crate::engine::EngineError::MalformedBlob),
    /// so one defect has one kind on both paths.
    ///
    /// `commit` is the line's position; `coz` is the coz's position in the
    /// line's bundle order (actions, then transactions), or `None` when the
    /// defect is in the line's `keys`, as in `submit_commit`'s wording.
    #[error("{}: {message}", match coz {
        Some(coz) => format!("commit {commit}, coz {coz} is malformed"),
        None => format!("commit {commit}: keys are malformed"),
    })]
    MalformedBlob {
        commit: usize,
        coz: Option<usize>,
        message: String,
    },
}

// ============================================================================
// Import Functions
// ============================================================================

/// Load a principal by replaying bundle lines from genesis, as
/// [`export_commits`](crate::export_commits) writes them: commit lines and
/// action-only lines, in recorded order.
///
/// # Arguments
///
/// * `genesis` - How the principal was created (implicit or explicit)
/// * `commits` - Commit bundles to replay
///
/// # Errors
///
/// Returns `LoadError` if:
/// - Signature verification fails
/// - Unknown signer key
///
/// # Example
///
/// ```ignore
/// // Ignored: requires file_store context not available in doc-test
/// let genesis = Genesis::Implicit(my_key);
/// let commits = file_store.get_commits(&pr)?;
/// let principal = load_principal_from_commits(genesis, &commits).await?;
/// ```
pub async fn load_principal_from_commits(
    genesis: Genesis,
    commits: &[CommitEntry],
) -> Result<Principal, LoadError> {
    let key = genesis.key().ok_or(LoadError::NoGenesisKeys)?;
    let mut principal = Principal::implicit(key.clone()).await?;

    // Replay commits
    replay_commits(&mut principal, commits).await?;

    Ok(principal)
}

pub(crate) async fn replay_commits<S: cyphr::eml::Storage>(
    principal: &mut Principal<S>,
    commits: &[CommitEntry],
) -> Result<(), LoadError> {
    for (commit_idx, commit) in commits.iter().enumerate() {
        replay_commit(principal, commit, commit_idx).await?;
    }
    Ok(())
}

/// Replay one bundle line, the `commit_idx`-th of its history (which only
/// numbers the cozies an error names).
pub(crate) async fn replay_commit<S: cyphr::eml::Storage>(
    principal: &mut Principal<S>,
    commit: &CommitEntry,
    commit_idx: usize,
) -> Result<(), LoadError> {
    let bundle = commit
        .bundle()
        .decode()
        .map_err(|e| wire_error(e.error, commit_idx, e.coz))?;
    cyphr::replay::replay_held(principal, &bundle)
        .await
        .map(|_| ())
        .map_err(|e| {
            let Some(coz) = e.coz else {
                return LoadError::Protocol(e.source);
            };
            let at = CozPosition {
                commit: commit_idx,
                coz,
            };
            match e.source {
                cyphr::Error::InvalidSignature => LoadError::InvalidSignature {
                    at,
                    message: "signature verification failed".into(),
                },
                cyphr::Error::UnknownKey => LoadError::UnknownSigner {
                    at,
                    tmb: cyphr::replay::Decoded::kind(&bundle)
                        .cozies()
                        .into_iter()
                        .nth(coz)
                        .map(|c| c.header().tmb.to_b64())
                        .unwrap_or_default(),
                },
                other => LoadError::Protocol(other),
            }
        })
}

/// A wire refusal as a load error, classified as `submit_commit` classifies
/// it: a core rule the coz breaks (or a key whose `tmb` is not its `pub`'s)
/// is a protocol refusal, anything else a malformed coz.
fn wire_error(e: cyphr::replay::WireError, commit: usize, coz: Option<usize>) -> LoadError {
    use cyphr::replay::WireError;
    match e {
        WireError::Key(p) | WireError::Protocol(p) => LoadError::Protocol(p),
        WireError::Shape(shape) => LoadError::Protocol(shape.into()),
        WireError::EmptyBundle => LoadError::Protocol(cyphr::Error::EmptyCommit),
        other @ (WireError::NotJson
        | WireError::MissingPay
        | WireError::BadSig
        | WireError::Header(_)
        | WireError::KeyFields
        | WireError::Misplaced
        | WireError::EmptyTransaction
        | WireError::Rider
        | WireError::StrayKeys
        | WireError::MissingKey
        | WireError::CzdMismatch
        | WireError::CadMismatch
        | WireError::StrayKey { .. }
        | WireError::DuplicateKeyEntry { .. }) => LoadError::MalformedBlob {
            commit,
            coz,
            message: other.to_string(),
        },
    }
}

// ============================================================================
// Tests
