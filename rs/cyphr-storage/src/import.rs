//! Import utilities for loading Principals from stored commit bundles.
//!
//! This module reconstructs a `Principal` by replaying bundle lines from
//! genesis: one commit per line (SPEC §4.2.1, §7.3.1), or the data actions
//! recorded between two commits (an action-only line, SPEC 4.8.1).

use cyphr::{Key, Principal};

use crate::{CommitEntry, KeyEntry};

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

/// Errors that can occur during import.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum LoadError {
    /// No keys provided for genesis.
    #[error("genesis requires at least one key")]
    NoGenesisKeys,

    /// Entry missing required pay.now field.
    #[error("entry missing pay.now field at index {index}")]
    MissingTimestamp { index: usize },

    /// Entry missing required signature.
    #[error("entry missing sig field at index {index}")]
    MissingSig { index: usize },

    /// Signature verification failed.
    #[error("invalid signature at index {index}: {message}")]
    InvalidSignature { index: usize, message: String },

    /// Unknown signer key.
    #[error("unknown signer at index {index}: {tmb}")]
    UnknownSigner { index: usize, tmb: String },

    /// Protocol error from cyphr.
    #[error("protocol error: {0}")]
    Protocol(#[from] cyphr::Error),

    /// A coz that is no coz a stored line can hold: not JSON, no `pay`, a
    /// pay missing `tmb`, `now` or `typ`, or a coz in the wrong part of the
    /// line. The same defect `submit_commit` refuses as
    /// [`EngineError::MalformedBlob`](crate::engine::EngineError::MalformedBlob),
    /// so one defect has one kind on both paths.
    ///
    /// `commit` is the line's position; `coz` is the coz's position in the
    /// line's bundle order (actions, then transactions), or `None` when the
    /// defect is in the line's `keys`, as in `submit_commit`'s wording.
    #[error("{}: {message}", match coz {
        Some(coz) => format!("commit {commit}: blob {coz} is malformed"),
        None => format!("commit {commit}: keys are malformed"),
    })]
    MalformedBlob {
        commit: usize,
        coz: Option<usize>,
        message: String,
    },

    /// JSON parsing error.
    #[error("JSON error at index {index}: {source}")]
    Json {
        index: usize,
        #[source]
        source: serde_json::Error,
    },

    /// Invalid key material (e.g., base64 decode failure).
    #[error("invalid key material: {field}: {message}")]
    InvalidKeyMaterial { field: String, message: String },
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
    let bundle = stored_bundle(commit, commit_idx)?;
    cyphr::replay::replay_held(principal, &bundle)
        .await
        .map(|_| ())
        .map_err(|e| {
            let Some(i) = e.coz else {
                return LoadError::Protocol(e.source);
            };
            let index = commit_idx * 1000 + i;
            match e.source {
                cyphr::Error::InvalidSignature => LoadError::InvalidSignature {
                    index,
                    message: "signature verification failed".into(),
                },
                cyphr::Error::UnknownKey => LoadError::UnknownSigner {
                    index,
                    tmb: bundle
                        .cozies()
                        .nth(i)
                        .map(|c| c.header().tmb.to_b64())
                        .unwrap_or_default(),
                },
                other => LoadError::Protocol(other),
            }
        })?;
    Ok(())
}

/// A stored line's bundle as the core replays it: its actions, its
/// transactions and the keys they introduce.
fn stored_bundle(
    commit: &CommitEntry,
    commit_idx: usize,
) -> Result<cyphr::replay::Bundle, LoadError> {
    use coz::base64ct::{Base64UrlUnpadded, Encoding};
    use cyphr::replay::{Bundle, StoredCoz};

    let mut i = 0;
    let mut coz = |blob: &crate::RawCoz| {
        let index = commit_idx * 1000 + i;
        let position = i;
        i += 1;
        // The members are read in place: the pay's bytes stay as stored,
        // which is what the signature covers.
        #[derive(serde::Deserialize)]
        struct Members<'a> {
            #[serde(borrow)]
            pay: Option<&'a serde_json::value::RawValue>,
            sig: Option<&'a str>,
        }
        let members: Members<'_> =
            serde_json::from_str(blob.get()).map_err(|_| LoadError::MissingTimestamp { index })?;
        let pay = members.pay.ok_or(LoadError::MissingTimestamp { index })?;
        let sig_b64 = members.sig.ok_or(LoadError::MissingSig { index })?;
        let sig =
            Base64UrlUnpadded::decode_vec(sig_b64).map_err(|_| LoadError::InvalidSignature {
                index,
                message: "invalid base64 signature".into(),
            })?;
        StoredCoz::new(pay.get().as_bytes(), sig)
            .map_err(|e| wire_error(e, commit_idx, Some(position)))
    };
    let actions = commit
        .actions
        .iter()
        .map(&mut coz)
        .collect::<Result<_, _>>()?;
    let txs = commit
        .txs
        .iter()
        .map(|tx| tx.iter().map(&mut coz).collect())
        .collect::<Result<_, _>>()?;
    let keys = commit
        .keys
        .iter()
        .map(key_entry_to_key)
        .collect::<Result<_, _>>()?;
    Bundle::new(actions, txs, keys).map_err(|e| wire_error(e.error, commit_idx, e.coz))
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

/// Convert a commit-level KeyEntry to a Principal Key.
pub(crate) fn key_entry_to_key(entry: &KeyEntry) -> Result<Key, LoadError> {
    use cyphr::replay::WireError;
    // The one place stored/wire key material becomes a `Key`: the
    // constructor rejects a tmb that is not the thumbprint of the pub.
    entry.to_key().map_err(|e| match e {
        WireError::Key(p) => LoadError::Protocol(p),
        other => LoadError::InvalidKeyMaterial {
            field: "pub/tmb".into(),
            message: other.to_string(),
        },
    })
}

// ============================================================================
// Tests
