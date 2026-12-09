//! Bundle exchange: carrying verified history between clients with no peer.
//!
//! A [`ExchangeBundle`] is a file's worth of what a peer would serve about one
//! principal: its chain or chains (a chain per branch the exporter holds),
//! and the naked revokes it holds. [`import_bundle`](crate::import_bundle)
//! compares each chain with the verifier's record as a peer's whole chain
//! is, so nothing in a bundle is believed except by the replay and
//! signature checks every peer's chain passes.
//!
//! The bundle holds principal-signed objects only (commits, the other
//! branch, naked revokes), never a statement of the exporter's: the
//! exporter is a mirror, as any peer is, and a file is no peer to pin, so
//! it makes no claim a verdict could rest on.

use cyphr::PrincipalGenesis;
use cyphr::replay::WireBundle;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::gossip::{ForkFinding, Record};
use crate::patch::EntryDefect;

/// Bundle file version this build writes and reads. Version 2 drops the
/// chain position (`after`) from action bundles (SPEC 4.8.1).
pub const BUNDLE_VERSION: u64 = 2;

/// Why a bundle file was refused.
#[derive(Debug, thiserror::Error)]
pub enum BundleError {
    /// The file is not JSON of the bundle shape.
    #[error("not a bundle file: {0}")]
    Malformed(String),
    /// The file states a version this build does not read.
    #[error("bundle version {found} is not the supported {supported}")]
    UnsupportedVersion {
        /// The stated version.
        found: u64,
        /// The one version this build reads.
        supported: u64,
    },
}

/// One bundle of data actions (SPEC 4.8.1): not chained, so it holds no
/// place among the commits.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BundleActions {
    /// The signed actions, each the SPEC 4.6.2 coz object.
    #[serde(with = "cyphr::replay::coz_list")]
    pub blobs: Vec<Vec<u8>>,
}

impl BundleActions {
    /// The blobs decoded, as a patch's action bundle carries them.
    pub(crate) fn decoded(&self) -> Result<Vec<Vec<u8>>, EntryDefect> {
        if self.blobs.is_empty() {
            return Err(EntryDefect::EmptyBlobs);
        }
        Ok(self.blobs.clone())
    }
}

/// One chain from genesis: a branch of the principal.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct BundleChain {
    /// The commits, oldest first.
    pub commits: Vec<WireBundle>,
    /// The action-only bundles.
    #[serde(default)]
    pub actions: Vec<BundleActions>,
}

/// Everything one client carries to another about one principal.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExchangeBundle {
    /// The file version.
    pub v: u64,
    /// The principal's id as the exporter knew it.
    #[serde(rename = "principal_id")]
    pub pg: PrincipalGenesis,
    /// The chains: the record's own first, then one per fork it holds.
    pub chains: Vec<BundleChain>,
    /// Naked-revoke envelopes (`{pay, sig, keys}`) as received, unverified
    /// on read.
    #[serde(default)]
    pub revoked: Vec<Box<serde_json::value::RawValue>>,
}

impl ExchangeBundle {
    /// The bundle of `record`: its chain, the other branch of each of
    /// `forks`, and `revoked` envelopes.
    #[must_use]
    pub fn export(
        record: &Record,
        forks: &[ForkFinding],
        revoked: Vec<Box<serde_json::value::RawValue>>,
    ) -> Self {
        let mut own = BundleChain::default();
        for bundle in record.bundles_since(0) {
            match bundle {
                cyphr::replay::BundleRef::Commit(commit) => own.commits.push(commit.to_wire()),
                cyphr::replay::BundleRef::Actions(actions) => own.actions.push(BundleActions {
                    blobs: actions.to_wire().actions,
                }),
            }
        }
        let mut chains = vec![own.clone()];
        for fork in forks {
            // The other branch is the shared prefix plus the rival. Actions
            // belong to no branch, so it carries them all.
            let mut chain = BundleChain {
                commits: own.commits.iter().take(fork.height).cloned().collect(),
                actions: own.actions.clone(),
            };
            chain.commits.push(fork.rival.decoded().to_wire());
            chains.push(chain);
        }
        Self {
            v: BUNDLE_VERSION,
            pg: record.pg().clone(),
            chains,
            revoked,
        }
    }

    /// Read a bundle file.
    ///
    /// # Errors
    ///
    /// [`BundleError::UnsupportedVersion`] for a version this build does
    /// not read (checked before anything else is interpreted);
    /// [`BundleError::Malformed`] otherwise.
    pub fn parse(bytes: &[u8]) -> Result<Self, BundleError> {
        let value: Value =
            serde_json::from_slice(bytes).map_err(|e| BundleError::Malformed(e.to_string()))?;
        let found = value
            .get("v")
            .and_then(Value::as_u64)
            .ok_or_else(|| BundleError::Malformed("v missing or not an integer".into()))?;
        if found != BUNDLE_VERSION {
            return Err(BundleError::UnsupportedVersion {
                found,
                supported: BUNDLE_VERSION,
            });
        }
        serde_json::from_slice(bytes).map_err(|e| BundleError::Malformed(e.to_string()))
    }
}
