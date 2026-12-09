//! # Canonical forms of a bundle
//!
//! What a bundle's bytes derive, as a function of the record alone (I1):
//! the genesis it discloses, the storage key its first commit takes, and
//! the blobs and index entries of its cozies.

use cyphr::PrincipalGenesis;
use cyphr::replay::CommitBundle;
use cyphr::state::{StateDigest, TaggedDigest};

use super::error::EngineError;
use super::genesis_principal_id;
use super::read::replay_first;
use crate::blob::Blake3Hash;
use crate::index::IndexableCoz;

/// The genesis a principal's first commit discloses, in wire order: every
/// key a `key/create` transaction before the `principal/create` introduces
/// (the bundle's `keys` entry its `id` names), the genesis key first (SPEC
/// 5.1 steps 1-2, 5.3, 7.7 Example 1); with one such key it is that key's
/// genesis. `None` when the bundle carries no `principal/create`, or no
/// `key/create` before it: such a bundle is no genesis commit, so its
/// principal cannot be read from it. A key the genesis creates beyond its
/// first gives the same state whether it is read as a genesis key or as one
/// added in the genesis commit.
pub(super) fn disclosed_genesis(
    bundle: &CommitBundle,
) -> Option<Result<crate::Genesis, EngineError>> {
    let keys = match bundle.genesis()?.keys {
        Ok(keys) => keys,
        Err(_) => {
            return Some(Err(EngineError::MalformedBlob(
                "a genesis key/create discloses no key".into(),
            )));
        },
    };
    match keys.as_slice() {
        [] => None,
        [only] => Some(Ok(crate::Genesis::Implicit((*only).clone()))),
        _ => Some(Ok(crate::Genesis::Disclosed(
            keys.into_iter().cloned().collect(),
        ))),
    }
}

/// The refusal of a first bundle that discloses no genesis.
pub(super) fn no_disclosed_genesis() -> EngineError {
    EngineError::MalformedBlob(
        "the first commit is no genesis commit: no key/create before a principal/create discloses \
         its keys (SPEC 5.1)"
            .into(),
    )
}

/// The storage key a principal's first bundle derives, a
/// function of the record alone (I1). A genesis commit (SPEC 5.1) keys it
/// by its PG, in the spelling of [`genesis_principal_id`] (the first active
/// algorithm); the PG is the state at `principal/create`, so a nonce in the
/// genesis commit already makes it unique (5.1: "a nonce embedding for a
/// unique PG"). A bundle of data actions alone forms no commit: a Level 1/2
/// principal is keyed by its genesis PR. `None` when the bundle does not
/// replay.
pub(super) async fn record_key(
    genesis: &crate::Genesis,
    bundle: &CommitBundle,
) -> Option<PrincipalGenesis> {
    record_ids(genesis, bundle).await.map(|(_, key)| key)
}

/// The genesis a first bundle derives (every hash variant of it) and the
/// storage key taken from it, [`record_key`]. `None` when the bundle does not
/// replay.
pub(super) async fn record_ids(
    genesis: &crate::Genesis,
    bundle: &CommitBundle,
) -> Option<(PrincipalGenesis, PrincipalGenesis)> {
    let principal = replay_first(genesis, bundle).await?;
    let Some(pg) = principal.pg() else {
        let id = (principal.commits().next().is_none())
            .then(|| genesis_principal_id(genesis).ok())
            .flatten()?;
        return Some((id.clone(), id));
    };
    let alg = principal.active_algs().first().copied()?;
    let digest = pg.as_multihash().get(alg)?;
    let key = PrincipalGenesis::from_digest(alg, digest.to_vec()).ok()?;
    Some((pg.clone(), key))
}

/// Whether `bundle` carries a `principal/create`: a genesis commit (SPEC
/// 5.1).
pub(super) fn is_genesis_bundle(bundle: &CommitBundle) -> bool {
    bundle.txs().iter().flatten().any(|coz| {
        cyphr::parsed_coz::typ::has_suffix(
            &coz.header().typ,
            cyphr::parsed_coz::typ::PRINCIPAL_CREATE,
        )
    })
}

/// A coz's czd in its own hash family: the digest its signer computed, and
/// so the one a stranger names it by. Commit cozies and actions share it;
/// converting to the principal's primary family (SPEC 12.1 equivalence is
/// for roots) would file a coz under a digest nobody computed from its bytes.
pub(super) fn native_czd(coz: &cyphr::replay::StoredCoz) -> Result<TaggedDigest, EngineError> {
    TaggedDigest::new(coz.hash_alg(), coz.czd().as_bytes().to_vec())
        .map_err(|e| EngineError::MalformedBlob(format!("a coz's czd is no digest: {e}")))
}

/// The digests an action bundle's actions resolve under, held by
/// `principal_id`: the index entries of [`Indexer`]'s `keep_action`, listed
/// by the same holder rule as a commit's cozies (`blobs` are the actions'
/// blob hashes, in bundle order).
pub(super) fn action_index_entries(
    principal_id: &PrincipalGenesis,
    blobs: &[Blake3Hash],
    bundle: &cyphr::replay::ActionBundle,
) -> Result<Vec<(String, crate::index::EntityRef)>, EngineError> {
    let cozies: Vec<IndexableCoz> = bundle
        .actions()
        .iter()
        .zip(blobs)
        .map(|(coz, blob)| {
            Ok(IndexableCoz {
                blob_hash: *blob,
                czd: native_czd(coz)?,
                typ: coz.header().typ.clone(),
                tmb: coz.header().tmb.clone(),
                alg: coz.signing_alg(),
                now: coz.header().now,
                payload: None,
            })
        })
        .collect::<Result<_, EngineError>>()?;
    Ok(crate::index::action_entries(principal_id, &cozies))
}

/// The wire bytes of a commit's cozies, in bundle order: the blobs the
/// engine stores for it.
pub(super) fn coz_blobs(commit: &CommitBundle) -> Vec<Vec<u8>> {
    coz_blobs_of(commit.cozies())
}

/// The BLAKE3 hashes the engine stores a commit's cozies under, in bundle
/// order.
pub(super) fn blob_hashes_of(commit: &CommitBundle) -> Vec<Blake3Hash> {
    coz_blobs(commit)
        .iter()
        .map(|blob| Blake3Hash::from_bytes(*blake3::hash(blob).as_bytes()))
        .collect()
}

/// The wire bytes of `cozies`, in order.
pub(super) fn coz_blobs_of<'a>(
    cozies: impl IntoIterator<Item = &'a cyphr::replay::StoredCoz>,
) -> Vec<Vec<u8>> {
    cozies
        .into_iter()
        .map(cyphr::replay::StoredCoz::to_wire)
        .collect()
}
