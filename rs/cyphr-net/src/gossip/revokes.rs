//! Naked revokes and resync proofs a peer serves, each verified by the reader.

use coz::Thumbprint;
use cyphr::PrincipalGenesis;
use cyphr::revoke::Cutoff;
use cyphr::state::TaggedDigest;
use serde_json::Value;

use super::heads::*;
use super::record::*;
use super::verdict::*;
use super::{PinError, PinnedPeer, VerifierStore};
use crate::connector::Connector;
use crate::patch::{PatchFailure, percent_encode_query_value};
use crate::peer::PeerFailure;
use crate::revoke::{RevokeFailure, verify_naked_revoke};

/// Keys asked about per `/revoked` request.
pub(super) const REVOKE_BATCH: usize = 64;

/// Fetch the naked revokes `connector` holds for `tmbs`, as served and
/// unverified: pass each through [`verify_naked_revoke`] (or
/// [`PeerChain::observe_naked_revoke`](crate::PeerChain::observe_naked_revoke))
/// before believing it.
///
/// # Errors
///
/// A [`PatchFailure`] when the peer cannot be reached or does not answer in
/// the envelope shape.
pub async fn fetch_revoked<C: Connector>(
    connector: &C,
    tmbs: &[Thumbprint],
) -> Result<Vec<Value>, PatchFailure> {
    let list = tmbs
        .iter()
        .map(|tmb| {
            TaggedDigest::of_thumbprint(tmb)
                .map(|labelled| labelled.to_string())
                .ok_or_else(|| {
                    PatchFailure::MalformedResponse(format!(
                        "thumbprint {} is no supported hash's width",
                        tmb.to_b64()
                    ))
                })
        })
        .collect::<Result<Vec<_>, _>>()?
        .join(",");
    let target = format!("/revoked?tmbs={}", percent_encode_query_value(&list));
    payload_of(connector, &target)
        .await?
        .get("revoked")
        .and_then(Value::as_array)
        .cloned()
        .ok_or_else(|| PatchFailure::MalformedResponse("revoked is not an array".into()))
}

/// The resync proofs `connector` serves for the principal `principal_id`
/// (SPEC 15.8 item 2): each `{pay, sig}` as the peer holds it, unverified,
/// at most [`MAX_RESYNCS`] of them. A reader checks each against the
/// branch it holds ([`Record::asserted`], or the storage engine's
/// `submit_resync`): the peer is a mirror of the proof, not its authority.
///
/// # Errors
///
/// A [`PatchFailure`] when the proofs cannot be fetched or the answer is
/// not the envelope shape.
pub async fn fetch_resyncs<C: Connector>(
    connector: &C,
    principal_id: &PrincipalGenesis,
) -> Result<Vec<Value>, PatchFailure> {
    let target = format!(
        "/resync?pg={}",
        crate::patch::percent_encode_query_value(&principal_id.to_string())
    );
    let mut found = payload_of(connector, &target)
        .await?
        .get("resyncs")
        .and_then(Value::as_array)
        .cloned()
        .ok_or_else(|| PatchFailure::MalformedResponse("resyncs is not an array".into()))?;
    found.truncate(MAX_RESYNCS);
    Ok(found)
}

pub(super) async fn pull_revokes<C: Connector, S: VerifierStore>(
    record: &mut Record,
    peer: &PinnedPeer<'_, C>,
    pins: &S,
    peer_keys: &[Thumbprint],
    outcome: &mut PeerOutcome,
    revoked: &mut Vec<RevokedKey>,
) {
    let mut asked = if record.held.is_some() {
        record.unrevoked_keys()
    } else {
        Vec::new()
    };
    let record_keys = asked.clone();
    // A revoke of a key of a pinned peer's own principal stops it on the
    // gossip path too; one already noted is not asked again.
    for key in peer_keys
        .iter()
        .filter(|k| !asked.contains(k))
        .cloned()
        .collect::<Vec<_>>()
    {
        match pins.cutoff(&key).await {
            Ok(None) => asked.push(key),
            Ok(Some(_)) => {},
            Err(fault) => {
                outcome.standing = PeerStanding::Failed(PeerFailure::Pin(fault));
                return;
            },
        }
    }
    if asked.is_empty() {
        return;
    }
    let found = match verified_revokes(peer.connector, &peer.peer.url, &asked).await {
        Ok((found, rejected)) => {
            outcome.rejected_revokes.extend(rejected);
            found
        },
        Err(failure) => {
            outcome.revoke_fetch = Some(failure);
            return;
        },
    };
    for revoke in found {
        // Every Coz-valid revoke is accepted; the first of a key sets its
        // cutoff at our own receipt time, and later ones change nothing.
        let received = Cutoff((record.clock)());
        if let Err(fault) = note_revoke(pins, &revoke, received).await {
            outcome.standing = PeerStanding::Failed(PeerFailure::Pin(fault));
            return;
        }
        if record_keys.contains(&revoke.tmb)
            && let std::collections::btree_map::Entry::Vacant(slot) =
                record.dead.entry(revoke.tmb.to_b64())
        {
            slot.insert((record.clock)());
            revoked.push(revoke);
        }
    }
}

/// The naked revokes `connector` (named `peer`) serves for `keys`, each
/// verified (SPEC 6.4), and why each other one was refused. Only revokes
/// of keys asked about are kept: a peer cannot grow a holder's memory with
/// revokes of strangers. The pull step and a witness's sync both ask
/// through this.
///
/// # Errors
///
/// A [`PatchFailure`] when the revokes cannot be fetched.
pub async fn verified_revokes<C: Connector>(
    connector: &C,
    peer: &str,
    keys: &[Thumbprint],
) -> Result<(Vec<RevokedKey>, Vec<RevokeFailure>), PatchFailure> {
    let mut found: Vec<RevokedKey> = Vec::new();
    let mut rejected = Vec::new();
    for batch in keys.chunks(REVOKE_BATCH) {
        let served = fetch_revoked(connector, batch).await?;
        verify_served(&served, batch, peer, &mut found, &mut rejected);
    }
    Ok((found, rejected))
}

/// Keep the revokes of `served` that verify (SPEC 6.4) and name a key of
/// `asked`, one per key, the first served; a peer that repeats a key's
/// revoke adds nothing.
pub(super) fn verify_served(
    served: &[Value],
    asked: &[Thumbprint],
    peer: &str,
    found: &mut Vec<RevokedKey>,
    rejected: &mut Vec<RevokeFailure>,
) {
    for envelope in served {
        match verify_naked_revoke(envelope) {
            Ok(revoke)
                if asked.contains(&revoke.tmb) && !found.iter().any(|f| f.tmb == revoke.tmb) =>
            {
                found.push(RevokedKey {
                    tmb: revoke.tmb,
                    rvk: revoke.rvk,
                    peer: peer.to_owned(),
                    envelope: envelope.clone(),
                });
            },
            Ok(_) => {},
            Err(failure) => rejected.push(failure),
        }
    }
}

/// Hand the store a verified revoke as it was received, to note the death.
pub(super) async fn note_revoke(
    pins: &impl VerifierStore,
    revoke: &RevokedKey,
    cutoff: Cutoff,
) -> Result<(), PinError> {
    let envelope = serde_json::to_vec(&revoke.envelope)
        .map_err(|e| PinError::Store(format!("the revoke is not serializable: {e}")))?;
    pins.note_death(&revoke.tmb, cutoff, &envelope).await
}
