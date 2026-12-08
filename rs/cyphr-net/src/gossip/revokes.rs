//! Naked revokes and resync proofs a peer serves, each verified by the reader.

use coz::Thumbprint;
use cyphr::PrincipalGenesis;
use cyphr::revoke::{Cutoff, ParsedRevoke, RevokeFailure, parse_naked_revoke};
use cyphr::state::TaggedDigest;

use super::record::*;
use super::verdict::*;
use super::{PinError, PinnedPeer, VerifierStore};
use crate::connector::Connector;
use crate::patch::{PatchFailure, percent_encode_query_value};
use crate::peer::PeerFailure;

/// Keys asked about per `/revoked` request.
pub(super) const REVOKE_BATCH: usize = 64;

/// Fetch the naked revokes `connector` holds for `tmbs`, as served and
/// unverified: pass each through [`parse_naked_revoke`] (or
/// [`PeerChain::observe_naked_revoke`](crate::PeerChain::observe_naked_revoke))
/// before believing it.
///
/// # Errors
///
/// A [`PatchFailure`] when the peer cannot be reached or does not answer in
/// the envelope shape.
pub async fn fetch_revoked<C: Connector>(
    connector: &C,
    tmbs: &[TaggedDigest],
) -> Result<Vec<RawEnvelope>, PatchFailure> {
    let list = tmbs
        .iter()
        .map(TaggedDigest::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let target = format!("/revoked?tmbs={}", percent_encode_query_value(&list));
    served_array(connector, &target, "revoked").await
}

/// A signed object as the peer sent it: the bytes its signature covers.
pub type RawEnvelope = Box<serde_json::value::RawValue>;

/// The array `name` of `target`'s payload, each item as received.
async fn served_array<C: Connector>(
    connector: &C,
    target: &str,
    name: &'static str,
) -> Result<Vec<RawEnvelope>, PatchFailure> {
    let payload = super::heads::raw_payload_of(connector, target).await?;
    let mut members: std::collections::BTreeMap<String, &serde_json::value::RawValue> =
        serde_json::from_str(payload.get())
            .map_err(|e| PatchFailure::MalformedResponse(e.to_string()))?;
    let array = members
        .remove(name)
        .ok_or_else(|| PatchFailure::MalformedResponse(format!("{name} is not an array")))?;
    serde_json::from_str(array.get())
        .map_err(|_| PatchFailure::MalformedResponse(format!("{name} is not an array")))
}

/// The resync proofs `connector` serves for the principal `principal_id`
/// (SPEC 15.8 item 2): each `{pay, sig}` as the peer holds it, unverified,
/// all of them: a proof that decides is never cut by one that does not. A
/// reader judges each against the branch it holds ([`Record::asserted`], or
/// the storage engine's `submit_resync`): the peer is a mirror of the proof,
/// not its authority.
///
/// # Errors
///
/// A [`PatchFailure`] when the proofs cannot be fetched or the answer is
/// not the envelope shape.
pub async fn fetch_resyncs<C: Connector>(
    connector: &C,
    principal_id: &PrincipalGenesis,
) -> Result<Vec<RawEnvelope>, PatchFailure> {
    let target = format!(
        "/resync?pg={}",
        crate::patch::percent_encode_query_value(&principal_id.to_string())
    );
    served_array(connector, &target, "resyncs").await
}

pub(super) async fn pull_revokes<C: Connector, S: VerifierStore>(
    record: &mut Record,
    peer: &PinnedPeer<'_, C>,
    pins: &S,
    peer_keys: &[TaggedDigest],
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
        match pins
            .cutoff(&Thumbprint::from_bytes(key.as_bytes().to_vec()))
            .await
        {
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
        // Every Coz-valid revoke is accepted at our own receipt time; the
        // store keeps the earliest cutoff of a key, so later ones change
        // nothing.
        let received = Cutoff((record.clock)());
        if let Err(fault) = note_revoke(pins, &revoke, received).await {
            outcome.standing = PeerStanding::Failed(PeerFailure::Pin(fault));
            return;
        }
        if record_keys
            .iter()
            .any(|k| k.as_bytes() == revoke.tmb.as_bytes())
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
    keys: &[TaggedDigest],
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
    served: &[RawEnvelope],
    asked: &[TaggedDigest],
    peer: &str,
    found: &mut Vec<RevokedKey>,
    rejected: &mut Vec<RevokeFailure>,
) {
    for envelope in served {
        match parse_naked_revoke(envelope.get().as_bytes()).and_then(ParsedRevoke::verify) {
            Ok(revoke)
                if asked
                    .iter()
                    .any(|a| a.as_bytes() == revoke.tmb().as_bytes())
                    && !found.iter().any(|f| f.tmb == *revoke.tmb()) =>
            {
                found.push(RevokedKey {
                    tmb: revoke.tmb().clone(),
                    rvk: revoke.rvk(),
                    peer: peer.to_owned(),
                    envelope: revoke.evidence().to_vec(),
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
    pins.note_death(&revoke.tmb, cutoff, &revoke.envelope).await
}
