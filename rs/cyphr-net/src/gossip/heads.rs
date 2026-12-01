//! A peer's signed statement of its own heads, and the signed patch: the only claims of the peer's
//! own that a verdict reads, each taken only as the pinned principal signed it.

use cyphr::PrincipalGenesis;
use cyphr::principal::system_clock;
use serde::Deserialize as _;
use serde_json::Value;

use super::record::*;
use super::{Attested, PinnedPeer};
use crate::connector::{BindingPolicy, Connector, Request};
use crate::patch::{
    ENVELOPE_VERSION, PatchEntry, PatchFailure, PatchRequest, PeerKey, Statement, VerifiedPatch,
    fetch_patch_keyed, percent_encode_query_value,
};
use crate::peer::{PeerChain, PeerFailure};
use crate::report::{HeldReport, TipReport};

/// A peer's branch head, as it claims it. A hint, never evidence.
#[derive(Debug, Clone)]
pub(super) struct Head {
    pub(super) tip: String,
    pub(super) sequence: usize,
    pub(super) canonical: bool,
}

/// The view a peer states of one principal: the commit ids it lists as
/// heads. A plain value, so the idle predicate does not care where it
/// came from; the source is the tip or held statement the peer's pinned
/// principal signed (GitHub #211).
#[derive(Debug, Clone)]
pub struct PeerHeads(pub(super) Vec<Head>);

impl PeerHeads {
    /// Whether the peer has nothing to teach the holder: every head it
    /// lists, on its canonical chain or as a retained branch, is a commit
    /// `holds` says the holder has. The one idle predicate, asked by
    /// [`pull`](super::pull::pull) of the record it replayed and by a holder that keeps the
    /// chain itself (a server's gossip gate) of its own store.
    ///
    /// It reads heads only, so it is exactly as blind as the heads: a
    /// peer's data actions that moved no head are invisible to it, as they
    /// are to the pull's own skip (GitHub #211, the spec author's ruling
    /// on data actions is pending).
    #[must_use]
    pub fn idle(&self, holds: impl Fn(&str) -> bool) -> bool {
        Self::idle_of(&self.0, holds)
    }

    pub(super) fn idle_of(heads: &[Head], holds: impl Fn(&str) -> bool) -> bool {
        heads.iter().all(|h| holds(&h.tip))
    }

    /// The commit ids the peer names as heads.
    pub fn tips(&self) -> impl Iterator<Item = &str> {
        self.0.iter().map(|h| h.tip.as_str())
    }
}

/// The heads `peer` states for `principal_id`, as the principal it was
/// pinned as signed them. `None` when the peer does not hold the principal
/// (404): it has nothing to pull from, which is idle.
///
/// # Errors
///
/// A [`PeerFailure`] when the peer cannot be reached, its principal's chain
/// cannot be followed, or its answer is not a statement that principal
/// signed: an unsigned answer is never a value.
pub async fn peer_heads<C: Connector>(
    peer: &PinnedPeer<'_, C>,
    principal_id: &PrincipalGenesis,
) -> Result<Option<Attested<PeerHeads>>, PeerFailure> {
    let authority = peer.peer.authority(peer.connector, system_clock).await?;
    match signed_head(peer.connector, &authority, principal_id).await {
        Ok((head, _)) => Ok(Some(head)),
        Err(PeerFailure::Patch(PatchFailure::NonSuccess(404))) => Ok(None),
        Err(other) => Err(other),
    }
}

/// A peer's answer: its payload, and the statement slot beside it.
pub(super) struct Answer {
    pub(super) payload: Value,
    pub(super) statement: Statement,
}

/// Fetch `target` and split the envelope. The payload is the peer's
/// unsigned word: callers read from it only what they verify themselves
/// (a proof, a revoke, a commit), and take every claim of the peer's own
/// from the statement, through [`signed_head`].
pub(super) async fn fetch_answer<C: Connector>(
    connector: &C,
    target: &str,
) -> Result<Answer, PatchFailure> {
    let body = connector.exchange(&Request::get(target)).await?;
    let body: Value = serde_json::from_slice(&body)
        .map_err(|err| PatchFailure::MalformedResponse(err.to_string()))?;
    let found = body
        .get("v")
        .and_then(Value::as_u64)
        .ok_or_else(|| PatchFailure::MalformedResponse("v missing or not an integer".into()))?;
    if found != ENVELOPE_VERSION {
        return Err(PatchFailure::UnsupportedVersion {
            found,
            supported: ENVELOPE_VERSION,
        });
    }
    let payload = body
        .get("payload")
        .cloned()
        .ok_or_else(|| PatchFailure::MalformedResponse("payload missing".into()))?;
    let statement = body
        .get("statement")
        .and_then(|s| Statement::deserialize(s).ok())
        .unwrap_or(Statement::Unsigned);
    Ok(Answer { payload, statement })
}

/// The payload of `target`, for answers the reader verifies itself.
pub(super) async fn payload_of<C: Connector>(
    connector: &C,
    target: &str,
) -> Result<Value, PatchFailure> {
    fetch_answer(connector, target).await.map(|a| a.payload)
}

/// The peer's `/tip` for `principal_id`, taken only as a statement its
/// pinned principal signed: the heads it states, who signed and when. The
/// answer's own payload is returned beside them for the log root it
/// carries, which the caller checks by proof and never pins.
pub(super) async fn signed_head<C: Connector>(
    connector: &C,
    authority: &PeerChain,
    principal_id: &PrincipalGenesis,
) -> Result<(Attested<PeerHeads>, Value), PeerFailure> {
    let target = format!(
        "/tip?pg={}",
        percent_encode_query_value(&principal_id.to_string())
    );
    let Answer { payload, statement } = fetch_answer(connector, &target).await?;
    let Statement::Signed(coz) = statement else {
        return Err(PeerFailure::Tip(PatchFailure::EnvelopeUnsignedOrMisSigned));
    };
    let by = authority.verify_statement(&coz)?;
    let heads = if let Ok(report) = TipReport::parse(&coz) {
        if report.pg != *principal_id {
            return Err(PeerFailure::Tip(PatchFailure::PrincipalMismatch));
        }
        let sequence = usize::try_from(report.sequence)
            .map_err(|_| PeerFailure::Tip(PatchFailure::MalformedReport))?;
        vec![Head {
            tip: report.commit_id.to_string(),
            sequence,
            canonical: true,
        }]
    } else if let Ok(report) = HeldReport::parse(&coz) {
        if report.pg != *principal_id {
            return Err(PeerFailure::Tip(PatchFailure::PrincipalMismatch));
        }
        // A held report names every head and marks none canonical: while
        // the principal is in Error a peer has no single tip to state.
        report
            .heads
            .iter()
            .map(|h| {
                Ok(Head {
                    tip: h.commit_id.to_string(),
                    sequence: usize::try_from(h.sequence)
                        .map_err(|_| PeerFailure::Tip(PatchFailure::MalformedReport))?,
                    canonical: false,
                })
            })
            .collect::<Result<Vec<_>, PeerFailure>>()?
    } else {
        return Err(PeerFailure::Tip(PatchFailure::MalformedReport));
    };
    let now = cyphr::parsed_coz::CozHeader::parse(&coz.pay)
        .ok()
        .map(|h| h.now);
    Ok((Attested::new(by, now, PeerHeads(heads)), payload))
}

/// A patch of `principal_id` whose statement the peer's pinned principal
/// signed: the signer is looked up in `authority`, so a statement by any
/// other key is refused before an entry is decoded.
pub(super) async fn signed_patch<C: Connector>(
    connector: &C,
    authority: &PeerChain,
    principal_id: &PrincipalGenesis,
    anchor: Option<&str>,
) -> Result<VerifiedPatch, PatchFailure> {
    let request = PatchRequest {
        principal_id,
        anchor,
    };
    fetch_patch_keyed(connector, &request, BindingPolicy::NotRequired, |tmb| {
        authority.active_key(tmb).ok().map(|key| PeerKey {
            alg: key.alg().to_owned(),
            pub_key: key.pub_key().to_vec(),
        })
    })
    .await
}

/// Whether the peer's signed tip is a commit its own served chain holds at
/// that position: `entries` are its commits from position `first`, and the
/// positions below `first` are the ones the record already holds, which the
/// peer's patch was anchored on. A held report names no tip and has no
/// claim to check.
pub(super) fn tip_in_chain(
    patch: &VerifiedPatch,
    first: usize,
    entries: &[PatchEntry],
    held: Option<&Held>,
) -> Result<(), PeerFailure> {
    let Some(report) = &patch.report else {
        return Ok(());
    };
    let refused = || PeerFailure::TipNotInChain {
        sequence: report.sequence,
        commit_id: report.commit_id.to_string(),
    };
    let at = usize::try_from(report.sequence).map_err(|_| refused())?;
    let id = match at.checked_sub(first) {
        None => held.and_then(|h| h.commit_id_at(at)),
        Some(offset) => entries
            .get(offset)
            .and_then(|e| e.bundle.as_ref().ok())
            .and_then(|b| b.decode().ok())
            .and_then(|b| b.commit_id(report.commit_id.alg()))
            .map(|id| id.to_string()),
    };
    (id.as_deref() == Some(report.commit_id.to_string().as_str()))
        .then_some(())
        .ok_or_else(refused)
}
