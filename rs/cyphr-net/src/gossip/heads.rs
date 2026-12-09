//! A peer's signed statement of its own heads, and the signed patch: the only claims of the peer's
//! own that a verdict reads, each taken only as the pinned principal signed it.

use cyphr::PrincipalGenesis;
use cyphr::principal::Clock;
use serde::Deserialize as _;
use serde_json::Value;

use super::pin::{PinError, VerifierStore, check_statement, date};
use super::record::*;
use super::{Attested, PinnedPeer};
use crate::connector::{Connector, Request};
use crate::patch::{
    ENVELOPE_VERSION, PatchEntry, PatchFailure, PatchRequest, PeerKey, Statement, VerifiedPatch,
    percent_encode_query_value, verify_patch_body,
};
use crate::peer::{PeerChain, PeerFailure};
use crate::report::{HeldReport, TipReport};

/// One round with one pinned peer: its chain, followed and settled against
/// the pin, and the store and clock every statement of it is judged by.
pub(super) struct Session<'a, S> {
    pub(super) url: &'a str,
    pub(super) chain: &'a PeerChain,
    pub(super) pins: &'a S,
    pub(super) clock: Clock,
    /// The position this round last wrote: the one the next write is a
    /// compare-and-set from.
    pub(super) current: std::sync::Mutex<super::Pinned>,
}

impl<'a, S: VerifierStore> Session<'a, S> {
    /// Open a round: the peer's chain through the one function that holds
    /// it to its pinned position ([`Peer::authority`](super::Peer)).
    pub(super) async fn open<C: Connector>(
        peer: &PinnedPeer<'a, C>,
        pins: &'a S,
        clock: Clock,
    ) -> Result<Self, PeerFailure> {
        let (chain, position) = peer.peer.authority(pins).await?;
        Ok(Self {
            url: &peer.peer.url,
            chain,
            pins,
            clock,
            current: std::sync::Mutex::new(position),
        })
    }
}

/// A statement of the pinned peer, taken in the one order: signed by a key
/// its chain lets sign, within the clock-skew tolerance, not earlier than
/// the newest accepted, and recorded as the newest, before its value is
/// used. Returns the signer and the date.
pub(super) async fn accept_statement<S: VerifierStore>(
    session: &Session<'_, S>,
    coz: &coz::CozJson,
    pay: Option<&[u8]>,
) -> Result<(coz::Thumbprint, i64), PeerFailure> {
    let (by, now) = check_statement(
        session.url,
        session.chain,
        coz,
        pay,
        session.pins,
        session.clock,
    )
    .await?;
    let current = session
        .current
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    let evidence = serde_json::to_vec(coz).map_err(|e| {
        PeerFailure::Pin(PinError::Malformed {
            url: session.url.to_owned(),
            what: e.to_string(),
        })
    })?;
    let next = date(session.url, now, &current, session.pins, &evidence).await?;
    *session
        .current
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = next;
    Ok((by, now))
}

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
/// principal signed.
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
    /// are to the pull's own skip (what a pull does about a peer's data
    /// actions is an open question).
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

/// The heads `peer` states for `pg`, as the principal it was
/// pinned as signed them. `None` when the peer does not hold the principal
/// (404): it has nothing to pull from, which is idle.
///
/// # Errors
///
/// A [`PeerFailure`] when the peer cannot be reached, its principal's chain
/// cannot be followed, or its answer is not a statement that principal
/// signed: an unsigned answer is never a value.
pub async fn peer_heads<C: Connector, S: VerifierStore>(
    peer: &PinnedPeer<'_, C>,
    pg: &PrincipalGenesis,
    pins: &S,
    clock: Clock,
) -> Result<Option<Attested<PeerHeads>>, PeerFailure> {
    let session = Session::open(peer, pins, clock).await?;
    match signed_head(peer.connector, &session, pg).await {
        Ok((head, _)) => Ok(Some(head)),
        Err(PeerFailure::Patch(PatchFailure::NonSuccess(404))) => Ok(None),
        Err(other) => Err(other),
    }
}

/// The patch of `pg` that `peer` serves, taken only as the
/// principal it was pinned as signed it: the statement is by a key its
/// chain lets sign, fresh, and not older than the last accepted, before an
/// entry is decoded. For a holder that stores what it fetches, as the heads
/// are for one that only compares them.
///
/// # Errors
///
/// A [`PeerFailure`] when the peer cannot be reached, its principal's chain
/// cannot be followed, or its answer is not a statement that principal
/// signed.
pub async fn peer_patch<C: Connector, S: VerifierStore>(
    peer: &PinnedPeer<'_, C>,
    pg: &PrincipalGenesis,
    anchor: Option<&str>,
    pins: &S,
    clock: Clock,
) -> Result<VerifiedPatch, PeerFailure> {
    let session = Session::open(peer, pins, clock).await?;
    signed_patch(peer.connector, &session, pg, anchor).await
}

/// A peer's answer: its payload, and the statement slot beside it.
pub(super) struct Answer {
    /// The payload as received: a signed object inside it is verified over
    /// these bytes, so it is never parsed and written back.
    pub(super) payload: Box<serde_json::value::RawValue>,
    pub(super) statement: Statement,
    /// The statement's pay as received, the bytes its signature covers.
    pub(super) statement_pay: Option<Vec<u8>>,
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
    let statement_pay = crate::patch::received_statement_pay(&body);
    #[derive(serde::Deserialize)]
    struct Envelope {
        v: Option<Value>,
        payload: Option<Box<serde_json::value::RawValue>>,
        statement: Option<Value>,
    }
    let body: Envelope = serde_json::from_slice(&body)
        .map_err(|err| PatchFailure::MalformedResponse(err.to_string()))?;
    let found = body
        .v
        .as_ref()
        .and_then(Value::as_u64)
        .ok_or_else(|| PatchFailure::MalformedResponse("v missing or not an integer".into()))?;
    if found != ENVELOPE_VERSION {
        return Err(PatchFailure::UnsupportedVersion {
            found,
            supported: ENVELOPE_VERSION,
        });
    }
    let payload = body
        .payload
        .ok_or_else(|| PatchFailure::MalformedResponse("payload missing".into()))?;
    let statement = body
        .statement
        .as_ref()
        .and_then(|s| Statement::deserialize(s).ok())
        .unwrap_or(Statement::Unsigned);
    Ok(Answer {
        payload,
        statement,
        statement_pay,
    })
}

/// The payload of `target`, for answers the reader verifies itself.
pub(super) async fn payload_of<C: Connector>(
    connector: &C,
    target: &str,
) -> Result<Value, PatchFailure> {
    let payload = fetch_answer(connector, target).await?.payload;
    serde_json::from_str(payload.get())
        .map_err(|err| PatchFailure::MalformedResponse(err.to_string()))
}

/// The payload of `target` as received, for the signed objects in it the
/// reader verifies over the bytes sent.
pub(super) async fn raw_payload_of<C: Connector>(
    connector: &C,
    target: &str,
) -> Result<Box<serde_json::value::RawValue>, PatchFailure> {
    fetch_answer(connector, target).await.map(|a| a.payload)
}

/// The peer's `/tip` for `pg`, taken only as a statement its
/// pinned principal signed: the heads it states, who signed and when. The
/// answer's own payload is returned beside them for the log root it
/// carries, which the caller checks by proof and never pins.
pub(super) async fn signed_head<C: Connector, S: VerifierStore>(
    connector: &C,
    session: &Session<'_, S>,
    pg: &PrincipalGenesis,
) -> Result<(Attested<PeerHeads>, Value), PeerFailure> {
    let target = format!("/tip?pg={}", percent_encode_query_value(&pg.to_string()));
    let (coz, payload, by, now) = signed_tip(connector, session, &target).await?;
    let heads = if let Ok(report) = TipReport::parse(&coz) {
        if report.pg != *pg {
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
        if report.pg != *pg {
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
    Ok((Attested::new(by, Some(now), PeerHeads(heads)), payload))
}

/// The peer's answer to a `/tip` request, taken only as a statement its
/// pinned principal signed: the statement, the answer's own payload, who
/// signed and when.
async fn signed_tip<C: Connector, S: VerifierStore>(
    connector: &C,
    session: &Session<'_, S>,
    target: &str,
) -> Result<(coz::CozJson, Value, coz::Thumbprint, i64), PeerFailure> {
    let Answer {
        payload,
        statement,
        statement_pay,
    } = fetch_answer(connector, target).await?;
    let payload: Value = serde_json::from_str(payload.get())
        .map_err(|err| PatchFailure::MalformedResponse(err.to_string()))?;
    let Statement::Signed(coz) = statement else {
        return Err(PeerFailure::Tip(PatchFailure::EnvelopeUnsignedOrMisSigned));
    };
    let (by, now) = accept_statement(session, &coz, statement_pay.as_deref()).await?;
    Ok((coz, payload, by, now))
}

/// The principal `peer` says `member` names (a PG or a PR it held, tagged),
/// as the principal it was pinned as signed it: the `pg` of the tip or held
/// statement a `/tip?pr=` request is answered with. `None` when the peer
/// holds no such principal (404). The answer only decides which chain to
/// fetch; that chain is believed only if it held `member`
/// ([`Anchor::HeldPr`]).
///
/// # Errors
///
/// A [`PeerFailure`] when the peer cannot be reached, its principal's chain
/// cannot be followed, or its answer is not a statement that principal
/// signed.
pub(crate) async fn peer_locates<C: Connector, S: VerifierStore>(
    peer: &PinnedPeer<'_, C>,
    member: &str,
    pins: &S,
    clock: Clock,
) -> Result<Option<PrincipalGenesis>, PeerFailure> {
    let session = Session::open(peer, pins, clock).await?;
    let target = format!("/tip?pr={}", percent_encode_query_value(member));
    match signed_tip(peer.connector, &session, &target).await {
        Ok((coz, ..)) => TipReport::parse(&coz)
            .map(|report| report.pg)
            .or_else(|_| HeldReport::parse(&coz).map(|report| report.pg))
            .map(Some)
            .map_err(|_| PeerFailure::Tip(PatchFailure::MalformedReport)),
        Err(PeerFailure::Patch(PatchFailure::NonSuccess(404))) => Ok(None),
        Err(other) => Err(other),
    }
}

/// A patch of `pg` whose statement the peer's pinned principal
/// signed: the statement is taken through [`accept_statement`], so it is by
/// a key the peer's chain lets sign, fresh, and not older than the last,
/// before an entry is decoded.
pub(super) async fn signed_patch<C: Connector, S: VerifierStore>(
    connector: &C,
    session: &Session<'_, S>,
    pg: &PrincipalGenesis,
    anchor: Option<&str>,
) -> Result<VerifiedPatch, PeerFailure> {
    let request = PatchRequest { pg, anchor };
    let body = connector
        .exchange(&Request::get(request.target()))
        .await
        .map_err(PatchFailure::from)?;
    let received = crate::patch::received_statement_pay(&body);
    let envelope: Value = serde_json::from_slice(&body)
        .map_err(|err| PatchFailure::MalformedResponse(err.to_string()))?;
    let Some(Statement::Signed(coz)) = envelope
        .get("statement")
        .and_then(|s| Statement::deserialize(s).ok())
    else {
        return Err(PeerFailure::Tip(PatchFailure::EnvelopeUnsignedOrMisSigned));
    };
    let (by, _) = accept_statement(session, &coz, received.as_deref()).await?;
    let key = session.chain.active_key(&by)?;
    let key = PeerKey {
        alg: key.signing_alg(),
        pub_key: key.pub_key().to_vec(),
    };
    let mut verified = verify_patch_body(&body, pg, Some(&key))?;
    verified.binding = connector.channel_binding().cloned();
    Ok(verified)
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
            .and_then(|b| b.decoded().commit_id(report.commit_id.alg())),
    };
    (id.as_ref() == Some(&report.commit_id))
        .then_some(())
        .ok_or_else(refused)
}
