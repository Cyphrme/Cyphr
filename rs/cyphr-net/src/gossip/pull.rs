//! The pull step: fetch one peer's chain and classify it against the record.

use cyphr::TipSource;
use cyphr::fork::Held as HeldCommit;
use cyphr::proof::Root;
use cyphr::replay::CommitWire;
use cyphr::state::TaggedDigest;
use serde_json::Value;

use super::fork::*;
use super::heads::*;
use super::record::*;
use super::revokes::*;
use super::verdict::*;
use super::{PinnedPeer, VerifierStore};
use crate::connector::Connector;
use crate::embedded::{DEFAULT_MAX_LOCATED, GossipTips};
use crate::extension::{ExtensionFailure, ExtensionOffer, verify_extension_at};
use crate::patch::{ActionBundle, PatchEntry, PatchFailure, percent_encode_query_value};
use crate::peer::{PeerFailure, defect_failure};

/// Pull from every peer, in order, into `record`.
///
/// Each peer is asked for its signed heads, the patch from the record's
/// tip, and (after all peers, so late keys are covered) the naked revokes
/// of the record's keys and of the pinned peers' own, which are noted in the
/// store at the verifier's clock. A peer that fails, or whose answer is not signed
/// by the principal it was pinned as, is reported and skipped; the record
/// changes only by commits that replay and revokes that verify.
///
/// A commit signed by a key the record's principal does not hold is judged
/// by the embedded principals its Key Tree names (SPEC 10.3), each located
/// and pulled from the same peers once per call ([`GossipTips`]), and the
/// record keeps the tips it followed so it can authorize those keys after.
pub async fn pull<C: Connector + Sync, S: VerifierStore + Sync>(
    record: &mut Record,
    peers: &[PinnedPeer<'_, C>],
    pins: &S,
) -> PullReport {
    let mut tips = GossipTips::new(peers, pins, record.clock, DEFAULT_MAX_LOCATED);
    pull_with(record, peers, pins, &mut tips).await
}

/// [`pull`], judging signers of embedded principals through `tips`: for a
/// holder that keeps the chains of the principals `tips` located.
pub async fn pull_with<C: Connector, S: VerifierStore, T: TipSource>(
    record: &mut Record,
    peers: &[PinnedPeer<'_, C>],
    pins: &S,
    tips: &mut T,
) -> PullReport {
    let mut report = PullReport::default();
    // A peer is a principal, not a URL: the first URL of each principal to
    // stand is the peer, and a second URL of one is not a second witness. A
    // URL takes the slot when its standing is settled and is not `Failed`,
    // so one that fails does not silence an honest URL of its principal.
    let mut kept: Vec<(&cyphr::PrincipalGenesis, &str)> = Vec::new();
    // The keys of each peer's principal, for the revokes asked after.
    let mut peer_keys: Vec<Vec<TaggedDigest>> = Vec::with_capacity(peers.len());
    for peer in peers {
        let mut outcome = PeerOutcome {
            peer: peer.peer.url.clone(),
            standing: PeerStanding::Current,
            head: None,
            rejected_evidence: Vec::new(),
            rejected_revokes: Vec::new(),
            revoke_fetch: None,
        };
        if let Some((_, first)) = kept.iter().find(|(pg, _)| **pg == peer.peer.pg) {
            // The principal already has its witness. This URL is asked once,
            // so a URL that fails fails for its own reason; one that would
            // stand is refused as a second witness and contributes nothing.
            outcome.standing = match Session::open(peer, pins, record.clock).await {
                Err(failure) => PeerStanding::Failed(failure),
                // The session reads the chain the pin followed, so only an
                // answer from the URL shows it stands.
                Ok(session) => match signed_head(peer.connector, &session, &record.id).await {
                    Err(failure) => PeerStanding::Failed(failure),
                    Ok(_) => PeerStanding::Failed(PeerFailure::SamePrincipal {
                        pg: peer.peer.pg.clone(),
                        kept: (*first).to_owned(),
                        dropped: peer.peer.url.clone(),
                    }),
                },
            };
            report.peers.push(outcome);
            peer_keys.push(Vec::new());
            continue;
        }
        let mut keys = Vec::new();
        let mut sink = Sink {
            extensions: &mut report.extensions,
            branches: &mut report.branches,
        };
        match pull_commits(record, peer, pins, &mut keys, &mut outcome, &mut sink, tips).await {
            Ok((standing, forks)) => {
                if !matches!(standing, PeerStanding::Failed(_)) {
                    kept.push((&peer.peer.pg, &peer.peer.url));
                }
                outcome.standing = standing;
                for fork in forks {
                    if !report.forks.iter().any(|f| f.same_fork(&fork)) {
                        report.forks.push(fork);
                    }
                }
            },
            Err(failure) => outcome.standing = PeerStanding::Failed(failure),
        }
        report.peers.push(outcome);
        peer_keys.push(keys);
    }
    for ((peer, outcome), keys) in peers.iter().zip(&mut report.peers).zip(&peer_keys) {
        pull_revokes(record, peer, pins, keys, outcome, &mut report.revoked).await;
    }
    if let Some(held) = &mut record.held {
        crate::embedded::follow_kt(&mut held.principal, tips, record.follow_budget).await;
    }
    report
}

/// Where one peer's pull puts the commits it verified off the record's
/// chain.
pub(super) struct Sink<'a> {
    pub(super) extensions: &'a mut Vec<CommitWire>,
    pub(super) branches: &'a mut Vec<HeldCommit>,
}

/// Fetch and classify one peer's chain against the record.
pub(super) async fn pull_commits<C: Connector, S: VerifierStore, T: TipSource>(
    record: &mut Record,
    peer: &PinnedPeer<'_, C>,
    pins: &S,
    peer_keys: &mut Vec<TaggedDigest>,
    outcome: &mut PeerOutcome,
    sink: &mut Sink<'_>,
    tips: &mut T,
) -> Result<(PeerStanding, Vec<ForkFinding>), PeerFailure> {
    let connector = peer.connector;
    // What the peer says is believed only as the principal it was pinned
    // as signed it: its chain gives the keys, and every answer is judged
    // against them.
    let session = Session::open(peer, pins, record.clock).await?;
    *peer_keys = session.chain.ever_held_keys();
    // The gate treats a peer that lacks the principal as idle; a pull
    // still reports it as the failure it is, so callers that read
    // "answered" keep their meaning.
    let (attested, tip) = signed_head(connector, &session, &record.id).await?;
    let heads = attested.value.0.clone();
    outcome.head = Some(attested);
    let canonical = heads.iter().find(|h| h.canonical);

    let (standing, mut forks) = match (&record.held, canonical) {
        (Some(held), Some(head))
            if held.commit_id_at(head.sequence).as_ref() == Some(&head.tip) =>
        {
            let standing = if head.sequence + 1 == held.principal.commit_count() {
                PeerStanding::Current
            } else {
                PeerStanding::Behind {
                    peer_commits: head.sequence + 1,
                }
            };
            (standing, Vec::new())
        },
        // A peer in Error states no canonical head, and one whose head the
        // record lacks may be ahead: either way the chain is fetched.
        _ => reach(record, connector, &session, &tip, sink.branches, tips).await?,
    };
    // An Active peer's signed tip names one head and hides a rival it
    // retains beside its canonical chain, so its evidence is asked for. A
    // held report names every head: when the record holds them all there is
    // no rival branch to prove. The reader verifies each item, so the ask
    // decides only what is fetched.
    let idle = heads.len() > 1
        && record
            .held
            .as_ref()
            .is_some_and(|held| held.holds_all(&heads));
    if !idle {
        evidence(record, connector, outcome, &mut forks, sink).await;
    }
    Ok((standing, forks))
}

/// The first entry that is no commit, as the failure it is: asked before
/// the chain is compared, so a defective entry is named for what it is and
/// not as the tip it hides.
pub(super) fn check_entries(entries: &[PatchEntry]) -> Result<(), PeerFailure> {
    match entries
        .iter()
        .enumerate()
        .find_map(|(index, e)| e.bundle.as_ref().err().map(|d| (index, *d)))
    {
        Some((index, defect)) => Err(defect_failure(index, defect)),
        None => Ok(()),
    }
}

pub(super) fn check_cap(offered: usize) -> Result<(), PeerFailure> {
    if offered > DEFAULT_PATCH_CAP {
        return Err(PeerFailure::PatchTooLarge {
            offered,
            cap: DEFAULT_PATCH_CAP,
        });
    }
    Ok(())
}

/// The peer's canonical head is not one the record holds: fetch what is
/// past the record's tip, or the whole chain if the peer lacks that tip.
pub(super) async fn reach<C: Connector, S: VerifierStore, T: TipSource>(
    record: &mut Record,
    connector: &C,
    session: &Session<'_, S>,
    tip_payload: &Value,
    branches: &mut Vec<HeldCommit>,
    tips: &mut T,
) -> Result<(PeerStanding, Vec<ForkFinding>), PeerFailure> {
    let tip = match &record.held {
        Some(held) => Some(
            held.principal
                .pr_tagged()
                .map_err(|source| PeerFailure::Replay {
                    commit: held.principal.commit_count(),
                    source,
                })?,
        ),
        None => None,
    };
    let offered = if tip.is_some() {
        match offered_extension(record, connector, tip_payload).await {
            Offer::Extends(offer) => Some(offer),
            // A peer's tree is its own word: when no fork can be proved from
            // it (it is fabricated, or the log does extend), the pull goes
            // on without it, so a fork never hides behind what the peer
            // says of its tree.
            Offer::Diverged(head) => match locate_fork(record, connector, &head, branches).await {
                Some(finding) => return Ok((PeerStanding::Forked, vec![finding])),
                None => None,
            },
            Offer::Unavailable => None,
        }
    } else {
        None
    };
    if let Some(tip) = tip {
        match signed_patch(connector, session, &record.id, Some(&tip)).await {
            Ok(patch) => {
                check_cap(patch.entries.len())?;
                check_entries(&patch.entries)?;
                let held_count = record
                    .held
                    .as_ref()
                    .map_or(0, |h| h.principal.commit_count());
                // An Error peer anchors only its common chain: its branches are
                // served whole, from the fork point. A record that holds
                // commits at or above the fork point would be handed the
                // branch it already holds, so only the whole chain compares.
                if patch
                    .fork
                    .as_ref()
                    .is_some_and(|f| held_count as u64 > f.fork_point().height)
                {
                    return compare_whole_chain(record, connector, session, branches, tips).await;
                }
                tip_in_chain(&patch, held_count, &patch.entries, record.held.as_ref())?;
                if patch.entries.is_empty() && patch.actions.is_empty() {
                    return Ok((PeerStanding::Current, Vec::new()));
                }
                record
                    .extend(&patch.entries, &patch.actions, offered.as_deref(), tips)
                    .await?;
                return Ok((
                    PeerStanding::Extended {
                        added: patch.entries.len(),
                    },
                    Vec::new(),
                ));
            },
            // The peer does not hold the record's tip, so it is behind or
            // on another branch: only the whole chain can tell which.
            Err(PeerFailure::Patch(PatchFailure::NonSuccess(_))) => {},
            Err(other) => return Err(other),
        }
    }
    compare_whole_chain(record, connector, session, branches, tips).await
}

/// What a peer's answer to a request for the proof that its tip extends
/// the record's comes to.
pub(super) enum Offer {
    Extends(Box<ExtensionOffer>),
    /// The head the peer offered, which the held log cannot be shown to
    /// precede.
    Diverged(Root),
    /// The peer cannot say (it serves no such route, or has nothing the
    /// record can be judged against): the pull goes on without a proof.
    Unavailable,
}

/// Ask the peer for its head and the certificate that it extends the
/// record's log, and judge them against the record's own log. The head is
/// the peer's claim: it is checked and never pinned.
pub(super) async fn offered_extension<C: Connector>(
    record: &Record,
    connector: &C,
    tip_payload: &Value,
) -> Offer {
    let Some(held) = &record.held else {
        return Offer::Unavailable;
    };
    let held_size = held.principal.commit_count() as u64;
    // A peer that answers with something that is not a root or a
    // certificate is pulled as one that serves none: every commit is still
    // replayed, so the answer decides only what is fetched, never what is
    // believed.
    let Ok(head) = ExtensionOffer::head_from_payload(&tip_payload["root"]) else {
        return Offer::Unavailable;
    };
    if head.size <= held_size {
        return Offer::Diverged(head);
    }
    let target = format!(
        "/proof?pg={}&size={}&claim=extends:{held_size}",
        percent_encode_query_value(&record.id.to_string()),
        head.size
    );
    let Ok(payload) = payload_of(connector, &target).await else {
        return Offer::Unavailable;
    };
    let Ok(certificate) = ExtensionOffer::certificate_from_payload(&payload) else {
        return Offer::Unavailable;
    };
    let offer = ExtensionOffer::new(head, certificate);
    match verify_extension_at(&held.principal, held_size, &offer) {
        Ok(()) => Offer::Extends(Box::new(offer)),
        Err(ExtensionFailure::NotAnExtension | ExtensionFailure::NotLonger) => {
            Offer::Diverged(offer.head)
        },
        Err(_) => Offer::Unavailable,
    }
}

/// How a peer's whole chain relates to the record's.
pub(super) enum Relation {
    Equal,
    /// The peer's chain is a proper prefix of the record's.
    Behind,
    /// The record's chain is a proper prefix of the peer's.
    Ahead,
    /// First position at which both hold a different bundle.
    Diverges(usize),
}

pub(super) fn relate(mine: &[Link], theirs: &[Link]) -> Relation {
    if let Some(at) = mine.iter().zip(theirs).position(|(m, t)| m != t) {
        return Relation::Diverges(at);
    }
    match mine.len().cmp(&theirs.len()) {
        std::cmp::Ordering::Equal => Relation::Equal,
        std::cmp::Ordering::Greater => Relation::Behind,
        std::cmp::Ordering::Less => Relation::Ahead,
    }
}

/// The standing of a peer's whole chain when its commit ids show it is the
/// record's chain or a prefix of it; `None` when it differs or extends the
/// record, or an id cannot be read, and the chain must be replayed.
pub(super) fn standing_by_ids(record: &Record, entries: &[PatchEntry]) -> Option<PeerStanding> {
    let held = record.held.as_ref()?;
    let alg = held
        .commit_id_at(0)?
        .parse::<cyphr::state::TaggedDigest>()
        .ok()?
        .alg();
    if entries.len() > held.principal.commit_count() {
        return None;
    }
    for (index, entry) in entries.iter().enumerate() {
        let id = entry.bundle.as_ref().ok()?.decoded().commit_id(alg)?;
        if held.commit_id_at(index)? != id.to_string() {
            return None;
        }
    }
    Some(if entries.len() == held.principal.commit_count() {
        PeerStanding::Current
    } else {
        PeerStanding::Behind {
            peer_commits: entries.len(),
        }
    })
}

pub(super) async fn compare_whole_chain<C: Connector, S: VerifierStore, T: TipSource>(
    record: &mut Record,
    connector: &C,
    session: &Session<'_, S>,
    branches: &mut Vec<HeldCommit>,
    tips: &mut T,
) -> Result<(PeerStanding, Vec<ForkFinding>), PeerFailure> {
    let patch = signed_patch(connector, session, &record.id, None).await?;
    check_cap(patch.entries.len())?;
    check_entries(&patch.entries)?;
    tip_in_chain(&patch, 0, &patch.entries, None)?;
    compare_chain(record, &patch.entries, &patch.actions, branches, tips).await
}

/// How a whole chain, however it reached the verifier, relates to the
/// record: replayed from the anchor on its own signatures, then compared.
pub(super) async fn compare_chain<T: TipSource>(
    record: &mut Record,
    entries: &[PatchEntry],
    actions: &[ActionBundle],
    branches: &mut Vec<HeldCommit>,
    tips: &mut T,
) -> Result<(PeerStanding, Vec<ForkFinding>), PeerFailure> {
    check_cap(entries.len())?;
    check_entries(entries)?;
    if entries.is_empty() {
        return Ok((PeerStanding::Behind { peer_commits: 0 }, Vec::new()));
    }
    // A chain that is the record's own, or a prefix of it, carries nothing
    // new: its commit ids (which bind each commit) say so, and the commits
    // the record already verified are not replayed again.
    if let Some(standing) = standing_by_ids(record, entries) {
        return Ok((standing, Vec::new()));
    }
    // Replayed from the anchor, never from the record: the peer's chain
    // must stand on its own signatures.
    let theirs = record.replay_full(entries, actions, tips).await?;
    let Some(mine) = &record.held else {
        let added = theirs.principal.commit_count();
        record.held = Some(theirs);
        return Ok((PeerStanding::Extended { added }, Vec::new()));
    };
    let (mine_links, their_links) = (mine.links(), theirs.links());
    match relate(&mine_links, &their_links) {
        Relation::Equal => Ok((PeerStanding::Current, Vec::new())),
        Relation::Behind => Ok((
            PeerStanding::Behind {
                peer_commits: their_links.len(),
            },
            Vec::new(),
        )),
        Relation::Ahead => {
            // The peer's chain stands on its own signatures; the record
            // takes only the commits past its tip, onto the state it has,
            // so what it keeps stays what it verified.
            let held = mine_links.len();
            record.extend(&entries[held..], actions, None, tips).await?;
            Ok((
                PeerStanding::Extended {
                    added: their_links.len() - held,
                },
                Vec::new(),
            ))
        },
        Relation::Diverges(at) => {
            let (Some(ours), Some(rival)) = (mine.commit_id_at(at), theirs.commit_id_at(at)) else {
                return Err(PeerFailure::Fork { index: at });
            };
            // One commit, different attached actions: the chains disagree
            // but no commit forked, so it is no finding.
            if ours == rival {
                return Err(PeerFailure::Fork { index: at });
            }
            let bundle = theirs.entries[at]
                .bundle
                .clone()
                .map_err(|defect| PeerFailure::Entry { index: at, defect })?;
            // The peer's whole chain was replayed: its commits from the
            // fork up are a branch the record does not hold.
            branches.extend(theirs.commits_from(at));
            let finding = ForkFinding {
                height: at,
                pre: mine
                    .commits_from(at)
                    .first()
                    .and_then(|c| c.pre().map(ToString::to_string)),
                commits: [ours, rival],
                rival: bundle,
            };
            Ok((PeerStanding::Forked, vec![finding]))
        },
    }
}
