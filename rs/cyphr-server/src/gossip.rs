//! Peer-side anti-entropy: a configured timer that runs the verifier's pull
//! step against the peers the operator chose.
//!
//! The timer is not a second protocol. Each round, for every principal the
//! server holds, it opens a [`cyphr_net::Record`] over the engine's
//! kept state of the principal and calls the same [`cyphr_net::pull`] a
//! verifying client calls, then stores what verified:
//!
//! - the record starts from the verified state the engine already keeps, so a round verifies the
//!   commits past that state (a peer's new head), not the chain. A principal the engine keeps no
//!   current state for (evicted, not written since a restart, or one whose history embeds another
//!   principal's pin or Key Tree digest, which are always replayed) is replayed once from its
//!   stored genesis commit. A fork a peer proves needs the commits below it, which the record reads
//!   from the store then;
//! - commits past the stored tip go through the engine, which verifies them again before
//!   persisting;
//! - a rival branch the pull proved is handed to the engine, which keeps it so `/branches` and
//!   `/evidence` serve it on;
//! - a naked revoke that verified is recorded in the death set, so it travels on to the peers that
//!   ask this server;
//! - a resync proof a peer holds (SPEC 15.8 item 2) is offered to the engine with the peer's chain
//!   from the first commit this server lacks, so a fork the principal resolved by proof resolves
//!   here too. A proof moves no head, so a principal in Error here, or that a peer reads in Error
//!   (it lists more heads than this server), is never idle: it takes the full round, which asks for
//!   proofs. A peer that holds a proof selecting a branch this server holds, with no more heads, is
//!   not seen by the gate; the proof reaches this server from its sender or a later full round.
//!
//! Peers are dialled at the address configured, so a deployment (or the
//! scenario proxy) can carry and cut the link.
//!
//! A principal whose every peer is idle is not pulled: when each peer lists
//! only heads this server holds (or does not hold the principal at all),
//! there is nothing to fetch and the stored chain is not replayed. The
//! idle test is [`cyphr_net::PeerHeads::idle`], the one the pull step
//! itself uses. The revoke probe is never skipped: a naked revoke moves no
//! head, so each round still asks every peer about the principal's active
//! keys, remembered from the last round (see [`Gossip`]).
//!
//! Limits, stated rather than hidden: only principals the server already
//! holds are pulled (a peer learns a new principal from its owner's `/push`;
//! discovery is not part of this), and a peer serves every action bundle it
//! holds with each patch, so a pull reads them all (an action already held
//! is not verified again). The gate reads heads only, so it is as
//! blind to data actions that move no head as the pull step is; that is
//! the open action question (GitHub #211), not something the gate adds.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use cyphr::PrincipalGenesis;
use cyphr::principal::system_clock;
use cyphr::state::TaggedDigest;
use cyphr_net::gossip::PinError;
use cyphr_net::{
    Attested, ChainSource, Connector, GossipTips, HttpConnector, PatchEntry, PeerAddr, PeerHeads,
    PinnedPeer, Record, branch_bundles, fetch_resyncs, opener_of, peer_heads, peer_patch, pin,
    pull_with, verified_revokes,
};
use cyphr_storage::engine::{PulledOffer, ResyncOffer};
use cyphr_storage::index::Indexer as _;
use tracing::{debug, error, info, warn};

use crate::AppState;

mod store;

pub use store::EngineStore;

/// The server's verifier state: the engine it stores its principals in.
type ServerStore = EngineStore<
    cyphr_blob_fjall::FjallBlobStore,
    cyphr_index_fjall::FjallIndexer,
    cyphr_blob_fjall::storage_fjall::FjallStorage,
>;

fn server_store(state: &AppState) -> ServerStore {
    EngineStore::new(Arc::clone(&state.engine))
}

/// Why one principal's gossip round could not run.
#[derive(Debug, thiserror::Error)]
enum RoundError {
    #[error("reading the stored chain: {0}")]
    Store(#[from] cyphr_storage::engine::EngineError),
    #[error("the stored state is not a record of the principal: {0}")]
    Replay(#[from] cyphr_net::PeerFailure),
    #[error("the principal holds no commits")]
    Empty,
    #[error("the verifier's store: {0}")]
    Pin(#[from] PinError),
}

/// One configured peer: its URL, which names it in logs and reports and is
/// what it is pinned by, and the carrier to it.
pub struct Peer {
    /// The peer's configured URL.
    pub name: String,
    /// The carrier to it.
    pub connector: HttpConnector,
}

impl Peer {
    /// A peer at `name`, reached over `connector`.
    #[must_use]
    pub fn new(name: String, connector: HttpConnector) -> Self {
        Self { name, connector }
    }
}

/// The configured peers as connectors. Peer URLs were checked at config
/// resolution; one that still cannot become a connector (a state built
/// without it) is skipped with a warning.
#[must_use]
pub fn peers_of(state: &AppState) -> Vec<Peer> {
    let config = &state.config;
    config
        .gossip
        .peers
        .iter()
        .filter_map(|url| {
            match HttpConnector::with_client(
                state.http_client.clone(),
                url,
                config.allow_cleartext_upstream,
            ) {
                Ok(connector) => Some(Peer::new(url.clone(), connector)),
                Err(err) => {
                    warn!(peer = %url, %err, "gossip peer refused; not dialled");
                    None
                },
            }
        })
        .collect()
}

/// A configured peer that was pinned this round.
struct Pinned<'a> {
    peer: cyphr_net::Peer,
    connector: &'a HttpConnector,
}

/// Pin every configured peer: the principal each URL answers `/server` as,
/// recorded in the engine on first use and held to on every later one. A
/// peer that cannot be pinned (keyless, unreachable, its identity changed,
/// its chain rolled back) is refused for the round and logged at error
/// level, naming the URL; nothing is taken from it.
async fn pin_peers<'a>(state: &AppState, peers: &'a [Peer]) -> Vec<Pinned<'a>> {
    let store = server_store(state);
    let mut pinned = Vec::with_capacity(peers.len());
    for entry in peers {
        match pin(
            &PeerAddr(entry.name.clone()),
            &entry.connector,
            &store,
            system_clock,
        )
        .await
        {
            Ok(peer) => pinned.push(Pinned {
                peer,
                connector: &entry.connector,
            }),
            Err(err) => error!(peer = %entry.name, %err, "gossip: peer refused for the round"),
        }
    }
    pinned
}

fn pull_peers<'a>(pinned: &'a [Pinned<'a>]) -> Vec<PinnedPeer<'a, HttpConnector>> {
    pinned
        .iter()
        .map(|p| PinnedPeer {
            peer: &p.peer,
            connector: p.connector,
        })
        .collect()
}

/// Start the gossip timer if peers are configured, in either mode: a
/// service pulls to stay in step with its peers, a witness to follow them.
pub fn spawn(state: &Arc<AppState>) -> Option<tokio::task::JoinHandle<()>> {
    let config = &state.config;
    if config.gossip.peers.is_empty() {
        return None;
    }
    let peers = peers_of(state);
    let every = Duration::from_secs(config.gossip.interval_secs);
    let state = Arc::clone(state);
    Some(tokio::spawn(async move {
        let mut gossip = Gossip::default();
        let mut tick = tokio::time::interval(every);
        // A slow round must not queue up a burst of rounds behind it.
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            gossip.round(&state, &peers).await;
        }
    }))
}

/// Principals whose revoke-probe keys the gate remembers: a bound, so what
/// it keeps does not grow with what the server stores. A principal past it
/// is read again from the engine's state, as after a restart.
const KEY_MEMO_CAPACITY: usize = 1024;

/// What the gate keeps between rounds: for each principal, the active keys
/// of the chain at the tip commit last opened. A naked revoke moves no
/// head, so a skipped round still asks every peer about these keys
/// without opening a record to learn them. The set is a function of the
/// tip commit id alone; it only ever lets a round skip work, is never
/// persisted, is bounded ([`KEY_MEMO_CAPACITY`], oldest out first), and
/// after a restart is read again from the engine's state.
#[derive(Default)]
pub struct Gossip {
    keys: KeyMemos,
}

#[derive(Default)]
struct KeyMemos {
    by_principal: HashMap<PrincipalGenesis, KeyMemo>,
    oldest_first: VecDeque<PrincipalGenesis>,
}

impl KeyMemos {
    fn get(&self, id: &PrincipalGenesis) -> Option<&KeyMemo> {
        self.by_principal.get(id)
    }

    fn insert(&mut self, id: PrincipalGenesis, memo: KeyMemo) {
        if self.by_principal.insert(id.clone(), memo).is_none() {
            self.oldest_first.push_back(id);
        }
        while self.by_principal.len() > KEY_MEMO_CAPACITY {
            match self.oldest_first.pop_front() {
                Some(oldest) => {
                    self.by_principal.remove(&oldest);
                },
                None => break,
            }
        }
    }
}

struct KeyMemo {
    tip: String,
    keys: Vec<TaggedDigest>,
}

impl Gossip {
    /// One gossip round: pin every peer, pull every held principal from
    /// the peers that pinned, and skip the pull (not the revoke probe) of
    /// a principal every peer is idle on.
    pub async fn round(&mut self, state: &Arc<AppState>, peers: &[Peer]) {
        let pinned = pin_peers(state, peers).await;
        let mut after: Option<PrincipalGenesis> = None;
        loop {
            let page = match state
                .engine
                .indexer()
                .principals_after(after.as_ref(), crate::ops::PRINCIPAL_PAGE)
                .await
            {
                Ok(page) => page,
                Err(err) => {
                    warn!(%err, "gossip: cannot list principals");
                    return;
                },
            };
            let Some(last) = page.last() else { break };
            after = Some(last.principal_id.clone());
            for summary in page {
                let id = &summary.principal_id;
                if let Some(keys) = self.idle_keys(state, &pinned, id).await {
                    probe_revokes(state, &pinned, &keys).await;
                    continue;
                }
                match round_principal(state, &pinned, id).await {
                    Ok(memo) => self.keys.insert(id.clone(), memo),
                    Err(err) => warn!(principal = %id, %err, "gossip: round skipped"),
                }
            }
        }
        state.metrics.gossip_round();
    }

    /// The remembered revoke-probe keys of `principal_id` when the gate
    /// says idle: the engine's tip is the one the keys were read at, and
    /// every peer lists only heads the engine holds (a 404 lists none).
    /// `None` when any of that cannot be shown, which runs the full pull,
    /// and when this server or a peer reads Error: the exit from Error (a
    /// resync proof) moves no head.
    async fn idle_keys(
        &self,
        state: &Arc<AppState>,
        pinned: &[Pinned<'_>],
        principal_id: &PrincipalGenesis,
    ) -> Option<Vec<TaggedDigest>> {
        let tip = state.engine.get_tip(principal_id).await.ok()??;
        let ours = state.engine.assess(principal_id).await.ok()?;
        if ours.consensus == cyphr_storage::engine::Consensus::Error {
            return None;
        }
        let memo = self
            .keys
            .get(principal_id)
            .filter(|m| m.tip == tip.commit_id)?;
        let store = server_store(state);
        for peer in pull_peers(pinned) {
            let Ok(heads) = peer_heads(&peer, principal_id, &store, system_clock).await else {
                return None;
            };
            let Some(Attested { value: heads, .. }) = heads else {
                continue;
            };
            // A peer that lists more heads than this server reads Error where it
            // does not: a proof moved its verdict and no head.
            if heads.tips().count() > ours.heads.len() {
                return None;
            }
            let mut held = BTreeSet::new();
            for head in heads.tips() {
                if state.engine.holds_commit(principal_id, head).await.ok()? {
                    held.insert(head.to_owned());
                }
            }
            if !heads.idle(|tip| held.contains(tip)) {
                return None;
            }
        }
        // A key revoked since the memo was read is no longer worth asking about.
        let mut live = Vec::with_capacity(memo.keys.len());
        for tmb in &memo.keys {
            if !state
                .engine
                .is_revoked(&coz::Thumbprint::from_bytes(tmb.as_bytes().to_vec()).to_b64())
                .await
                .ok()?
            {
                live.push(tmb.clone());
            }
        }
        Some(live)
    }
}

/// Why a fetch from peers did not bring a principal in step: a peer's
/// answer was refused, or this node's own storage failed, which is no
/// peer's fault.
#[derive(Debug, thiserror::Error)]
pub enum FetchFault {
    /// A peer's patch did not verify.
    #[error("the peer's patch was refused: {0}")]
    Peer(#[from] cyphr_net::PeerFailure),
    /// The peer attests a head this node neither holds nor could bind to
    /// the line it was served.
    #[error("a head of the peer is not held: {head}")]
    HeadNotHeld {
        /// The head the peer states.
        head: String,
    },
    /// The tip this node holds after applying is not the one the peer
    /// attests.
    #[error(
        "the resulting tip is not the one the peer attests: entries were withheld or substituted"
    )]
    TipNotAttested,
    /// This node's storage failed.
    #[error("local storage: {0}")]
    Local(#[from] cyphr_storage::engine::EngineError),
}

/// Ask every peer for the naked revokes of `keys`, as a full pull's last
/// step does, and record what verified.
async fn probe_revokes(state: &Arc<AppState>, pinned: &[Pinned<'_>], keys: &[TaggedDigest]) {
    let mut seen = BTreeSet::new();
    let mut revoked = Vec::new();
    for Pinned { peer, connector } in pinned {
        match verified_revokes(*connector, &peer.url, keys).await {
            Ok((found, _rejected)) => {
                revoked.extend(found.into_iter().filter(|r| seen.insert(r.tmb.to_b64())));
            },
            Err(err) => debug!(peer = %peer.url, %err, "gossip: revoke probe failed"),
        }
    }
    record_revokes(state, &revoked).await;
}

/// The chain the engine stores, as a resumed record's store.
struct StoredChain {
    state: Arc<AppState>,
    principal_id: PrincipalGenesis,
}

impl ChainSource for StoredChain {
    fn first(
        &self,
        count: usize,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<PatchEntry>, String>> + Send + '_>> {
        Box::pin(async move {
            let last = u64::try_from(count.saturating_sub(1)).map_err(|e| e.to_string())?;
            let stored = self
                .state
                .engine
                .get_patch(&self.principal_id, None, Some(last))
                .await
                .map_err(|e| e.to_string())?;
            Ok(patch_entries(&stored))
        })
    }
}

/// A record of `principal_id` at the engine's tip, opened over the
/// engine's verified state of it (`StorageEngine::at_tip`): no commit is
/// replayed here, whether or not a peer answers.
async fn open_record(
    state: &Arc<AppState>,
    principal_id: &PrincipalGenesis,
) -> Result<Record, RoundError> {
    let at_tip = state
        .engine
        .at_tip(principal_id)
        .await?
        .ok_or(RoundError::Empty)?;
    let store = Arc::new(StoredChain {
        state: Arc::clone(state),
        principal_id: principal_id.to_owned(),
    });
    Ok(Record::resume(
        principal_id,
        at_tip.detach().await?,
        system_clock,
        store,
    )?)
}

fn patch_entries(stored: &cyphr_storage::engine::PatchResponse) -> Vec<PatchEntry> {
    stored
        .entries
        .iter()
        .map(|e| PatchEntry {
            sequence: e.commit.sequence,
            bundle: Ok(e.bundle.clone()),
        })
        .collect()
}

/// Store the chains of the embedded principals a round located, each
/// verified to have held the PR its embedder commits ([`Anchor::HeldPr`]).
/// A chain the store refuses is logged and left out: the embedder's commit
/// that needs it then fails closed, as any commit by an unknown key does. A
/// store fault ends the round, as it ends the verifier CLI's.
async fn store_embedded(state: &Arc<AppState>, located: &[Record]) -> Result<(), RoundError> {
    for record in located {
        let commits: Vec<cyphr::replay::CommitBundle> = record
            .bundles_since(0)
            .iter()
            .filter_map(|b| b.as_commit().cloned())
            .collect();
        let Some(opener) = commits.first().and_then(|first| opener_of(first).ok()) else {
            continue;
        };
        let answers = state
            .engine
            .store_located(record.principal_id(), opener, &commits)
            .await;
        for answer in answers.commits {
            match answer.result {
                Ok(_) => {
                    info!(member = %record.principal_id(), "gossip: stored an embedded principal's commit")
                },
                Err(err) if err.is_store_fault() => return Err(RoundError::Store(err)),
                Err(err) => refused(
                    record.principal_id(),
                    &err,
                    "gossip: embedded commit not stored",
                ),
            }
        }
    }
    Ok(())
}

/// What a round may spend following the embedded principals of a principal,
/// from `[limits]`: the members it locates, and the visits one follow takes.
fn embed_limits(limits: &crate::config::LimitsConfig) -> (usize, usize) {
    let as_usize = |n: std::num::NonZeroU64| usize::try_from(n.get()).unwrap_or(usize::MAX);
    (
        as_usize(limits.max_embed_located),
        as_usize(limits.max_embed_visits),
    )
}

async fn round_principal(
    state: &Arc<AppState>,
    pinned: &[Pinned<'_>],
    principal_id: &PrincipalGenesis,
) -> Result<KeyMemo, RoundError> {
    let store = server_store(state);
    let (max_located, budget) = embed_limits(&state.config.limits);
    let mut record = open_record(state, principal_id)
        .await?
        .with_follow_budget(budget);
    let tip = record.tip().ok_or(RoundError::Empty)?;
    // The engine's verified revokes are not part of the state the record
    // resumed over: its keys' cutoffs are read from the store first, so a
    // key the engine already holds dead is not asked about again and does
    // not authorize.
    record.load_cutoffs(&store).await?;
    let memo = KeyMemo {
        tip: tip.commit_id,
        keys: record.unrevoked_keys(),
    };
    let mark = record.log_len();

    // Every peer is pinned, and every answer it gives that a verdict reads
    // is a statement its principal signed: a peer whose answer does not
    // verify is refused for the round by the pull itself, and nothing from
    // it is applied.
    let dialled = pull_peers(pinned);
    // A commit signed through an embedded principal replays against the tip
    // the round pulls of that principal (SPEC 10.7); what it located is
    // stored beside the embedder, as the verifier CLI stores it.
    let mut tips = GossipTips::new(&dialled, &store, system_clock, max_located);
    let report = pull_with(&mut record, &dialled, &store, &mut tips).await;
    let located = tips.into_located();
    for outcome in &report.peers {
        debug!(principal = %principal_id, peer = %outcome.peer, standing = ?outcome.standing, "gossip: pulled");
    }

    // The pull has already written each verified revoke through the store
    // (SPEC 6.4, 15.7.1), so a dead key's later commits served in this same
    // round are refused.

    for fork in &report.forks {
        warn!(principal = %principal_id, height = fork.height, commits = ?fork.commits, "gossip: principal fork");
    }
    // The engine refuses a rival as a tip but retains it as a branch (I2: a
    // fork is evidence, never merged), and accepts a forked peer's later
    // commits only if they verify (SPEC 15.8).
    let offered = branch_bundles(&record, &report, &dialled, &store).await;
    let mut served = Vec::new();
    for peer in &dialled {
        if let Some(offer) = peer_resync_offer(state, peer, principal_id).await {
            served.push(offer);
        }
    }
    let resyncs: Vec<ResyncOffer<'_>> = served
        .iter()
        .map(|(pops, chain)| ResyncOffer { pops, chain })
        .collect();
    // The engine admits a commit signed by an embedded principal's key only
    // against the tip it holds of that principal, so those go in first.
    store_embedded(state, &located).await?;
    let since = record.bundles_since(mark);
    let answers = state
        .engine
        .ingest_pulled(
            principal_id,
            &PulledOffer {
                genesis: None,
                commits: &since
                    .iter()
                    .filter_map(|b| b.as_commit().cloned())
                    .collect::<Vec<_>>(),
                actions: &since
                    .iter()
                    .filter_map(|b| b.as_actions().cloned())
                    .collect::<Vec<_>>(),
                branches: &offered
                    .iter()
                    .map(|b| b.decoded().clone())
                    .collect::<Vec<_>>(),
                resyncs: &resyncs,
            },
        )
        .await;
    for answer in &answers.commits {
        match &answer.result {
            Ok(_) => info!(principal = %principal_id, "gossip: stored a verified commit"),
            // The principal may have advanced here since the round began
            // (a client's push): the engine refuses what it already holds.
            Err(err) => refused(principal_id, err, "gossip: commit not stored"),
        }
    }
    for answer in &answers.actions {
        match &answer.result {
            Ok(_) => info!(principal = %principal_id, "gossip: stored verified actions"),
            Err(err) => refused(principal_id, err, "gossip: actions not stored"),
        }
    }
    for answer in &answers.branches {
        match (&answer.result, answer.paired) {
            (Ok(_), false) => info!(principal = %principal_id, "gossip: a branch commit adopted"),
            (Ok(_), true) => info!(principal = %principal_id, "gossip: a branch pair adopted"),
            (Err(err), false) => refused(principal_id, err, "gossip: branch commit answered"),
            (Err(err), true) => refused(principal_id, err, "gossip: branch pair answered"),
        }
    }
    for answer in &answers.resyncs {
        match answer {
            Ok(receipt) if receipt.promoted => {
                info!(principal = %principal_id, "a resync proof made its line the chain");
            },
            Ok(receipt) if receipt.stored => {
                info!(principal = %principal_id, "a resync proof stored")
            },
            Ok(_) => {},
            Err(err) => refused(principal_id, err, "resync proof answered"),
        }
    }
    state.metrics.gossip_replayed(record.replayed());
    Ok(memo)
}

/// The resync proofs `connector`'s peer holds for `principal_id` that this
/// server does not (by root and signer), each as the `{pay, sig}` coz it was served in.
pub(crate) async fn fresh_resyncs<C: Connector>(
    state: &AppState,
    peer: &str,
    connector: &C,
    principal_id: &PrincipalGenesis,
) -> Vec<serde_json::Value> {
    let served = match fetch_resyncs(connector, principal_id).await {
        Ok(served) => served,
        Err(err) => {
            debug!(%peer, %err, "resync proofs not fetched");
            return Vec::new();
        },
    };
    // A proof is identified by its root and signer: another signer's proof
    // on a held root is a new proof.
    let held: BTreeSet<(String, String)> = state
        .engine
        .resyncs(principal_id)
        .await
        .unwrap_or_default()
        .iter()
        .map(|held| (held.resync.id.clone(), held.resync.tmb.to_b64()))
        .collect();
    served
        .into_iter()
        .filter(|coz| {
            cyphr::resync::parse_resync(coz)
                .is_ok_and(|proof| !held.contains(&(proof.id, proof.tmb.to_b64())))
        })
        .collect()
}

/// Fetch the pinned `peer`'s resync proofs for `principal_id` and, when it
/// holds any this server lacks, its chain as its principal signed it: what
/// the engine is offered
/// ([`StorageEngine::ingest_pulled`](cyphr_storage::engine::StorageEngine::ingest_pulled)).
/// The engine verifies the proofs and the commits itself.
async fn peer_resync_offer(
    state: &AppState,
    peer: &PinnedPeer<'_, HttpConnector>,
    principal_id: &PrincipalGenesis,
) -> Option<(Vec<serde_json::Value>, Vec<cyphr::replay::CommitBundle>)> {
    let pops = fresh_resyncs(state, &peer.peer.url, peer.connector, principal_id).await;
    if pops.is_empty() {
        return None;
    }
    let patch = match peer_patch(peer, principal_id, None, &server_store(state), system_clock).await
    {
        Ok(patch) => patch,
        Err(err) => {
            debug!(peer = %peer.peer.url, %err, "gossip: chain for a resync proof not fetched");
            return None;
        },
    };
    let chain: Vec<cyphr::replay::CommitBundle> = patch
        .entries
        .iter()
        .map_while(|e| e.bundle.as_ref().ok().map(|b| b.decoded().clone()))
        .collect();
    Some((pops, chain))
}

/// Log the engine's answer to a commit gossip handed it. Most answers are
/// refusals of what the node already holds, which are routine; a failed
/// sync is not: the engine refuses every write until restart.
fn refused(principal_id: &PrincipalGenesis, err: &cyphr_storage::engine::EngineError, what: &str) {
    if matches!(err, cyphr_storage::engine::EngineError::DurabilityLost(_)) {
        error!(principal = %principal_id, %err, "{what}: the record is not durable");
    } else {
        debug!(principal = %principal_id, %err, "{what}");
    }
}

/// Record each verified naked revoke in the engine (SPEC 6.4), at this
/// node's own receipt time, never the relayer's (#203). A revoke the engine
/// refuses is logged and skipped. Gossip and a witness's sync both record
/// through this.
pub(crate) async fn record_revokes(state: &AppState, revoked: &[cyphr_net::RevokedKey]) {
    for revoked in revoked {
        let recorded = match serde_json::to_vec(&revoked.envelope) {
            Ok(envelope) => crate::revoke::record_revoke(state, &revoked.tmb, &envelope).await,
            Err(e) => Err(crate::error::AppError::internal(format!(
                "the revoke is not serializable: {e}"
            ))),
        };
        if let Err(err) = recorded {
            warn!(tmb = %revoked.tmb.to_b64(), %err, "naked revoke not recorded");
        }
    }
}

// ========================================================================
// The ingest core's other half: fetch a principal from a peer, check it
// ========================================================================

/// Fetch `principal_id` from the pinned `peer` and apply it: the whole
/// chain from genesis, for a principal this node holds nothing of, so there
/// is no record to resume. The patch's statement must be one the peer's
/// principal signed, checked strictly before any entry is decoded. The
/// engine binds the id to the genesis the first commit discloses, as it
/// does for a push, and the tip the patch attests must be the one this node
/// holds after applying.
///
/// Returns the number of commits applied.
async fn fetch_unheld(
    state: &Arc<AppState>,
    peer: &PinnedPeer<'_, HttpConnector>,
    principal_id: &PrincipalGenesis,
) -> Result<usize, FetchFault> {
    let patch = peer_patch(peer, principal_id, None, &server_store(state), system_clock).await?;
    apply_fetched(state, peer, principal_id, patch).await
}

/// Apply a verified patch of `principal_id` fetched from `peer`, and check
/// the tip it attests against the one this node then holds.
async fn apply_fetched(
    state: &Arc<AppState>,
    peer: &PinnedPeer<'_, HttpConnector>,
    principal_id: &PrincipalGenesis,
    patch: cyphr_net::VerifiedPatch,
) -> Result<usize, FetchFault> {
    // In Error `entries` ends with the canonical branch, which is handled
    // with the others below. The counts come off the wire: a peer
    // overstating the canonical branch must not wrap the subtraction.
    let common_len = patch.entries.len().saturating_sub(
        patch
            .fork
            .iter()
            .flat_map(|f| &f.branches)
            .find(|b| b.canonical)
            .map_or(0, |b| b.entries.len()),
    );
    let commits: Vec<cyphr::replay::CommitBundle> = patch
        .entries
        .iter()
        .take(common_len)
        .filter_map(|e| match &e.bundle {
            Ok(bundle) => Some(bundle.decoded().clone()),
            Err(defect) => {
                warn!(principal = %principal_id, sequence = e.sequence, ?defect, "patch entry undecodable; skipping");
                None
            },
        })
        .collect();
    // Each branch's entries as positions among the branch bundles offered
    // below: a head the caps refuse is bound to the bytes of its branch's
    // last entry and to the answers to those entries.
    let mut branches: Vec<cyphr::replay::CommitBundle> = Vec::new();
    let mut branch_at: Vec<(String, Vec<usize>)> = Vec::new();
    for branch in patch.fork.iter().flat_map(|f| &f.branches) {
        let mut positions = Vec::new();
        for entry in &branch.entries {
            match &entry.bundle {
                Ok(bundle) => {
                    positions.push(branches.len());
                    branches.push(bundle.decoded().clone());
                },
                Err(defect) => {
                    warn!(principal = %principal_id, ?defect, "branch entry undecodable; skipping");
                },
            }
        }
        branch_at.push((branch.head.clone(), positions));
    }

    // The peer's verified revokes of the keys these commits name go to the
    // engine first, so its admission refuses what a dead key signed after
    // its death (SPEC 6.4).
    let mut keys: Vec<TaggedDigest> = Vec::new();
    for named in commits
        .iter()
        .chain(&branches)
        .flat_map(cyphr::replay::CommitBundle::named_keys)
    {
        if !keys.contains(&named) {
            keys.push(named);
        }
    }
    match verified_revokes(peer.connector, &peer.peer.url, &keys).await {
        Ok((found, _)) => record_revokes(state, &found).await,
        Err(err) => debug!(principal = %principal_id, %err, "revokes not fetched"),
    }

    // Resync proofs: a fork the peer resolved by proof, which no commit
    // shows, resolves here before the tip is compared.
    let pops = fresh_resyncs(state, &peer.peer.url, peer.connector, principal_id).await;
    let chain: Vec<cyphr::replay::CommitBundle> = patch
        .entries
        .iter()
        .filter_map(|e| e.bundle.as_ref().ok().map(|b| b.decoded().clone()))
        .collect();
    let resyncs = [ResyncOffer {
        pops: &pops,
        chain: &chain,
    }];
    let answers = state
        .engine
        .ingest_pulled(
            principal_id,
            &PulledOffer {
                genesis: None,
                commits: &commits,
                actions: &[],
                branches: &branches,
                resyncs: if pops.is_empty() { &[] } else { &resyncs },
            },
        )
        .await;
    let mut applied = 0;
    for answer in &answers.commits {
        match &answer.result {
            Ok(_) => applied += 1,
            Err(err) => refused(principal_id, err, "fetch: commit not stored"),
        }
    }
    let mut cap_refused: std::collections::HashSet<usize> = std::collections::HashSet::new();
    for (j, answer) in answers.branches.iter().enumerate() {
        if let Err(err) = &answer.result {
            refused(principal_id, err, "fetch: branch commit answered");
            if matches!(
                err,
                cyphr_storage::engine::EngineError::BranchLimit { .. }
                    | cyphr_storage::engine::EngineError::Errored { .. }
            ) {
                cap_refused.insert(j);
            }
        }
    }
    // A peer in Error attests heads, not a tip: this node must hold every
    // one, or have the line to it held to the cap, bound to the bytes of
    // its last entry (SPEC 15.7.1). The engine judges the binding.
    if let Some(held) = &patch.held {
        for head in &held.heads {
            let id = head.commit_id.to_string();
            let mut bound = false;
            for (declared, positions) in &branch_at {
                if *declared != id {
                    continue;
                }
                let line: Option<Vec<cyphr::state::TaggedDigest>> = positions
                    .iter()
                    .map(|&at| branches.get(at)?.commit_id(head.commit_id.alg()))
                    .collect();
                let Some(line) = line else { continue };
                let refused_by_cap: Vec<bool> = positions
                    .iter()
                    .map(|at| cap_refused.contains(at))
                    .collect();
                if state
                    .engine
                    .head_is_bound(principal_id, &head.commit_id, &line, &refused_by_cap)
                    .await?
                {
                    bound = true;
                    break;
                }
            }
            if !bound {
                return Err(FetchFault::HeadNotHeld {
                    head: id.to_string(),
                });
            }
        }
    }
    if let Some(report) = &patch.report {
        let resulting = state.engine.get_tip(principal_id).await?;
        let attested = resulting.as_ref().is_some_and(|tip| {
            report.sequence.checked_add(1) == Some(tip.commit_count)
                && tip.commit_id == report.commit_id.to_string()
        });
        if !attested {
            return Err(FetchFault::TipNotAttested);
        }
    }
    Ok(applied)
}

/// A read asked for `principal_id`: fetch it from the configured peers when
/// the setting says so (`[gossip] fetch_on_read`, on for a witness) and this
/// node does not hold it. A principal it holds is kept current by the gossip
/// timer, so a read of one makes no request to a peer; one it does not hold
/// is fetched from genesis, from the peers in order, stopping at the first
/// that yields it. A refusal or a failure leaves the local answer as it was.
pub(crate) async fn fetch_on_read(state: &Arc<AppState>, principal_id: &PrincipalGenesis) {
    if !state.config.fetches_on_read() {
        return;
    }
    match state.engine.get_tip(principal_id).await {
        Ok(None) => fetch_from_peers(state, principal_id).await,
        Ok(Some(_)) => {},
        // The read itself looks the principal up and answers the same fault.
        Err(err) => {
            warn!(principal = %principal_id, %err, "fetch on read: local tip lookup failed")
        },
    }
}

/// The fetch a read triggers, whatever `fetch_on_read` says: bring
/// `principal_id` in step with the configured peers, as one gossip round
/// does for a held principal and a fetch from genesis does for one that is
/// not held.
pub async fn fetch_from_peers(state: &Arc<AppState>, principal_id: &PrincipalGenesis) {
    if let Err(why) = try_fetch_from_peers(state, principal_id).await {
        warn!(principal = %principal_id, %why, "fetch from peers: refused");
    }
}

/// [`fetch_from_peers`], answering why a peer was refused: the patch of a
/// peer in Error, whose signed held statement attests heads, is applied and
/// each head must be held, or bound to the capped line the peer served (the
/// engine's `head_is_bound`); otherwise the peer is refused.
///
/// # Errors
///
/// The reason a peer's answer was refused.
pub async fn try_fetch_from_peers(
    state: &Arc<AppState>,
    principal_id: &PrincipalGenesis,
) -> Result<(), FetchFault> {
    let peers = peers_of(state);
    let pinned = pin_peers(state, &peers).await;
    let dialled = pull_peers(&pinned);
    let store = server_store(state);
    let mut refusal = None;
    match state.engine.get_tip(principal_id).await {
        Ok(Some(_)) => {
            if let Err(err) = round_principal(state, &pinned, principal_id).await {
                debug!(principal = %principal_id, %err, "fetch on read: round skipped");
            }
            for peer in &dialled {
                // A peer that states a head this node still lacks after the
                // round (one in Error, whose branches the caps hold) is
                // fetched and bound.
                let Ok(Some(Attested { value: heads, .. })) =
                    peer_heads(peer, principal_id, &store, system_clock).await
                else {
                    continue;
                };
                if !lacks_a_head(state, principal_id, &heads).await {
                    continue;
                }
                if let Err(why) = fetch_unheld(state, peer, principal_id).await {
                    refusal = Some(why);
                }
            }
        },
        Ok(None) => {
            for peer in &dialled {
                match fetch_unheld(state, peer, principal_id).await {
                    Ok(_) => return Ok(()),
                    Err(why) => {
                        warn!(principal = %principal_id, peer = %peer.peer.url, %why, "fetch on read: refused");
                        refusal = Some(why);
                    },
                }
            }
        },
        Err(err) => return Err(err.into()),
    }
    refusal.map_or(Ok(()), Err)
}

/// Whether the peer's stated `heads` name a commit this node does not hold.
async fn lacks_a_head(
    state: &AppState,
    principal_id: &PrincipalGenesis,
    heads: &PeerHeads,
) -> bool {
    for head in heads.tips() {
        if !state
            .engine
            .holds_commit(principal_id, head)
            .await
            .unwrap_or(false)
        {
            return true;
        }
    }
    false
}
