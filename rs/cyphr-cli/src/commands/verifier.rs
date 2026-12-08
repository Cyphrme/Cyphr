//! The verifier: `verify`, `watch`, `audit` and `gossip export|import`.
//!
//! All of them are one round of the pull step ([`cyphr_net::pull`])
//! over a peer set (HTTP peers, or a bundle file served as peers), against
//! a record rebuilt from the local store. What the pull returns is what is
//! persisted (new commits, rival branches and naked revokes into the store;
//! peers and forks into the [`state`](crate::state) file) and printed. No
//! verdict rule lives here: classification is the pull step's, and whether
//! a fork stands, which heads are live and who settled a fork are the
//! store's [`assess`](cyphr_storage::engine::StorageEngine::assess), the
//! rule a peer applies, over the branches this verifier holds as a peer
//! holds them.
//!
//! What a verdict claims is bounded by what was seen: Active means no fork
//! was seen among the peers that answered this round, not that no fork
//! exists. A peer that lists a single branch head is not asked for
//! evidence, and a peer's evidence is read only up to a fixed number of
//! items, so a peer that pads its list with items that do not verify can
//! push a real fork past what is read.

use std::sync::Arc;
use std::time::Duration;

use coz::Thumbprint;
use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::principal::system_clock;
use cyphr::replay::{ActionBundle, Bundle, CommitBundle, CommitWire, WireBundle};
use cyphr::resync::Resync;
use cyphr::revoke::Cutoff;
use cyphr::{Key, PrincipalGenesis, Tip, TipSource};
use cyphr_net::gossip::{PinError, Pinned, VerifierStore};
use cyphr_net::{
    Anchor, BundleError, DEFAULT_MAX_LOCATED, ExchangeBundle, GossipTips, HttpConnector,
    HttpOptions, PatchFailure, PeerAddr, PeerFailure, PeerStanding, PinnedPeer, PullReport, Record,
    branch_bundles, branch_lines, fetch_resyncs, import_bundle, opener_of, peer_patch, pin,
    pull_with,
};
use cyphr_storage::Genesis;
use cyphr_storage::blob::BlobStore;
use cyphr_storage::engine::{
    Advance, Assessment, Consensus, EngineError, ForkView, HeldPosition, PulledOffer, Recovery,
    ResyncOffer, Review, StorageEngine,
};
use cyphr_storage::index::{Indexer, IndexerWrite};
use serde_json::{Value, json};

use super::common::{
    CliStorageEngine, block_on, current_timestamp, labelled_held, labelled_key,
    parse_or_create_store, parse_store, raw_chain, store_path,
};
use crate::choices::Choices;
use crate::keystore::KeyBackend;
use crate::net::PeerError;
use crate::state::{PeerSeen, PrincipalState, RecoveryChoice, VerifierState, path_for};
use crate::{Cli, Error, Exit, OutputFormat};

/// The CLI's verifier state: the engine beside the state file, behind the
/// network library's [`VerifierStore`]. The logic is the engine's (pins and
/// positions are records its index names, as deaths and resync proofs are);
/// this converts types and errors and nothing else.
pub struct CliStore<B, I, S: cyphr::eml::Storage = cyphr::eml::MemoryStorage> {
    engine: Arc<StorageEngine<B, I, S>>,
}

impl<B, I, S: cyphr::eml::Storage> CliStore<B, I, S> {
    /// The store over `engine`.
    #[must_use]
    pub fn new(engine: Arc<StorageEngine<B, I, S>>) -> Self {
        Self { engine }
    }
}

fn fault(err: EngineError) -> PinError {
    PinError::Store(err.to_string())
}

fn pinned_of(held: HeldPosition) -> Pinned {
    Pinned::new(held.pg, held.height, held.tip, held.latest_now)
}

fn held_of_pinned(pinned: &Pinned) -> HeldPosition {
    HeldPosition {
        pg: pinned.pg.clone(),
        height: pinned.height,
        tip: pinned.tip.clone(),
        latest_now: pinned.latest_now,
    }
}

impl<B, I, S> VerifierStore for CliStore<B, I, S>
where
    B: BlobStore + 'static,
    I: Indexer + IndexerWrite + 'static,
    S: cyphr::eml::Storage + 'static,
    StorageEngine<B, I, S>: Send + Sync,
{
    async fn pinned(&self, url: &str) -> Result<Option<Pinned>, PinError> {
        Ok(self.engine.pinned(url).await.map_err(fault)?.map(pinned_of))
    }

    async fn position(&self, pg: &PrincipalGenesis) -> Result<Option<Pinned>, PinError> {
        Ok(self
            .engine
            .position(pg)
            .await
            .map_err(fault)?
            .map(pinned_of))
    }

    async fn advance(
        &self,
        url: &str,
        from: Option<&Pinned>,
        to: &Pinned,
        evidence: &[u8],
    ) -> Result<(), PinError> {
        let from = from.map(held_of_pinned);
        match self
            .engine
            .advance_position(url, from.as_ref(), &held_of_pinned(to), evidence)
            .await
            .map_err(fault)?
        {
            Advance::Applied => Ok(()),
            Advance::Moved => Err(PinError::Moved {
                url: url.to_owned(),
            }),
        }
    }

    async fn forget(&self, url: &str) -> Result<(), PinError> {
        self.engine.forget_pin(url).await.map_err(fault)
    }

    async fn cutoff(&self, tmb: &Thumbprint) -> Result<Option<Cutoff>, PinError> {
        self.engine.cutoff_of(tmb).await.map_err(fault)
    }

    async fn note_death(
        &self,
        tmb: &Thumbprint,
        cutoff: Cutoff,
        envelope: &[u8],
    ) -> Result<(), PinError> {
        self.engine
            .note_revoke(tmb, envelope, cutoff)
            .await
            .map_err(fault)
    }

    async fn accepted(&self, pg: &PrincipalGenesis) -> Result<Vec<Resync>, PinError> {
        let held = self.engine.resyncs(pg).await.map_err(fault)?;
        Ok(held.into_iter().map(|h| h.resync).collect())
    }

    async fn accept(
        &self,
        pg: &PrincipalGenesis,
        proof: &Resync,
        envelope: &[u8],
        key: &Key,
    ) -> Result<(), PinError> {
        self.engine
            .record_resync(pg, proof, envelope, key)
            .await
            .map_err(fault)
    }

    async fn forks(&self, pg: &PrincipalGenesis) -> Result<Vec<Vec<u8>>, PinError> {
        self.engine.fork_items(pg).await.map_err(fault)
    }

    async fn note_fork(&self, pg: &PrincipalGenesis, item: &[u8]) -> Result<(), PinError> {
        self.engine.note_fork_item(pg, item).await.map_err(fault)
    }

    async fn fork_overflowed(&self, pg: &PrincipalGenesis) -> Result<bool, PinError> {
        self.engine.fork_overflowed(pg).await.map_err(fault)
    }

    async fn note_fork_overflow(&self, pg: &PrincipalGenesis) -> Result<(), PinError> {
        self.engine.note_fork_overflow(pg).await.map_err(fault)
    }

    async fn spend_challenge(&self, nonce: &str, _until: i64) -> Result<bool, PinError> {
        self.engine.spend_challenge(nonce).await.map_err(fault)
    }
}

/// The CLI's store over the engine it opens.
type Store = CliStore<
    cyphr_blob_fjall::FjallBlobStore,
    cyphr_index_fjall::FjallIndexer,
    cyphr_blob_fjall::storage_fjall::FjallStorage,
>;

/// Seconds a view may age before `verify` reports it as stale, absent a
/// choice.
const DEFAULT_FRESHNESS_SECS: u64 = 300;

/// What a run was told: the flags, with the choices file behind them.
pub struct Inputs<'a> {
    /// The identity (the principal's genesis, base64url).
    pub identity: &'a PrincipalGenesis,
    /// `--peer` flags.
    pub peers: &'a [String],
    /// `--anchor`.
    pub anchor: Option<&'a str>,
    /// `--choices`.
    pub choices: Option<&'a std::path::Path>,
    /// `--freshness-secs`.
    pub freshness: Option<u64>,
    /// `--max-embed-visits` and `--max-embed-located`.
    pub embed: crate::EmbedFlags,
}

fn emit(cli: &Cli, value: &Value, table: impl FnOnce()) -> crate::Result<()> {
    match cli.format {
        OutputFormat::Json => outln!("{}", serde_json::to_string_pretty(value)?),
        OutputFormat::Table => table(),
    }
    Ok(())
}

/// Everything a round needs that does not change during it.
struct Round<'a> {
    cli: &'a Cli,
    identity: &'a PrincipalGenesis,
    store: Arc<CliStorageEngine>,
    anchor: Anchor,
    anchor_value: String,
    anchor_source: &'static str,
    freshness: u64,
    /// What following the embedded principals may spend.
    embed: EmbedLimits,
}

/// What following the embedded principals of a principal may spend: the
/// members a round locates and the visits one follow takes.
#[derive(Clone, Copy)]
struct EmbedLimits {
    located: usize,
    visits: usize,
}

impl Default for EmbedLimits {
    fn default() -> Self {
        Self {
            located: DEFAULT_MAX_LOCATED,
            visits: cyphr::DEFAULT_BUDGET,
        }
    }
}

impl EmbedLimits {
    /// The flags, over the defaults.
    fn of(flags: &crate::EmbedFlags) -> Self {
        let defaults = Self::default();
        Self {
            located: flags.max_embed_located.unwrap_or(defaults.located),
            visits: flags.max_embed_visits.unwrap_or(defaults.visits),
        }
    }
}

/// The key a keystore entry holds, with its thumbprint computed from the
/// key and not from the entry's name.
fn keystore_key(keystore: &impl KeyBackend, name: &str) -> Option<Key> {
    let stored = keystore.public(name).ok()?;
    Key::from_pub_key(stored.alg, stored.pub_key).ok()
}

/// The refusal for an anchor that cannot tell chains apart.
fn anchor_rule(value: &str) -> Error {
    Error::AnchorRule(format!(
        "anchor `{value}` is not a genesis key this client can read or a genesis commit id; the \
         anchor is the genesis key or the genesis commit id, never the principal genesis alone \
         (one key set opened by different keys derives one PG)"
    ))
}

/// Choose the anchor: the flag or choices value when given (`pinned`),
/// else the genesis key the keystore holds (`trusted-genesis`), else the
/// opener the first commit held or offered discloses (`hint`).
fn choose_anchor(
    keystore: &impl KeyBackend,
    identity: &PrincipalGenesis,
    given: Option<&str>,
    first: Option<&WireBundle>,
) -> crate::Result<(Anchor, String, &'static str)> {
    let opener = first
        .and_then(|b| b.decode_commit().ok())
        .and_then(|b| opener_of(&b).ok());
    if let Some(value) = given {
        let typed = crate::labelled_digest(value).map_err(Error::AnchorRule)?;
        let bare = Base64UrlUnpadded::encode_string(typed.as_bytes());
        if let Some(key) = keystore_key(keystore, &bare)
            .or_else(|| opener.clone().filter(|k| k.tmb().to_b64() == bare))
        {
            let tmb = labelled_key(&key)?;
            return Ok((Anchor::GenesisKey(key), tmb, "pinned"));
        }
        // The principal genesis alone is no anchor.
        if value
            .parse::<PrincipalGenesis>()
            .is_ok_and(|pg| pg == *identity)
        {
            return Err(anchor_rule(value));
        }
        return Ok((
            Anchor::GenesisCommit(value.to_owned()),
            value.to_owned(),
            "pinned",
        ));
    }
    if let Some(key) = keystore_key(keystore, &super::common::keystore_name(identity)?) {
        let tmb = labelled_key(&key)?;
        return Ok((Anchor::GenesisKey(key), tmb, "trusted-genesis"));
    }
    match opener {
        Some(key) => {
            let tmb = labelled_key(&key)?;
            Ok((Anchor::GenesisKey(key), tmb, "hint"))
        },
        None => Err(Error::AnchorRule(format!(
            "no anchor for {identity}: name one with --anchor or the choices file, hold its \
             genesis key in the keystore, or import a bundle that carries its genesis commit"
        ))),
    }
}

impl<'a> Round<'a> {
    fn open(
        cli: &'a Cli,
        store: Arc<CliStorageEngine>,
        identity: &'a PrincipalGenesis,
        anchor_given: Option<&str>,
        freshness: u64,
        embed: EmbedLimits,
        offered_first: Option<&WireBundle>,
    ) -> crate::Result<Self> {
        let keystore = super::common::open_backend(cli)?;
        let local = block_on(raw_chain(&store, identity))??;
        let first = local.first().map(|c| &c.bundle).or(offered_first);
        let (anchor, anchor_value, anchor_source) =
            choose_anchor(&keystore, identity, anchor_given, first)?;
        Ok(Self {
            cli,
            identity,
            store,
            anchor,
            anchor_value,
            anchor_source,
            freshness,
            embed,
        })
    }

    /// The verifier's state (pins, positions, noted revokes, accepted
    /// proofs) in the local store.
    fn verifier(&self) -> Store {
        CliStore::new(Arc::clone(&self.store))
    }

    /// The record the local store holds, replayed from the anchor, with the
    /// cutoffs the store holds for its keys loaded: a verdict on a key's
    /// activity reflects every revoke this store has noted.
    async fn record(&self) -> crate::Result<Record> {
        let mut record = self.replayed().await?;
        record.load_cutoffs(&self.verifier()).await?;
        Ok(record)
    }

    /// The record the local store holds, replayed from the anchor.
    async fn replayed(&self) -> crate::Result<Record> {
        use cyphr_net::{ActionBundle, PatchEntry};
        let patch = if self.store.get_tip(self.identity).await?.is_some() {
            Some(self.store.get_patch(self.identity, None, None).await?)
        } else {
            None
        };
        let entries: Vec<PatchEntry> = patch
            .as_ref()
            .map(|p| {
                p.entries
                    .iter()
                    .enumerate()
                    .map(|(i, e)| PatchEntry {
                        sequence: i as u64,
                        bundle: Ok(e.bundle.clone()),
                    })
                    .collect()
            })
            .unwrap_or_default();
        let actions: Vec<ActionBundle> = patch
            .map(|p| {
                p.actions
                    .into_iter()
                    .map(|a| ActionBundle { blobs: Ok(a.blobs) })
                    .collect()
            })
            .unwrap_or_default();
        // A commit signed by an embedded principal's key replays through the
        // tip the store holds of that principal, as it was admitted.
        let mut tips = StoreTips {
            store: &self.store,
            identity: self.identity,
            failed: None,
        };
        let replayed = Record::from_entries_with(
            self.identity,
            self.anchor.clone(),
            system_clock,
            &entries,
            &actions,
            self.embed.visits,
            &mut tips,
        )
        .await;
        // A store that could not be read is the cause of a refusal it made
        // the replay give, so it is the error, not the refusal.
        if let Some(fault) = tips.failed {
            return Err(fault.into());
        }
        replayed.map_err(|e| {
            Error::InvalidArgument(format!(
                "the local history of {} does not replay from the anchor: {e}",
                self.identity
            ))
        })
    }

    /// Hand what the pull gathered to the store, which replays each bundle
    /// again and admits it, retains it as a branch, or refuses it, as a
    /// peer's store does ([`StorageEngine::ingest_pulled`]). A refusal is the
    /// store's answer, not a failure of this round (a commit it holds, or one
    /// refused in Error and kept as evidence); a storage fault is.
    async fn keep(
        &self,
        record: &Record,
        commits: &[Bundle],
        branches: &[CommitBundle],
        resyncs: &[ResyncOffer<'_>],
    ) -> crate::Result<()> {
        let genesis = match (&self.anchor, record.bundles_since(0).first()) {
            (_, None) => None,
            (Anchor::GenesisKey(key), Some(_)) => Some(Genesis::Implicit(key.clone())),
            (Anchor::GenesisCommit(_) | Anchor::HeldPr(_), Some(first)) => Some(Genesis::Implicit(
                first
                    .as_commit()
                    .ok_or_else(|| Error::InvalidArgument("the first bundle is no commit".into()))
                    .and_then(|c| opener_of(c).map_err(|e| Error::InvalidArgument(e.to_owned())))?,
            )),
        };
        self.offer(self.identity, genesis, commits, branches, resyncs)
            .await
    }

    /// Hand the store the embedded principals the pull located and verified
    /// (each held its committed PR, [`Anchor::HeldPr`]), before the
    /// embedder: the store admits a commit signed by an embedded
    /// principal's key only against the tip it holds of that principal.
    async fn keep_embedded(&self, located: &[Record]) -> crate::Result<()> {
        for record in located {
            let commits: Vec<CommitBundle> = record
                .bundles_since(0)
                .iter()
                .filter_map(|b| b.as_commit().cloned())
                .collect();
            let Some(first) = commits.first() else {
                continue;
            };
            let opener = opener_of(first).map_err(|e| Error::InvalidArgument(e.to_owned()))?;
            let answers = self
                .store
                .store_located(record.principal_id(), opener, &commits)
                .await;
            store_fault(answers)?;
        }
        Ok(())
    }

    async fn offer(
        &self,
        identity: &PrincipalGenesis,
        genesis: Option<Genesis>,
        commits: &[Bundle],
        branches: &[CommitBundle],
        resyncs: &[ResyncOffer<'_>],
    ) -> crate::Result<()> {
        let held = genesis.is_some();
        let (chain, data): (Vec<_>, Vec<_>) = commits.iter().partition(|b| b.as_commit().is_some());
        let chain: Vec<CommitBundle> = chain
            .into_iter()
            .filter_map(|b| b.as_commit().cloned())
            .collect();
        let data: Vec<ActionBundle> = data
            .into_iter()
            .filter_map(|b| b.as_actions().cloned())
            .collect();
        let answers = self
            .store
            .ingest_pulled(
                identity,
                &PulledOffer {
                    genesis: genesis.as_ref(),
                    commits: if held { &chain } else { &[] },
                    actions: if held { &data } else { &[] },
                    branches: if held { branches } else { &[] },
                    resyncs,
                },
            )
            .await;
        store_fault(answers)
    }
}

/// The store fault among the answers, if any: a proof or commit the store
/// refuses, a peer's bad one included, changes nothing; only a store fault
/// ends the round.
fn store_fault(answers: cyphr_storage::engine::PulledAnswers) -> crate::Result<()> {
    let faults = answers
        .commits
        .into_iter()
        .chain(answers.actions)
        .chain(answers.branches)
        .filter_map(|a| a.result.err())
        .chain(answers.resyncs.into_iter().filter_map(Result::err));
    match faults.into_iter().find(EngineError::is_store_fault) {
        Some(fault) => Err(fault.into()),
        None => Ok(()),
    }
}

fn standing_of(s: &PeerStanding) -> (&'static str, Option<String>) {
    match s {
        PeerStanding::Current => ("current", None),
        PeerStanding::Extended { .. } => ("extended", None),
        PeerStanding::Behind { .. } => ("behind", None),
        PeerStanding::Forked => ("forked", None),
        PeerStanding::Failed(f) => ("failed", Some(f.to_string())),
        // A standing this build does not know is not a clean one.
        _ => ("unknown", None),
    }
}

fn failure_kind(f: &PeerFailure) -> &'static str {
    match f {
        PeerFailure::Patch(PatchFailure::Unreachable(_)) => "unreachable",
        PeerFailure::Patch(PatchFailure::UnsupportedVersion { .. }) => "unknownversion",
        PeerFailure::Patch(PatchFailure::NonSuccess(_)) => "other",
        _ => "malformed",
    }
}

/// How a fork ended (SPEC 15.8): a chain continued past one branch.
struct Resolution {
    /// The fork commit the chain kept.
    kept: String,
    /// The fork commit it abandoned.
    abandoned: String,
    /// The key that settled the fork: the signer of the commit extending
    /// the kept one, or of the commit that removed the rival's signer;
    /// `None` when no commit did (a naked revoke).
    by: Option<String>,
}

/// Two commits over one `pre`, with the other branch kept as evidence: a
/// fork the store holds, read back from it.
struct HeldFork {
    /// The commit position both commits take.
    height: usize,
    /// The Principal Root both extend.
    pre: Option<String>,
    /// The two commit ids.
    commits: [String; 2],
    /// The commit the record does not follow.
    rival: CommitWire,
    /// When the store first held the rival, if it recorded it.
    first_seen: i64,
    /// Set once a chain continued past one branch.
    resolution: Option<Resolution>,
}

/// A naked revoke the store holds for a key of the principal.
struct HeldRevoke {
    /// The revoked key.
    tmb: String,
    /// The `rvk` the revoke declared.
    rvk: i64,
    /// The signed envelope, so the verifier can serve it on.
    envelope: Value,
}

/// How the store's [`Assessment`] reads the contest holding `commits`:
/// resolved once it settled, and unresolved again should it stand once
/// more.
fn resolution_of(
    commits: &[String; 2],
    assessed: &Assessment,
    principal: &super::common::CliPrincipal,
) -> crate::Result<Option<Resolution>> {
    let Some(contest) = assessed
        .forks
        .iter()
        .find(|c| commits.iter().all(|id| c.commits.contains(id)))
    else {
        return Ok(None);
    };
    let Some(kept) = contest.kept.clone() else {
        return Ok(None);
    };
    let Some(side) = commits.iter().find(|c| **c != kept) else {
        return Ok(None);
    };
    // The tip of the abandoned branch: what a holder of it served as its
    // head, not where it parted from the kept one.
    let abandoned = contest
        .abandoned
        .get(side)
        .and_then(|tips| tips.first())
        .unwrap_or(side)
        .clone();
    Ok(Some(Resolution {
        kept,
        abandoned,
        by: contest
            .by
            .as_deref()
            .map(|tmb| labelled_held(principal, tmb))
            .transpose()?,
    }))
}

/// The forks and naked revokes the store holds for the principal, read
/// back from the engine (the one store): each contest of its assessment
/// paired with the retained rival's bundle, and each key the principal ever
/// held that has a revoke record.
async fn held_of(round: &Round<'_>) -> crate::Result<(Vec<HeldFork>, Vec<HeldRevoke>)> {
    let assessed = round.store.assess(round.identity).await?;
    let (_, evidence) = round.store.fork_evidence(round.identity).await?;
    let record = round.record().await?;
    let mut forks = Vec::new();
    for contest in assessed.forks.iter().filter(|c| c.commits.len() >= 2) {
        let Some(alg) = contest
            .commits
            .first()
            .and_then(|c| c.parse::<cyphr::state::TaggedDigest>().ok())
            .map(|d| d.alg())
        else {
            continue;
        };
        // Each retained rival at this position names the fork's other side:
        // the kept commit, or while the fork stands the canonical one.
        for found in evidence.iter().filter(|e| e.sequence == contest.sequence) {
            let Some(rival) = found
                .rival
                .decoded()
                .commit_id(alg)
                .map(|id| id.to_string())
                .filter(|id| contest.commits.contains(id))
            else {
                continue;
            };
            let reference = contest
                .kept
                .clone()
                .filter(|k| *k != rival)
                .or_else(|| contest.commits.iter().find(|c| **c != rival).cloned());
            let Some(reference) = reference else { continue };
            let commits = [reference, rival];
            forks.push(HeldFork {
                height: usize::try_from(contest.sequence).unwrap_or(usize::MAX),
                pre: contest.pre.clone(),
                resolution: match record.principal() {
                    Some(principal) => resolution_of(&commits, &assessed, principal)?,
                    None => None,
                },
                commits,
                rival: found.rival.clone(),
                first_seen: found.rival_seen,
            });
        }
    }
    let mut revoked = Vec::new();
    for tmb in record
        .principal()
        .map(|p| p.ever_held_keys())
        .unwrap_or_default()
    {
        if let Some(held) = round.store.revoke_of(&tmb).await? {
            let labelled = record
                .principal()
                .and_then(|p| p.held_tmb_tagged(&tmb))
                .ok_or_else(|| {
                    Error::InvalidArgument(format!("{} is no held key", tmb.to_b64()))
                })?;
            revoked.push(HeldRevoke {
                rvk: held.revoke.rvk,
                tmb: labelled.to_string(),
                envelope: serde_json::from_slice(&held.envelope)?,
            });
        }
    }
    Ok((forks, revoked))
}

/// What a round gathered before it is kept and described: the record the
/// pull moved, and what the peers served beside the chain.
struct Gathered {
    pulled: Record,
    mark: usize,
    held_before: usize,
    report: PullReport,
    branches: Vec<CommitBundle>,
    resyncs: Vec<(Vec<Value>, Vec<WireBundle>)>,
    /// The embedded principals the pull located, each with its record.
    embedded: Vec<Record>,
}

/// The tips of embedded principals the verifier's store holds, for the
/// replay of the principal `identity` that embeds them (SPEC 10.7). A store
/// that cannot be read gives no tip, which authorizes nothing, and the first
/// such fault is kept in `failed` for the caller to return.
struct StoreTips<'a> {
    store: &'a CliStorageEngine,
    identity: &'a PrincipalGenesis,
    failed: Option<EngineError>,
}

impl TipSource for StoreTips<'_> {
    async fn tip(&mut self, member: &str) -> Option<Tip> {
        match self.store.embedded_tip(member, self.identity).await {
            Ok(tip) => tip,
            Err(fault) => {
                self.failed.get_or_insert(fault);
                None
            },
        }
    }
}

/// A URL that could not be pinned for the round, and why; `version` is set
/// when the reason is an envelope version this build does not read, as
/// `(found, supported)`.
struct Prefailed {
    url: String,
    why: String,
    version: Option<(u64, u64)>,
}

impl Prefailed {
    fn of(url: &str, why: String, version: Option<(u64, u64)>) -> Self {
        Self {
            url: url.to_owned(),
            why,
            version,
        }
    }
}

/// One round of the pull step over pinned `peers`, persisted and described.
async fn pull_round(
    round: &Round<'_>,
    peers: &[PinnedPeer<'_, HttpConnector>],
    prefailed: &[Prefailed],
) -> crate::Result<Value> {
    let store = round.verifier();
    let mut pulled = round.record().await?;
    let mark = pulled.log_len();
    let held_before = pulled.tip().map_or(0, |t| t.commits);
    // The pull notes each verified revoke in the store at this verifier's
    // clock, where the store refuses a dead key's commits at admission and
    // judges forks by them.
    let mut tips = GossipTips::new(peers, &store, system_clock, round.embed.located);
    let report = pull_with(&mut pulled, peers, &store, &mut tips).await;
    let embedded = tips.into_located();
    let branches = branch_bundles(&pulled, &report, peers, &store)
        .await
        .into_iter()
        .map(|w| w.decoded().clone())
        .collect();
    // Resync proofs (SPEC 15.8 item 2) move no head, so a pull never shows
    // one: the peers' are fetched and offered to the store with the peer's
    // chain as its principal signed it, which verifies each, and the
    // verdict below reads them.
    let mut resyncs: Vec<(Vec<Value>, Vec<WireBundle>)> = Vec::new();
    for peer in peers {
        let Ok(pops) = fetch_resyncs(peer.connector, round.identity).await else {
            continue;
        };
        if pops.is_empty() {
            continue;
        }
        let Ok(patch) = peer_patch(peer, round.identity, None, &store, system_clock).await else {
            continue;
        };
        let chain: Vec<WireBundle> = patch
            .entries
            .into_iter()
            .map_while(|e| e.bundle.ok().map(CommitWire::into_wire))
            .collect();
        resyncs.push((pops, chain));
    }
    let names: Vec<String> = peers.iter().map(|p| p.peer.url.clone()).collect();
    settle(
        round,
        Gathered {
            pulled,
            mark,
            held_before,
            report,
            branches,
            resyncs,
            embedded,
        },
        &names,
        prefailed,
    )
    .await
}

/// A round over an exchange file: each chain in it compared with the record
/// as a peer's is, its revokes verified as a peer's are. An `Err` of the
/// store is no verdict: the round stops with the record and reports the
/// fault, and prints no standing.
async fn import_round(round: &Round<'_>, bundle: &ExchangeBundle) -> crate::Result<Value> {
    let store = round.verifier();
    let mut pulled = round.record().await?;
    let mark = pulled.log_len();
    let held_before = pulled.tip().map_or(0, |t| t.commits);
    let report = import_bundle(&mut pulled, bundle, &store).await?;
    let branches = branch_lines(&report)
        .into_iter()
        .flat_map(|line| line.bundles)
        .map(|w| w.decoded().clone())
        .collect();
    let names = vec![cyphr_net::BUNDLE_PEER.to_owned()];
    settle(
        round,
        Gathered {
            pulled,
            mark,
            held_before,
            report,
            branches,
            resyncs: Vec::new(),
            embedded: Vec::new(),
        },
        &names,
        &[],
    )
    .await
}

/// Persist what a round gathered and describe the standing it reached.
async fn settle(
    round: &Round<'_>,
    gathered: Gathered,
    names: &[String],
    prefailed: &[Prefailed],
) -> crate::Result<Value> {
    let Gathered {
        pulled,
        mark,
        held_before,
        report,
        branches,
        resyncs: served,
        embedded,
    } = gathered;
    let state_path = path_for(store_path(round.cli)?);
    let mut state = VerifierState::load(&state_path)?;
    let now = current_timestamp();
    let commits = pulled.bundles_since(mark).to_vec();
    let resyncs: Vec<ResyncOffer<'_>> = served
        .iter()
        .map(|(pops, chain)| ResyncOffer { pops, chain })
        .collect();
    round.keep_embedded(&embedded).await?;
    round.keep(&pulled, &commits, &branches, &resyncs).await?;

    let answered: Vec<&str> = report
        .peers
        .iter()
        .filter(|o| !matches!(o.standing, PeerStanding::Failed(_)))
        .map(|o| o.peer.as_str())
        .collect();
    let mut failures: Vec<(String, String, &'static str)> = prefailed
        .iter()
        .map(|p| {
            let kind = if p.version.is_some() {
                "unknownversion"
            } else {
                "other"
            };
            (p.url.clone(), p.why.clone(), kind)
        })
        .collect();
    failures.extend(report.peers.iter().filter_map(|o| match &o.standing {
        PeerStanding::Failed(f) => Some((o.peer.clone(), f.to_string(), failure_kind(f))),
        _ => None,
    }));
    if answered.is_empty() {
        return Err(no_answer(names, &failures, &report, prefailed));
    }
    // What the store holds now, branches kept as a peer keeps them: its
    // canonical chain is the record, and its assessment the verdict.
    let record = round.record().await?;
    let assessed = round.store.assess(round.identity).await?;
    let tip = record
        .tip()
        .ok_or_else(|| Error::EmptyHistory(round.identity.to_string()))?;

    let entry = state
        .principals
        .entry(round.identity.clone())
        .or_insert_with(PrincipalState::default);
    for o in &report.peers {
        let (standing, detail) = standing_of(&o.standing);
        let answered_at = (standing != "failed")
            .then_some(now)
            .or_else(|| entry.peers.get(&o.peer).and_then(|p| p.answered_at));
        entry.peers.insert(
            o.peer.clone(),
            PeerSeen {
                answered_at,
                asked_at: now,
                standing: standing.to_owned(),
                detail,
            },
        );
    }
    for (peer, why, _) in &failures {
        entry.peers.entry(peer.clone()).or_insert(PeerSeen {
            answered_at: None,
            asked_at: now,
            standing: "failed".into(),
            detail: Some(why.clone()),
        });
    }
    entry.last_pull_at = Some(now);
    entry.commits_high = entry.commits_high.max(tip.commits);
    let (forks, revoked) = held_of(round).await?;

    let added = tip.commits.saturating_sub(held_before);
    let unresolved: Vec<&HeldFork> = forks.iter().filter(|f| f.resolution.is_none()).collect();
    let resolved: Vec<&HeldFork> = forks.iter().filter(|f| f.resolution.is_some()).collect();
    let mut evidence: Vec<Value> = unresolved
        .iter()
        .map(|f| {
            json!({"kind": "principal_fork", "height": f.height, "pre": f.pre,
                "commits": f.commits, "first_seen": f.first_seen})
        })
        .collect();
    // SPEC 15.8: the abandoned branch is discarded, "retaining it only as
    // proof of error". The verifier holds that proof verified, so it is
    // reported from its own record, not only while a peer happens to serve
    // it: one round's unreachable peer must not make it vanish.
    evidence.extend(resolved.iter().map(|f| {
        json!({"kind": "principal_fork", "height": f.height, "pre": f.pre,
                    "commits": f.commits, "first_seen": f.first_seen, "resolved": true})
    }));
    evidence.extend(
        revoked
            .iter()
            .map(|r| json!({"kind": "naked_revoke", "tmb": r.tmb, "rvk": r.rvk})),
    );
    // Live heads only: a resolved pair is reported in `resolved_forks`.
    let branches = &assessed.heads;
    let principal_now = record.latest_now();
    let age = |t: i64| u64::try_from(now - t).unwrap_or(0);
    let pull_age = age(now);
    // What a peer served that did not verify is part of what it said.
    let rejected: std::collections::BTreeMap<&str, Vec<String>> = report
        .peers
        .iter()
        .map(|o| {
            let why = o
                .rejected_evidence
                .iter()
                .map(|e| format!("evidence: {e}"))
                .chain(o.rejected_revokes.iter().map(|r| format!("revoke: {r}")))
                .collect();
            (o.peer.as_str(), why)
        })
        .collect();
    let peers_json: Vec<Value> = entry
        .peers
        .iter()
        .filter(|(name, _)| {
            report.peers.iter().any(|o| &o.peer == *name) || failures.iter().any(|f| &f.0 == *name)
        })
        .map(|(name, seen)| {
            json!({"peer": name, "standing": seen.standing, "answered_at": seen.answered_at,
                "asked_at": seen.asked_at, "detail": seen.detail,
                "rejected": rejected.get(name.as_str()).cloned().unwrap_or_default()})
        })
        .collect();
    let out = json!({
        "identity": round.identity,
        "tip": tip.commit_id,
        "commits": tip.commits,
        "added": added,
        "view_age_secs": pull_age,
        "peers_queried": answered.len(),
        "peers_failed": failures.iter().map(|(p, why, kind)| json!({"peer": p, "reason": why, "kind": kind})).collect::<Vec<_>>(),
        "peers": peers_json,
        "freshness_secs": round.freshness,
        "stale_view": pull_age > round.freshness,
        "freshness": {
            "pull_age_secs": pull_age,
            "principal_now_age_secs": principal_now.map(age),
        },
        "principal_now": principal_now,
        // When the anchor is the identity itself the check cannot fail, so
        // it vouches for nothing.
        "anchor": {"value": round.anchor_value, "source": round.anchor_source,
            "is_identity": round.identity.to_string() == round.anchor_value},
        "verdict": match assessed.consensus {
            Consensus::Active => "Active",
            Consensus::Error => "Error",
        },
        "branches": branches,
        "resolved_by": resolved.iter().filter_map(|f| f.resolution.as_ref()).next_back().and_then(|r| r.by.clone()),
        "resolved_forks": resolved.iter().filter_map(|f| f.resolution.as_ref().map(|r| json!({"height": f.height, "kept": r.kept, "abandoned": r.abandoned, "by": r.by}))).collect::<Vec<_>>(),
    });
    let mut out = out;
    // Reported beside the protocol verdict, never in place of it: shown for
    // a principal in Error, and for any viewer choice still in force (a
    // resolved fork's abandoned head included).
    let review = HumanRecovery(entry.recovery.clone()).review(
        round.identity,
        assessed.consensus,
        &fork_views(&forks),
    );
    if assessed.consensus == Consensus::Error || review.trusted.is_some() {
        out["recovery"] = json!({"note": review.note, "head": review.trusted,
            "reason": entry.recovery.as_ref().and_then(|c| c.reason.clone()),
            "chosen_at": review.trusted.as_ref().and(entry.recovery.as_ref().map(|c| c.chosen_at))});
    }
    if !evidence.is_empty() {
        out["evidence"] = Value::Array(evidence);
    }
    state.save(&state_path)?;
    Ok(out)
}

/// The forks a verifier holds, resolved or not, as the engine's
/// [`ForkView`]s.
fn fork_views(forks: &[HeldFork]) -> Vec<ForkView> {
    forks
        .iter()
        .map(|f| ForkView {
            height: u64::try_from(f.height).unwrap_or(u64::MAX),
            heads: f.commits.clone(),
            kept: f.resolution.as_ref().map(|r| r.kept.clone()),
        })
        .collect()
}

/// Human recovery as a [`Recovery`] strategy: it trusts the viewer's
/// chosen head while that head is still one a fork offers as an
/// alternative to the protocol's answer, and reports what it did. It never
/// changes the consensus it is shown.
struct HumanRecovery(Option<RecoveryChoice>);

impl Recovery for HumanRecovery {
    fn review(
        &self,
        _principal_id: &PrincipalGenesis,
        _protocol: Consensus,
        forks: &[ForkView],
    ) -> Review {
        match self.0.as_ref().filter(|c| {
            forks
                .iter()
                .any(|f| f.alternatives().contains(&c.head.as_str()))
        }) {
            Some(c) => {
                let why = c
                    .reason
                    .as_deref()
                    .map_or_else(String::new, |r| format!(" ({r})"));
                Review {
                    trusted: Some(c.head.clone()),
                    note: format!("human recovery: trusting {} by local choice{why}", c.head),
                }
            },
            None => Review {
                trusted: None,
                note: "no branch chosen".to_owned(),
            },
        }
    }
}

/// Why a round with no answering peer failed: an unknown envelope version
/// everywhere is its own refusal, not unreachability.
fn no_answer(
    names: &[String],
    failures: &[(String, String, &'static str)],
    report: &PullReport,
    prefailed: &[Prefailed],
) -> Error {
    let versions: Vec<(u64, u64)> = report
        .peers
        .iter()
        .filter_map(|o| match &o.standing {
            PeerStanding::Failed(PeerFailure::Patch(PatchFailure::UnsupportedVersion {
                found,
                supported,
            })) => Some((*found, *supported)),
            _ => None,
        })
        .chain(prefailed.iter().filter_map(|p| p.version))
        .collect();
    let names = names.join(",");
    if let Some(&(found, supported)) = versions.first()
        && versions.len() == failures.len()
    {
        return PeerError::UnknownVersion {
            peer: names,
            found,
            supported,
        }
        .into();
    }
    let reason = failures
        .iter()
        .map(|(p, why, _)| format!("{p}: {why}"))
        .collect::<Vec<_>>()
        .join("; ");
    PeerError::Unreachable {
        peer: names,
        reason: format!("no peer gave an answer ({reason})"),
    }
    .into()
}

fn print_table(v: &Value) {
    outln!("Standing: {}", v["verdict"].as_str().unwrap_or(""));
    outln!("  tip: {}", v["tip"].as_str().unwrap_or(""));
    outln!(
        "  anchor: {} ({})",
        v["anchor"]["value"].as_str().unwrap_or(""),
        v["anchor"]["source"].as_str().unwrap_or("")
    );
    for p in v["peers"].as_array().into_iter().flatten() {
        outln!(
            "  peer {}: {} (answered {})",
            p["peer"].as_str().unwrap_or(""),
            p["standing"].as_str().unwrap_or(""),
            p["answered_at"]
        );
    }
    outln!(
        "  freshness: newest pull {}s ago; principal's newest now {}s ago (verifier clock)",
        v["freshness"]["pull_age_secs"],
        v["freshness"]["principal_now_age_secs"]
    );
    outln!("  branches: {}", v["branches"]);
    if let Some(by) = v["resolved_by"].as_str() {
        outln!("  resolved by key: {by}");
    }
    if let Some(note) = v["recovery"]["note"].as_str() {
        outln!("  {note}");
    }
    if let Some(e) = v.get("evidence") {
        outln!("  evidence: {e}");
    }
}

/// The peers and freshness a run uses: flags win over the choices file.
fn settings(inputs: &Inputs<'_>) -> crate::Result<(Vec<String>, Option<String>, u64)> {
    let choices = inputs
        .choices
        .map(Choices::load)
        .transpose()?
        .unwrap_or_default();
    let peers = if inputs.peers.is_empty() {
        choices.peers
    } else {
        inputs.peers.to_vec()
    };
    let freshness = inputs
        .freshness
        .or(choices.freshness_secs)
        .unwrap_or(DEFAULT_FRESHNESS_SECS);
    Ok((
        peers,
        inputs.anchor.map(str::to_owned).or(choices.anchor),
        freshness,
    ))
}

/// Print the relying party's single-peer warning, once per run however many
/// rounds `watch` makes.
fn warn_if_single_peer(urls: &[String]) {
    static WARNED: std::sync::Once = std::sync::Once::new();
    if let Some(warning) = cyphr_net::Trust::single_peer_warning(urls) {
        WARNED.call_once(|| eprintln!("warning: {warning}"));
    }
}

/// One verify round over HTTP peers: the value `verify`, `watch` and
/// `audit` print.
fn verify_once(cli: &Cli, inputs: &Inputs<'_>) -> crate::Result<Value> {
    let (urls, anchor, freshness) = settings(inputs)?;
    if urls.is_empty() {
        return Err(Error::NoPeers);
    }
    warn_if_single_peer(&urls);
    let mut options = HttpOptions::new(Duration::from_secs(cli.peer_timeout_secs));
    options.allow_cleartext = cli.allow_cleartext;
    let embed = EmbedLimits::of(&inputs.embed);
    let store = Arc::new(parse_or_create_store(cli)?.with_embed_budget(embed.visits));
    let verifier = CliStore::new(Arc::clone(&store));
    // Each URL is pinned first, as the principal it answers `/server` as:
    // a peer that cannot be pinned (keyless, unreachable, an identity that
    // changed, a chain that went back) is a failed peer of this round, and
    // is told with the URL and the reason.
    let mut pinned = Vec::new();
    let mut prefailed = Vec::new();
    for url in &urls {
        let url = url.trim_end_matches('/');
        let connector = match HttpConnector::connect(url, &options) {
            Ok(connector) => connector,
            Err(e) => {
                prefailed.push(Prefailed::of(url, e.to_string(), None));
                continue;
            },
        };
        match block_on(pin(
            &PeerAddr(url.to_owned()),
            &connector,
            &verifier,
            system_clock,
        ))? {
            Ok(peer) => pinned.push((peer, connector)),
            Err(e) => {
                let version = match &e {
                    PinError::UnsupportedVersion {
                        found, supported, ..
                    } => Some((*found, *supported)),
                    _ => None,
                };
                prefailed.push(Prefailed::of(url, e.to_string(), version));
            },
        }
    }
    let peers: Vec<PinnedPeer<'_, HttpConnector>> = pinned
        .iter()
        .map(|(peer, connector)| PinnedPeer { peer, connector })
        .collect();
    let round = match Round::open(
        cli,
        Arc::clone(&store),
        inputs.identity,
        anchor.as_deref(),
        freshness,
        embed,
        None,
    ) {
        // First contact with no anchor and no history: the genesis commit a
        // peer serves is a hint, reported as one, never as trust.
        Err(Error::AnchorRule(_)) if anchor.is_none() => {
            let first = block_on(genesis_hint(inputs.identity, &peers, &verifier))?;
            Round::open(
                cli,
                Arc::clone(&store),
                inputs.identity,
                None,
                freshness,
                embed,
                first.as_ref(),
            )?
        },
        other => other?,
    };
    block_on(pull_round(&round, &peers, &prefailed))?
}

/// The first commit any of `peers` serves for `identity`, as the principal
/// each was pinned as signed it: the one place a verifier with no anchor
/// and no history can read an opener from.
async fn genesis_hint(
    identity: &PrincipalGenesis,
    peers: &[PinnedPeer<'_, HttpConnector>],
    store: &Store,
) -> Option<WireBundle> {
    for peer in peers {
        if let Ok(patch) = peer_patch(peer, identity, None, store, system_clock).await
            && let Some(Ok(first)) = patch.entries.into_iter().next().map(|e| e.bundle)
        {
            return Some(first.into_wire());
        }
    }
    None
}

/// Whether a round's printed verdict is the clean one: the principal is
/// Active, no peer failed, and no peer is behind or forked.
fn exit_of(out: &Value) -> Exit {
    let peers_ok = out["peers"]
        .as_array()
        .into_iter()
        .flatten()
        .all(|p| matches!(p["standing"].as_str(), Some("current" | "extended")));
    let none_failed = out["peers_failed"].as_array().is_some_and(Vec::is_empty);
    Exit::from_clean(out["verdict"] == "Active" && peers_ok && none_failed)
}

/// `cyphr verify`.
pub fn verify(cli: &Cli, inputs: &Inputs<'_>) -> crate::Result<Exit> {
    let out = verify_once(cli, inputs)?;
    emit(cli, &out, || print_table(&out))?;
    Ok(exit_of(&out))
}

/// `cyphr watch`: `verify` every `interval_secs`, `rounds` times (forever
/// when `None`). A round that fails is reported and does not end the watch:
/// a peer that is down is what a watch is for. The exit is `verify`'s, for
/// the worst round seen: any round that was not clean, or that errored,
/// makes it unclean.
pub fn watch(
    cli: &Cli,
    inputs: &Inputs<'_>,
    interval_secs: u64,
    rounds: Option<u64>,
) -> crate::Result<Exit> {
    let mut done = 0u64;
    let mut worst = Exit::Clean;
    loop {
        let round = match verify_once(cli, inputs) {
            Ok(out) => {
                match cli.format {
                    OutputFormat::Json => outln!("{}", serde_json::to_string(&out)?),
                    OutputFormat::Table => print_table(&out),
                }
                exit_of(&out)
            },
            Err(e) => {
                match cli.format {
                    OutputFormat::Json => outln!(
                        "{}",
                        json!({"error": {"kind": e.kind(), "message": e.to_string()}})
                    ),
                    OutputFormat::Table => outln!("error: {e}"),
                }
                Exit::Unclean
            },
        };
        if round == Exit::Unclean {
            worst = Exit::Unclean;
        }
        done += 1;
        if rounds.is_some_and(|r| done >= r) {
            return Ok(worst);
        }
        std::thread::sleep(Duration::from_secs(interval_secs));
    }
}

/// `cyphr audit`: `verify`, with the evidence held printed in full.
pub fn audit(cli: &Cli, inputs: &Inputs<'_>) -> crate::Result<Exit> {
    let mut out = verify_once(cli, inputs)?;
    let round = Round::open(
        cli,
        Arc::new(parse_store(cli)?),
        inputs.identity,
        None,
        DEFAULT_FRESHNESS_SECS,
        EmbedLimits::default(),
        None,
    )?;
    let (forks, revoked) = block_on(held_of(&round))??;
    out["held"] = json!({
        "forks": forks.iter().map(|f| json!({"height": f.height, "pre": f.pre,
            "commits": f.commits, "first_seen": f.first_seen,
            "resolution": f.resolution.as_ref().map(|r| json!({"kept": r.kept, "abandoned": r.abandoned, "by": r.by}))})).collect::<Vec<_>>(),
        "revoked": revoked.iter().map(|r| json!({"tmb": r.tmb, "rvk": r.rvk})).collect::<Vec<_>>(),
    });
    emit(cli, &out, || {
        print_table(&out);
        outln!("  held: {}", out["held"]);
    })?;
    Ok(exit_of(&out))
}

/// `cyphr unpin`: forget the pin of `peer`, the one explicit way to pin it
/// anew. A peer never pinned stores nothing.
pub fn unpin(cli: &Cli, peer: &str) -> crate::Result<()> {
    // Pins are kept under the URL as `verify` trims it.
    let url = peer.trim_end_matches('/');
    let verifier = CliStore::new(Arc::new(parse_store(cli)?));
    block_on(verifier.forget(url))??;
    let out = json!({"peer": url, "unpinned": true});
    emit(cli, &out, || outln!("Unpinned {url}"))
}

/// What `cyphr recover` was asked to do.
pub enum Recover<'a> {
    /// Drop the choice: no branch is trusted.
    Clear,
    /// Trust the branch head `head`, with the reason recorded beside it.
    Choose {
        /// The head to trust.
        head: &'a str,
        /// Why.
        reason: Option<&'a str>,
    },
}

/// `cyphr recover`: set, replace or clear the local branch-head choice for
/// a principal in Error, or one whose fork was resolved fraudulently (the
/// abandoned head is then the choice). Local only: it touches the verifier state file and
/// nothing a server or a commit sees.
pub fn recover(cli: &Cli, identity: &PrincipalGenesis, action: &Recover<'_>) -> crate::Result<()> {
    let path = path_for(store_path(cli)?);
    let mut state = VerifierState::load(&path)?;
    let round = Round::open(
        cli,
        Arc::new(parse_store(cli)?),
        identity,
        None,
        DEFAULT_FRESHNESS_SECS,
        EmbedLimits::default(),
        None,
    )?;
    let (forks, _) = block_on(held_of(&round))??;
    let entry = state.principals.entry(identity.clone()).or_default();
    entry.recovery = match *action {
        Recover::Clear => None,
        Recover::Choose { head, reason } => {
            if !fork_views(&forks)
                .iter()
                .any(|f| f.alternatives().contains(&head))
            {
                return Err(Error::InvalidArgument(format!(
                    "{head} is not a head of a fork held for {identity} that the protocol leaves \
                     open to choice (either head of an unresolved fork, the abandoned head of a \
                     resolved one): run `verify` first"
                )));
            }
            Some(RecoveryChoice {
                head: head.to_owned(),
                reason: reason.map(str::to_owned),
                chosen_at: current_timestamp(),
            })
        },
    };
    let out = json!({"identity": identity, "recovery": entry.recovery});
    state.save(&path)?;
    emit(cli, &out, || match &out["recovery"] {
        Value::Null => outln!("recovery choice cleared: no branch chosen"),
        c => outln!("recovery choice: trusting {}", c["head"]),
    })
}

/// `cyphr gossip export`: the record, the other branch of each fork held,
/// and the naked revokes held, as one file.
pub fn export(cli: &Cli, identity: &PrincipalGenesis, file: &std::path::Path) -> crate::Result<()> {
    let round = Round::open(
        cli,
        Arc::new(parse_store(cli)?),
        identity,
        None,
        DEFAULT_FRESHNESS_SECS,
        EmbedLimits::default(),
        None,
    )?;
    let (held_forks, held_revoked) = block_on(held_of(&round))??;
    let record = block_on(round.record())??;
    if record.tip().is_none() {
        return Err(Error::EmptyHistory(identity.to_string()));
    }
    let forks: Vec<cyphr_net::ForkFinding> = held_forks
        .iter()
        .filter(|f| f.resolution.is_none())
        .map(|f| cyphr_net::ForkFinding {
            height: f.height,
            pre: f.pre.clone(),
            commits: f.commits.clone(),
            rival: f.rival.clone(),
        })
        .collect();
    let revoked = held_revoked.iter().map(|r| r.envelope.clone()).collect();
    let bundle = ExchangeBundle::export(&record, &forks, revoked);
    std::fs::write(file, serde_json::to_vec_pretty(&bundle)?)?;
    let out = json!({"identity": identity, "file": file.display().to_string(),
        "chains": bundle.chains.len(), "revoked": bundle.revoked.len()});
    emit(cli, &out, || {
        outln!(
            "Exported {} chain(s) to {}",
            bundle.chains.len(),
            file.display()
        );
    })
}

/// `cyphr gossip import`: replay a bundle file through the pull step, as
/// if each chain in it were a peer.
pub fn import(
    cli: &Cli,
    identity: &PrincipalGenesis,
    file: &std::path::Path,
    anchor: Option<&str>,
) -> crate::Result<()> {
    let bundle = ExchangeBundle::parse(&std::fs::read(file)?).map_err(|e| match e {
        BundleError::UnsupportedVersion { found, supported } => {
            Error::BundleVersion { found, supported }
        },
        BundleError::Malformed(why) => Error::InvalidArgument(format!("bundle file: {why}")),
    })?;
    let first = bundle.chains.first().and_then(|c| c.commits.first());
    let store = Arc::new(parse_or_create_store(cli)?);
    let round = Round::open(
        cli,
        store,
        identity,
        anchor,
        DEFAULT_FRESHNESS_SECS,
        EmbedLimits::default(),
        first,
    )?;
    if bundle.principal_id != *round.identity {
        return Err(Error::InvalidArgument(format!(
            "the bundle is of {}, not {identity}",
            bundle.principal_id
        )));
    }
    let out = block_on(import_round(&round, &bundle))??;
    emit(cli, &out, || print_table(&out))
}

#[cfg(test)]
mod tests {
    use cyphr_storage::blob::BlobStoreError;

    use super::*;

    /// A failed sync is a fault of the store, so the round reports an
    /// error and not a kept commit; a refusal is the store's verdict. The
    /// CLI store is a concrete fjall store whose sync cannot be made to
    /// fail from here, so the classification is what is pinned. Turns red
    /// if `DurabilityLost` is read as a refusal.
    #[test]
    fn a_failed_sync_is_a_fault_and_a_refusal_is_not() {
        assert!(EngineError::DurabilityLost("eio".into()).is_store_fault());
        assert!(EngineError::BlobStore(BlobStoreError::Backend("x".into())).is_store_fault());
        assert!(!EngineError::BranchLimit { key: "k".into() }.is_store_fault());
        assert!(!EngineError::Protocol(cyphr::Error::CommitMismatch).is_store_fault());
    }
}
