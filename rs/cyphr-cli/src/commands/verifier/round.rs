//! One verifier round: what a round holds, the pull over its peers, and
//! settling what the pull returned into the store and the state file.
//! The command entry points that build a round are in the parent module.

use std::sync::Arc;

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::principal::system_clock;
use cyphr::replay::{BundleRef, CommitBundle, CommitWire, WireBundle};
use cyphr::revoke::Cutoff;
use cyphr::{Key, PrincipalGenesis, Tip, TipSource};
use cyphr_net::{
    Anchor, DEFAULT_MAX_LOCATED, ExchangeBundle, GossipTips, HttpConnector, PatchFailure,
    PeerFailure, PeerStanding, PinnedPeer, PullReport, Record, branch_bundles, branch_lines,
    fetch_resyncs, import_bundle, opener_of, peer_patch, pull_with,
};
use cyphr_storage::Genesis;
use cyphr_storage::engine::{
    Assessment, Consensus, EngineError, ForkView, Recovery, ResyncOffer, Review,
};
use cyphr_storage::verifier::{
    EngineStore, GenesisSource, PullPolicy, Pulled, UnreadableOpener, apply_pull,
};
use serde_json::{Value, json};

use crate::commands::common::{
    CliStorageEngine, block_on, current_timestamp, labelled_held, labelled_key, raw_chain,
    store_path,
};
use crate::keystore::KeyBackend;
use crate::net::PeerError;
use crate::state::{PeerSeen, PrincipalState, RecoveryChoice, VerifierState, path_for};
use crate::{Cli, Error};

/// The CLI's store over the engine it opens.
pub(super) type Store = EngineStore<
    cyphr_blob_fjall::FjallBlobStore,
    cyphr_index_fjall::FjallIndexer,
    cyphr_blob_fjall::storage_fjall::FjallStorage,
>;

/// Everything a round needs that does not change during it.
pub(super) struct Round<'a> {
    cli: &'a Cli,
    pub(super) identity: &'a PrincipalGenesis,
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
pub(super) struct EmbedLimits {
    located: usize,
    pub(super) visits: usize,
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
    pub(super) fn of(flags: &crate::EmbedFlags) -> Self {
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
    if let Some(key) = keystore_key(keystore, &crate::commands::common::keystore_name(identity)?) {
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
    pub(super) fn open(
        cli: &'a Cli,
        store: Arc<CliStorageEngine>,
        identity: &'a PrincipalGenesis,
        anchor_given: Option<&str>,
        freshness: u64,
        embed: EmbedLimits,
        offered_first: Option<&WireBundle>,
    ) -> crate::Result<Self> {
        let keystore = crate::commands::common::open_backend(cli)?;
        let local = block_on(raw_chain(&store, identity))??;
        let first = local.first().map(|c| c.bundle.wire()).or(offered_first);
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
        EngineStore::new(Arc::clone(&self.store))
    }

    /// The record the local store holds, replayed from the anchor, with the
    /// cutoffs the store holds for its keys loaded: a verdict on a key's
    /// activity reflects every revoke this store has noted.
    pub(super) async fn record(&self) -> crate::Result<Record> {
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

    /// Hand what the pull gathered to the store ([`apply_pull`]): the
    /// embedded principals it located first, then each bundle, which the
    /// store replays again and admits, retains as a branch, or refuses, as
    /// a peer's store does. A refusal is the store's answer, not a failure
    /// of this round (a commit it holds, or one refused in Error and kept
    /// as evidence); a storage fault is.
    async fn keep(
        &self,
        record: &Record,
        commits: &[BundleRef<'_>],
        branches: &[CommitBundle],
        resyncs: &[ResyncOffer<'_>],
        embedded: &[Record],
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
        let applied = apply_pull(
            &self.store,
            self.identity,
            &Pulled {
                revokes: &[],
                located: embedded,
                since: commits,
                branches,
                resyncs,
            },
            &PullPolicy {
                genesis: GenesisSource::Anchored(genesis.as_ref()),
                receipt: Cutoff(current_timestamp()),
                unreadable_opener: UnreadableOpener::Refuse,
            },
        )
        .await
        .map_err(|e| Error::InvalidArgument(e.to_string()))?;
        // A proof or commit the store refuses, a peer's bad one included,
        // changes nothing; only a store fault ends the round.
        match applied.into_store_fault() {
            Some(fault) => Err(fault.into()),
            None => Ok(()),
        }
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
pub(super) struct Resolution {
    /// The fork commit the chain kept.
    pub(super) kept: String,
    /// The fork commit it abandoned.
    pub(super) abandoned: String,
    /// The key that settled the fork: the signer of the commit extending
    /// the kept one, or of the commit that removed the rival's signer;
    /// `None` when no commit did (a naked revoke).
    pub(super) by: Option<String>,
}

/// Two commits over one `pre`, with the other branch kept as evidence: a
/// fork the store holds, read back from it.
pub(super) struct HeldFork {
    /// The commit position both commits take.
    pub(super) height: usize,
    /// The Principal Root both extend.
    pub(super) pre: Option<cyphr::state::TaggedDigest>,
    /// The two commit ids.
    pub(super) commits: [cyphr::state::TaggedDigest; 2],
    /// The commit the record does not follow.
    pub(super) rival: CommitWire,
    /// When the store first held the rival, if it recorded it.
    pub(super) first_seen: i64,
    /// Set once a chain continued past one branch.
    pub(super) resolution: Option<Resolution>,
}

/// A naked revoke the store holds for a key of the principal.
pub(super) struct HeldRevoke {
    /// The revoked key.
    pub(super) tmb: String,
    /// The `rvk` the revoke declared.
    pub(super) rvk: i64,
    /// The signed envelope, so the verifier can serve it on.
    pub(super) envelope: Box<serde_json::value::RawValue>,
}

/// How the store's [`Assessment`] reads the contest holding `commits`:
/// resolved once it settled, and unresolved again should it stand once
/// more.
fn resolution_of(
    commits: &[String; 2],
    assessed: &Assessment,
    principal: &crate::commands::common::CliPrincipal,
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
pub(super) async fn held_of(round: &Round<'_>) -> crate::Result<(Vec<HeldFork>, Vec<HeldRevoke>)> {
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
            let resolution = match record.principal() {
                Some(principal) => resolution_of(&commits, &assessed, principal)?,
                None => None,
            };
            let [Ok(first), Ok(second)] = commits.each_ref().map(|c| c.parse()) else {
                continue;
            };
            let pre = match contest.pre.as_deref().map(str::parse).transpose() {
                Ok(pre) => pre,
                Err(_) => continue,
            };
            forks.push(HeldFork {
                height: usize::try_from(contest.sequence).unwrap_or(usize::MAX),
                pre,
                resolution,
                commits: [first, second],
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
                rvk: held.revoke.rvk(),
                tmb: labelled.to_string(),
                envelope: serde_json::from_slice(held.revoke.evidence())?,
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
    resyncs: Vec<(Vec<Box<serde_json::value::RawValue>>, Vec<CommitBundle>)>,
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
pub(super) struct Prefailed {
    url: String,
    why: String,
    version: Option<(u64, u64)>,
}

impl Prefailed {
    pub(super) fn of(url: &str, why: String, version: Option<(u64, u64)>) -> Self {
        Self {
            url: url.to_owned(),
            why,
            version,
        }
    }
}

/// One round of the pull step over pinned `peers`, persisted and described.
pub(super) async fn pull_round(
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
    let mut resyncs: Vec<(Vec<Box<serde_json::value::RawValue>>, Vec<CommitBundle>)> = Vec::new();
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
        let chain: Vec<CommitBundle> = patch
            .entries
            .into_iter()
            .map_while(|e| e.bundle.ok().map(|b| b.decoded().clone()))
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
pub(super) async fn import_round(
    round: &Round<'_>,
    bundle: &ExchangeBundle,
) -> crate::Result<Value> {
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
    round
        .keep(&pulled, &commits, &branches, &resyncs, &embedded)
        .await?;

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
pub(super) fn fork_views(forks: &[HeldFork]) -> Vec<ForkView> {
    forks
        .iter()
        .map(|f| ForkView {
            height: u64::try_from(f.height).unwrap_or(u64::MAX),
            heads: f.commits.each_ref().map(ToString::to_string),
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
