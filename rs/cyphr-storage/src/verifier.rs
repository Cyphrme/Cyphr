//! The engine as a verifier's store: what a node that pulls from peers
//! keeps, and how it hands a verified pull to the engine.
//!
//! [`EngineStore`] is the engine behind the network library's
//! [`VerifierStore`] and [`ChallengeStore`]. The logic is the engine's
//! (`crate::engine`): pins and positions are records in the blob store with
//! index rows that name them, deaths and accepted proofs are the engine's
//! own death and resync tables. The adapter converts types and errors and
//! does nothing else.
//!
//! [`apply_pull`] is the one way a pull's result reaches the engine, for the
//! gossiping server and the verifying CLI alike. Its order is fixed (the
//! peer's revokes are recorded before anything is ingested, so a dead key's
//! commit is refused; the embedded principals a pull located are stored
//! before the embedder; resync proofs travel with the commits, so a fork
//! resolved by proof resolves before any tip is compared), and what differs
//! between its callers is a [`PullPolicy`], never a second pipeline.

use std::sync::Arc;

use coz::Thumbprint;
use cyphr::PrincipalGenesis;
use cyphr::replay::{ActionBundle, BundleRef, CommitBundle};
use cyphr::resync::VerifiedResync;
use cyphr::revoke::Cutoff;
use cyphr_net::gossip::{ChallengeStore, PinError, Pinned, VerifierStore};
use cyphr_net::{Record, RevokedKey, opener_of};

use crate::Genesis;
use crate::blob::BlobStore;
use crate::engine::{
    Advance, EngineError, HeldPosition, PulledAnswers, PulledOffer, ResyncOffer, StorageEngine,
};
use crate::index::{Indexer, IndexerWrite};

/// A [`VerifierStore`] and [`ChallengeStore`] over the engine a node stores
/// its principals in.
pub struct EngineStore<B, I, S: cyphr::eml::Storage = cyphr::eml::MemoryStorage> {
    engine: Arc<StorageEngine<B, I, S>>,
}

impl<B, I, S: cyphr::eml::Storage> EngineStore<B, I, S> {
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

fn held_of(pinned: &Pinned) -> HeldPosition {
    HeldPosition {
        pg: pinned.pg.clone(),
        height: pinned.height,
        tip: pinned.tip.clone(),
        latest_now: pinned.latest_now,
    }
}

impl<B, I, S> VerifierStore for EngineStore<B, I, S>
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
        let from = from.map(held_of);
        match self
            .engine
            .advance_position(url, from.as_ref(), &held_of(to), evidence)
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

    async fn accepted(
        &self,
        pg: &PrincipalGenesis,
    ) -> Result<Vec<cyphr::fork::Asserted>, PinError> {
        let held = self.engine.resyncs(pg).await.map_err(fault)?;
        Ok(held.iter().map(VerifiedResync::asserted).collect())
    }

    async fn accept(&self, pg: &PrincipalGenesis, proof: &VerifiedResync) -> Result<(), PinError> {
        self.engine.record_resync(pg, proof).await.map_err(fault)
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
}

impl<B, I, S> ChallengeStore for EngineStore<B, I, S>
where
    B: BlobStore + 'static,
    I: Indexer + IndexerWrite + 'static,
    S: cyphr::eml::Storage + 'static,
    StorageEngine<B, I, S>: Send + Sync,
{
    async fn spend_challenge(&self, nonce: &str, _until: i64) -> Result<bool, PinError> {
        self.engine.spend_challenge(nonce).await.map_err(fault)
    }
}

/// Where the genesis a pull's first commit is read against comes from. A
/// caller names one: it is never defaulted, because a genesis the engine
/// reads for itself and one a verifier anchored on are different trust
/// statements.
#[derive(Debug, Clone, Copy)]
pub enum GenesisSource<'a> {
    /// The engine reads it from what it stores, or from the first commit
    /// offered: the node admitted the principal itself (a server).
    Engine,
    /// The verifier's own: derived from its anchor. `None` is a verifier
    /// holding no first commit of the principal, so nothing of it can be
    /// verified and nothing is offered.
    Anchored(Option<&'a Genesis>),
}

/// What differs between the callers of [`apply_pull`].
#[derive(Debug, Clone, Copy)]
pub struct PullPolicy<'a> {
    /// Where the genesis comes from.
    pub genesis: GenesisSource<'a>,
    /// The cutoff the pull's revokes are recorded at: the node's own
    /// receipt clock, never the relayer's (SPEC 14.12).
    pub receipt: Cutoff,
    /// What an embedded principal's unreadable opener does.
    pub unreadable_opener: UnreadableOpener,
}

/// What a located embedded principal whose first commit names no readable
/// opener does to the pull.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnreadableOpener {
    /// It is left out, and the embedder's commit that needs it fails
    /// closed, as any commit by an unknown key does.
    Skip,
    /// The pull is refused ([`PullFault::Opener`]).
    Refuse,
}

/// What a pull verified, for the engine to keep.
#[derive(Clone, Copy)]
pub struct Pulled<'a> {
    /// The peer's verified naked revokes, recorded before anything else is
    /// ingested, so a dead key's later commits are refused (SPEC 6.4).
    pub revokes: &'a [RevokedKey],
    /// The embedded principals the pull located, each verified to have held
    /// the PR its embedder commits; stored before the embedder.
    pub located: &'a [Record],
    /// The bundles the pull verified past the engine's tip, as the record
    /// logged them: commits, and data actions applied after them.
    pub since: &'a [BundleRef<'a>],
    /// Commits of other branches the peers served.
    pub branches: &'a [CommitBundle],
    /// Resync proofs, each with the chain it was served beside.
    pub resyncs: &'a [ResyncOffer<'a>],
}

/// Why a pull could not be applied at all. A bundle the engine refuses is
/// an answer ([`Applied`]), not a fault.
#[derive(Debug, thiserror::Error)]
pub enum PullFault {
    /// A located principal's first commit names no readable opener.
    #[error("embedded principal {member}: {why}")]
    Opener {
        /// The embedded principal.
        member: PrincipalGenesis,
        /// What is unreadable.
        why: String,
    },
}

/// The engine's answers to one [`apply_pull`], in the order it applied it.
#[derive(Debug, Default)]
pub struct Applied {
    /// The revokes the engine refused, with its reason.
    pub revokes: Vec<(Thumbprint, EngineError)>,
    /// The answers to each located principal's chain.
    pub located: Vec<(PrincipalGenesis, PulledAnswers)>,
    /// The answers to the principal's own bundles and proofs.
    pub answers: PulledAnswers,
}

impl Applied {
    /// The first store fault among the answers to the located principals,
    /// the only ones that end a gossip round.
    #[must_use]
    pub fn located_fault(&self) -> Option<&EngineError> {
        self.located
            .iter()
            .flat_map(|(_, answers)| answers_of(answers))
            .find(|e| e.is_store_fault())
    }

    /// The first store fault among every answer: a refusal of a bundle or a
    /// proof, a peer's bad one included, changes nothing, so only a fault of
    /// the store ends a verifier's round.
    #[must_use]
    pub fn into_store_fault(self) -> Option<EngineError> {
        let Self {
            located, answers, ..
        } = self;
        located
            .into_iter()
            .map(|(_, answers)| answers)
            .chain(std::iter::once(answers))
            .flat_map(refusals)
            .find(EngineError::is_store_fault)
    }
}

/// The refusals among `answers`.
fn refusals(answers: PulledAnswers) -> impl Iterator<Item = EngineError> {
    let PulledAnswers {
        commits,
        actions,
        branches,
        resyncs,
    } = answers;
    commits
        .into_iter()
        .chain(actions)
        .chain(branches)
        .filter_map(|a| a.result.err())
        .chain(resyncs.into_iter().filter_map(Result::err))
}

/// The refusals among `answers`, by reference.
fn answers_of(answers: &PulledAnswers) -> impl Iterator<Item = &EngineError> {
    answers
        .commits
        .iter()
        .chain(&answers.actions)
        .chain(&answers.branches)
        .filter_map(|a| a.result.as_ref().err())
        .chain(answers.resyncs.iter().filter_map(|r| r.as_ref().err()))
}

/// Hand `pulled` to `engine` as the answer of one pull for `principal_id`:
/// the revokes, then the located principals, then the principal's own
/// commits, branches, data actions and proofs, each as the engine verifies
/// and admits it.
///
/// # Errors
///
/// [`PullFault::Opener`] when `policy` refuses a located principal whose
/// opener is unreadable. Nothing is applied after it.
pub async fn apply_pull<B, I, S>(
    engine: &StorageEngine<B, I, S>,
    principal_id: &PrincipalGenesis,
    pulled: &Pulled<'_>,
    policy: &PullPolicy<'_>,
) -> Result<Applied, PullFault>
where
    B: BlobStore,
    I: Indexer + IndexerWrite,
    S: cyphr::eml::Storage,
{
    let mut applied = Applied::default();
    for revoked in pulled.revokes {
        if let Err(err) = engine
            .note_revoke(&revoked.tmb, &revoked.envelope, policy.receipt)
            .await
        {
            applied.revokes.push((revoked.tmb.clone(), err));
        }
    }

    for record in pulled.located {
        let commits: Vec<CommitBundle> = record
            .bundles_since(0)
            .iter()
            .filter_map(|b| b.as_commit().cloned())
            .collect();
        let Some(first) = commits.first() else {
            continue;
        };
        let opener = match (opener_of(first), policy.unreadable_opener) {
            (Ok(opener), _) => opener,
            (Err(_), UnreadableOpener::Skip) => continue,
            (Err(why), UnreadableOpener::Refuse) => {
                return Err(PullFault::Opener {
                    member: record.principal_id().clone(),
                    why: why.to_owned(),
                });
            },
        };
        let answers = engine
            .store_located(record.principal_id(), opener, &commits)
            .await;
        applied
            .located
            .push((record.principal_id().clone(), answers));
    }

    // A located principal the store could not keep ends the pull: the store
    // is failing, and what follows would only be refused by it.
    if applied.located_fault().is_some() {
        return Ok(applied);
    }

    let commits: Vec<CommitBundle> = pulled
        .since
        .iter()
        .filter_map(|b| b.as_commit().cloned())
        .collect();
    let actions: Vec<ActionBundle> = pulled
        .since
        .iter()
        .filter_map(|b| b.as_actions().cloned())
        .collect();
    let (genesis, offered) = match policy.genesis {
        GenesisSource::Engine => (None, true),
        GenesisSource::Anchored(genesis) => (genesis, genesis.is_some()),
    };
    let none: &[CommitBundle] = &[];
    applied.answers = engine
        .ingest_pulled(
            principal_id,
            &PulledOffer {
                genesis,
                commits: if offered { &commits } else { none },
                actions: if offered { &actions } else { &[] },
                branches: if offered { pulled.branches } else { none },
                resyncs: pulled.resyncs,
            },
        )
        .await;
    Ok(applied)
}
