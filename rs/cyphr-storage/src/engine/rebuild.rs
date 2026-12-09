//! # Rebuild
//!
//! Re-deriving the index and every cache from the blob store: the manifest
//! scan that heals a crash window, the fork-aware choice of each
//! principal's canonical chain, and the report of what it left out. A pass
//! over the other concerns' state, owning none of it but the heal gate.

use std::collections::HashMap;

use cyphr::PrincipalGenesis;
use cyphr::fork::{Consensus, Held, assessment};
use cyphr::replay::CommitWire;
use cyphr::revoke::Cutoff;
use cyphr::state::TaggedDigest;

use super::branches::{held_of, row_of};
use super::canonical::{action_index_entries, disclosed_genesis, record_key};
use super::death::self_revoked_keys;
use super::error::EngineError;
use super::ingest::StagedBuild;
use super::read::{ActionHistory, HeldActions, PinSource, action_bundle, replay_order};
use super::records::{
    ACTION_MANIFEST_KIND, ActionManifest, BRANCH_MANIFEST_KIND, COMMIT_MANIFEST_KIND,
    CommitManifest, ENGINE_BLOB_NAMESPACE, ForkRecord, PinRecord, PositionRecord,
    REVOKE_RECORD_V1_PREFIX, RecordKind, ResyncRecord, RevokeRecord, SPENT_CHALLENGE_PREFIX,
    SPENT_INVITE_PREFIX, ShapeFault, decode_as, is_manifest_shaped,
};
use super::resync::Asserted;
use super::verifier::VerifierRows;
use super::{StorageEngine, key_entries};
use crate::blob::{Blake3Hash, BlobStore};
use crate::index::{BranchRow, DeriveToken, IndexableCommit, Indexer, IndexerWrite, ResyncRow};

/// Set once the engine has healed its index ([`StorageEngine::ensure_healed`]):
/// per instance rather than per backend, since another instance over the
/// same backends has its own crash window to close.
#[derive(Debug, Default)]
pub(super) struct HealGate(tokio::sync::OnceCell<()>);

impl HealGate {
    pub(super) fn new() -> Self {
        Self::default()
    }

    /// Run `heal` if it has not yet succeeded; a failure is not cached, so
    /// the next call retries.
    async fn once<F, Fut>(&self, heal: F) -> Result<(), EngineError>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<(), EngineError>>,
    {
        self.0.get_or_try_init(heal).await?;
        Ok(())
    }

    /// Record that a rebuild from scratch healed the index.
    fn mark(&self) {
        let _already_healed = self.0.set(());
    }
}
/// Why a stored manifest was left out of a rebuilt index.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum QuarantineReason {
    /// The manifest blob is not a well-formed manifest.
    Malformed(String),
    /// The manifest names blobs the store does not hold.
    Unsupported(String),
    /// The manifest is not bound to the principal it names.
    Unbound(String),
    /// Indexing it would re-point an exclusive claim (a PG alias).
    Conflict(String),
    /// A different commit holds this manifest's chain position
    /// `(principal, sequence)`: a commit that extends a held commit but
    /// lost the canonical walk and is not kept as a branch. Fork evidence
    /// (I2), kept out of the index.
    Fork(String),
    /// An earlier commit of the same principal was quarantined, so indexing
    /// this one would leave a gap in the chain.
    Orphaned(String),
    /// Replaying the manifest's blobs onto its principal does not yield the
    /// commit the manifest records (only a rebuild from scratch replays).
    Unreplayable(String),
}

/// A manifest a rebuild left out, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantinedManifest {
    /// BLAKE3 hash of the manifest blob.
    pub manifest: Blake3Hash,
    /// The principal id the manifest claims, when it parsed far enough.
    pub principal_id: Option<PrincipalGenesis>,
    /// Why it was left out.
    pub reason: QuarantineReason,
}

/// What a rebuild did: how many manifests it indexed, and which it
/// quarantined. A quarantined manifest never fails the rebuild.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RebuildReport {
    /// Manifests indexed (including those already indexed).
    pub indexed: usize,
    /// Manifests left out, in canonical order.
    pub quarantined: Vec<QuarantinedManifest>,
}

/// Every commit a stored manifest records, by principal, as the fork rule
/// reads it: the commits a rebuild holds, canonical or not.
pub(super) type HeldRoots = HashMap<PrincipalGenesis, Vec<Held>>;

/// The stored manifests split by [`walk_chains`].
pub(super) struct Walk {
    /// Each principal's canonical commits, in canonical order (sequence,
    /// then principal id, then manifest hash).
    pub(super) canonical: Vec<(Blake3Hash, CommitManifest)>,
    /// Every other manifest: candidates for a retained branch.
    pub(super) rest: Vec<(Blake3Hash, CommitManifest)>,
}

/// Choose each principal's canonical chain from its stored commit and
/// branch manifests, the blobs alone deciding (I1).
///
/// A fork is resolved by a commit whose `pre` is the tip of the chosen
/// branch (SPEC 15.8), recorded as an ordinary commit manifest while the
/// chosen rival keeps its branch manifest; no other record exists. So the
/// walk starts at the principal's highest commit manifest (the first in
/// hash order when several share it) and goes down: the canonical commit
/// at each position is the one whose PR the canonical successor's `pre`
/// names, a commit manifest before a branch manifest and then hash order
/// among equals. A position the successor names nothing at falls back to
/// its first commit manifest, as an unresolved chain always did.
///
/// Which of two branches that both continue is canonical is not decided
/// here (see [`in_error`]); the hash-order head stays served. A principal
/// with held resync PoPs (`asserted`, by principal id) that the fork rule
/// leaves Active is walked from the head the rule names instead: the
/// asserted line is the chain, whatever positions other branches reach.
///
/// Principals in `unbound` are not walked: their commit manifests pass
/// through unchanged, to be quarantined by the caller.
pub(super) fn walk_chains(
    commits: Vec<(Blake3Hash, CommitManifest)>,
    branches: Vec<(Blake3Hash, CommitManifest)>,
    unbound: &HashMap<PrincipalGenesis, String>,
    asserted: &Asserted,
) -> Result<Walk, EngineError> {
    use std::collections::BTreeMap;

    type Position = Vec<(bool, Blake3Hash, CommitManifest)>;
    let mut by_principal: BTreeMap<PrincipalGenesis, BTreeMap<u64, Position>> = BTreeMap::new();
    let tagged = commits
        .into_iter()
        .map(|(h, m)| (false, h, m))
        .chain(branches.into_iter().map(|(h, m)| (true, h, m)));
    for (branch, hash, manifest) in tagged {
        by_principal
            .entry(manifest.commit.principal_id.clone())
            .or_default()
            .entry(manifest.commit.sequence)
            .or_default()
            .push((branch, hash, manifest));
    }

    let mut walk = Walk {
        canonical: Vec::new(),
        rest: Vec::new(),
    };
    let extends = |successor: &CommitManifest, held: &CommitManifest| {
        successor
            .commit
            .pre
            .as_ref()
            .is_some_and(|pre| held.commit.prs.contains(pre))
    };
    for (principal_id, mut positions) in by_principal {
        for held in positions.values_mut() {
            held.sort_by_key(|(branch, hash, _)| (*branch, *hash.as_bytes()));
        }
        let walked = !unbound.contains_key(&principal_id);
        // The head the fork rule names, where PoPs are held and it is
        // Active.
        let head = match asserted
            .get(&principal_id)
            .filter(|prs| walked && !prs.is_empty())
        {
            None => None,
            Some(prs) => {
                let held: Vec<Held> = positions
                    .values()
                    .flatten()
                    .map(|(_, _, m)| held_of(&m.commit, &m.embedded))
                    .collect::<Result<_, _>>()?;
                let a = assessment(&held, prs);
                match (a.consensus, a.heads.as_slice()) {
                    (Consensus::Active, [head]) => Some(head.clone()),
                    _ => None,
                }
            },
        };
        let mut chosen: HashMap<u64, usize> = HashMap::new();
        if walked {
            let mut successor: Option<&CommitManifest> = None;
            for (&sequence, held) in positions.iter().rev() {
                let named = successor.filter(|s| s.commit.sequence == sequence + 1);
                let at_head = |m: &CommitManifest| {
                    head.as_ref()
                        .is_some_and(|h| m.commit.commit_ids.first().to_string() == *h)
                };
                // Above the named head no position is on the chain.
                let pick = if successor.is_none() && head.is_some() {
                    held.iter().position(|(_, _, m)| at_head(m))
                } else {
                    named
                        .and_then(|s| held.iter().position(|(_, _, m)| extends(s, m)))
                        .or_else(|| held.iter().position(|(branch, ..)| !branch))
                };
                if let Some(at) = pick {
                    chosen.insert(sequence, at);
                    successor = Some(&held[at].2);
                }
            }
        }
        for (sequence, held) in positions {
            for (at, (branch, hash, manifest)) in held.into_iter().enumerate() {
                let canonical = if walked {
                    chosen.get(&sequence) == Some(&at)
                } else {
                    !branch
                };
                if canonical {
                    walk.canonical.push((hash, manifest));
                } else {
                    walk.rest.push((hash, manifest));
                }
            }
        }
    }
    walk.canonical.sort_by(|(ha, a), (hb, b)| {
        (a.commit.sequence, &a.commit.principal_id, ha.as_bytes()).cmp(&(
            b.commit.sequence,
            &b.commit.principal_id,
            hb.as_bytes(),
        ))
    });
    Ok(walk)
}

/// What a scan of the blob store found to index.
#[derive(Default)]
struct Found {
    manifests: Vec<(Blake3Hash, CommitManifest)>,
    branch_manifests: Vec<(Blake3Hash, CommitManifest)>,
    action_manifests: Vec<(Blake3Hash, ActionManifest)>,
    asserted: Asserted,
    stored_bytes: u64,
}

/// What a rebuild left out, and where each principal's chain broke.
#[derive(Default)]
pub(super) struct Verdict {
    quarantined: Vec<QuarantinedManifest>,
    /// The earliest sequence at which a principal's chain broke, for any
    /// reason; every later commit of that principal is orphaned, so the
    /// indexed chain is always a gapless prefix.
    broken_from: HashMap<PrincipalGenesis, u64>,
}

impl Verdict {
    fn quarantine(
        &mut self,
        manifest: Blake3Hash,
        principal_id: Option<PrincipalGenesis>,
        reason: QuarantineReason,
    ) {
        self.quarantined.push(QuarantinedManifest {
            manifest,
            principal_id,
            reason,
        });
    }

    /// The chain broke at `sequence`, or earlier: keep the earliest.
    fn break_chain_from(&mut self, principal_id: &PrincipalGenesis, sequence: u64) {
        self.broken_from
            .entry(principal_id.clone())
            .and_modify(|from| *from = (*from).min(sequence))
            .or_insert(sequence);
    }

    /// The chain broke at `sequence`, met in order: the first stands.
    fn break_chain_at(&mut self, principal_id: &PrincipalGenesis, sequence: u64) {
        self.broken_from
            .entry(principal_id.clone())
            .or_insert(sequence);
    }

    /// Quarantine the commits of each principal in `unbound`.
    fn quarantine_unbound(
        &mut self,
        manifests: &[(Blake3Hash, CommitManifest)],
        unbound: &HashMap<PrincipalGenesis, String>,
    ) {
        for (hash, manifest) in manifests {
            if let Some(why) = unbound.get(&manifest.commit.principal_id) {
                self.quarantine(
                    *hash,
                    Some(manifest.commit.principal_id.clone()),
                    QuarantineReason::Unbound(why.clone()),
                );
                self.break_chain_from(&manifest.commit.principal_id, manifest.commit.sequence);
            }
        }
    }
}

/// One scan of the blob store.
#[derive(Default)]
struct Scan {
    found: Found,
    verdict: Verdict,
    verifier_rows: VerifierRows,
}

impl Scan {
    /// A resync record that does not verify costs only itself: its tip is
    /// not asserted.
    async fn resync<X: Indexer + IndexerWrite>(
        &mut self,
        index: &X,
        hash: Blake3Hash,
        data: &[u8],
    ) -> Result<(), EngineError> {
        let checked = decode_as::<ResyncRecord>(RecordKind::Resync, data)
            .map_err(|e| e.to_string())
            .and_then(|r| r.check().map(|()| r).map_err(|e| e.to_string()));
        let malformed = |why: String| QuarantineReason::Malformed(format!("resync record: {why}"));
        match checked {
            Ok(r) => match r.key.to_key() {
                Ok(key) => {
                    let pr = r.tip.clone();
                    let signer = key.tmb().clone();
                    index
                        .keep_resync(
                            &r.principal_id,
                            &ResyncRow {
                                pr: pr.clone(),
                                signer: signer.clone(),
                                record: hash,
                            },
                            &DeriveToken::new(),
                        )
                        .await?;
                    self.found
                        .asserted
                        .entry(r.principal_id)
                        .or_default()
                        .push(cyphr::fork::Asserted { pr, signer });
                },
                Err(e) => self.verdict.quarantine(
                    hash,
                    None,
                    malformed(format!("its signer's key is unreadable: {e}")),
                ),
            },
            Err(why) => self.verdict.quarantine(hash, None, malformed(why)),
        }
        Ok(())
    }

    /// A pin record is the node's own observation: no verification to
    /// repeat, and a record that does not decode costs only itself.
    fn pin(&mut self, hash: Blake3Hash, data: &[u8]) {
        match decode_as::<PinRecord>(RecordKind::Pin, data) {
            Ok(record) => {
                let (url, row) = record.row(hash);
                self.verifier_rows.pin(url, row);
            },
            Err(e) => self.verdict.quarantine(
                hash,
                None,
                QuarantineReason::Malformed(format!("pin record: {e}")),
            ),
        }
    }

    /// A fork record is the verifier's own keeping of what its peers served;
    /// the verifier checks it again whenever it reads it, so a rebuild only
    /// names it again. One that does not decode fails the rebuild: it names
    /// no principal, so no row could make a read of that principal fault, and
    /// quarantining it would let a fork or an overflow fact vanish unseen.
    async fn fork<X: Indexer + IndexerWrite>(
        &mut self,
        index: &X,
        hash: Blake3Hash,
        data: &[u8],
    ) -> Result<(), EngineError> {
        let record = decode_as::<ForkRecord>(RecordKind::Fork, data).map_err(|e| {
            EngineError::MalformedBlob(format!("fork record {hash} cannot be read: {e}"))
        })?;
        index
            .keep_fork_record(&record.pg, &hash, &DeriveToken::new())
            .await?;
        Ok(())
    }

    fn position(&mut self, hash: Blake3Hash, data: &[u8]) {
        match decode_as::<PositionRecord>(RecordKind::Position, data) {
            Ok(record) => {
                let (pg, row) = record.row(hash);
                self.verifier_rows.position(pg, row);
            },
            Err(e) => self.verdict.quarantine(
                hash,
                None,
                QuarantineReason::Malformed(format!("position record: {e}")),
            ),
        }
    }

    /// The revoke a record carries is re-verified, never trusted; its
    /// receipt time is this node's own statement. One that fails costs only
    /// itself. That includes a record an earlier build accepted that the
    /// current rule refuses (an over-size revoke): it is quarantined here
    /// and its key is not dead in the engine, so the warning names it.
    async fn revoke<X: Indexer + IndexerWrite>(
        &mut self,
        index: &X,
        hash: Blake3Hash,
        data: &[u8],
    ) -> Result<(), EngineError> {
        let record = decode_as::<RevokeRecord>(RecordKind::Revoke, data);
        let verified = match &record {
            Ok(r) => cyphr::revoke::parse_naked_revoke(r.evidence.get().as_bytes())
                .and_then(cyphr::revoke::ParsedRevoke::verify)
                .map(|revoke| (revoke.tmb().clone(), r.wrt))
                .map_err(|e| e.to_string()),
            Err(e) => Err(e.to_string()),
        };
        match verified {
            // Live keeps the earliest receipt of a key, as the index does; a
            // rebuild that finds two keeps it too.
            Ok((tmb, wrt)) => {
                index
                    .note_death(&tmb, Cutoff(wrt), hash, &DeriveToken::new())
                    .await?;
            },
            Err(why) => {
                let key = record
                    .as_ref()
                    .ok()
                    .and_then(|r| {
                        cyphr::replay::StoredCoz::from_wire(r.evidence.get().as_bytes()).ok()
                    })
                    .map_or_else(|| "unreadable".to_owned(), |coz| coz.header().tmb.to_b64());
                tracing::warn!(
                    key = %key,
                    reason = %why,
                    "revoke record quarantined on rebuild; its key is not dead in the engine"
                );
                self.verdict.quarantine(
                    hash,
                    None,
                    QuarantineReason::Malformed(format!("revoke record: {why}")),
                );
            },
        }
        Ok(())
    }

    /// Actions are not chained: a bad action manifest costs only itself.
    fn action(&mut self, hash: Blake3Hash, data: &[u8]) {
        match decode_as::<ActionManifest>(RecordKind::ActionManifest, data) {
            Ok(m) if m.kind == ACTION_MANIFEST_KIND => {
                self.found.action_manifests.push((hash, m));
            },
            Ok(m) => self.verdict.quarantine(
                hash,
                Some(m.principal_id),
                QuarantineReason::Malformed(format!("action manifest of kind {}", m.kind)),
            ),
            Err(e) => {
                self.verdict
                    .quarantine(hash, None, QuarantineReason::Malformed(e.to_string()));
            },
        }
    }

    /// A blob that is none of the engine's records of a kind this build
    /// reads.
    fn foreign(&mut self, hash: Blake3Hash, data: &[u8]) {
        if data.starts_with(REVOKE_RECORD_V1_PREFIX) {
            self.verdict.quarantine(
                hash,
                None,
                QuarantineReason::Malformed("a v1 revoke record carries no receipt time".into()),
            );
        } else if let Some(token_hash) = data.strip_prefix(SPENT_INVITE_PREFIX) {
            // A spent invite is held as a blob and read by its address: a
            // rebuild has nothing to index, only a record that is not one
            // to refuse.
            if token_hash.len() != 32 {
                self.verdict.quarantine(
                    hash,
                    None,
                    QuarantineReason::Malformed(format!(
                        "a spent-invite record names {} bytes, not a 32-byte token hash",
                        token_hash.len()
                    )),
                );
            }
        } else if let Some(nonce) = data.strip_prefix(SPENT_CHALLENGE_PREFIX) {
            // As a spent invite: read by its address, nothing to index.
            if nonce.is_empty() || std::str::from_utf8(nonce).is_err() {
                self.verdict.quarantine(
                    hash,
                    None,
                    QuarantineReason::Malformed(
                        "a spent-challenge record names no UTF-8 nonce".into(),
                    ),
                );
            }
        } else if data.starts_with(ENGINE_BLOB_NAMESPACE) {
            // The engine's own keyspace under a version this build does not
            // know: skipping it would report a clean store with whatever it
            // records missing (R6), so it is quarantined.
            self.verdict.quarantine(
                hash,
                None,
                QuarantineReason::Unsupported(
                    "an engine blob of a version this build does not know".into(),
                ),
            );
        } else if is_manifest_shaped(data) {
            // A wire blob. One shaped like a manifest cannot have been
            // written by this engine (it stores wire cozes in canonical form
            // only), so it is forged or foreign: never read as a manifest,
            // and it costs only itself.
            self.verdict.quarantine(
                hash,
                None,
                QuarantineReason::Malformed("a wire blob shaped like a manifest".into()),
            );
        }
    }
}

/// What a pass carries from the commits to the actions: whether it
/// replays, the manifests the last replaying rebuild left out, each
/// principal's replayed state, and the embedded principals' manifests.
struct Pass<'a> {
    replay: bool,
    skip: HashMap<Blake3Hash, String>,
    replays: HashMap<PrincipalGenesis, cyphr::Principal<cyphr::eml::MemoryStorage>>,
    pins: PinSource<'a>,
}

impl<B: BlobStore, I: Indexer + IndexerWrite, S: cyphr::eml::Storage> StorageEngine<B, I, S> {
    /// Ensure this engine's index has no pending crash-window recovery
    /// before any of its own methods read or write against it.
    ///
    /// Implements [recovery-reindex] (docs/specs/storage-engine.md:236-241)
    /// for the "no explicit call" case: a crash between
    /// [`Self::store_blobs_and_manifest`]'s manifest write and
    /// [`Self::ingest_commit`]'s subsequent index write (see the
    /// crash-window doc on [`Self::rebuild_index_from_manifests`] below)
    /// must heal automatically the next time the engine is opened,
    /// without any caller remembering to invoke
    /// [`Self::rebuild_index_from_manifests`] itself. "Opened" here means
    /// construct-plus-first-use (engine constructors are synchronous, so
    /// there is no async open step to hook): this lazy once-per-instance
    /// guard runs the full manifest scan on this engine's first call into
    /// any of the methods below, and never again for the lifetime of this
    /// instance.
    ///
    /// Cost strategy: always a full [`Self::rebuild_index_from_manifests`]
    /// scan rather than a cheaper orphan-detection pre-check. Against this
    /// crate's backends the scan is already the mechanism full recovery
    /// relies on, `index_commit` is idempotent so
    /// a healthy store's scan is a pure read with no re-indexing writes,
    /// and it runs at most once per instance -- an orphan pre-check would
    /// only save a single redundant scan's read cost per process lifetime,
    /// not a recurring cost, so the simpler always-scan is what ships.
    ///
    /// Scoped to this engine's own methods: [`Self::indexer`] and
    /// [`Self::blob_store`] are raw accessors that bypass this gate by
    /// design (see their docs) -- a caller reaching the backends directly
    /// is outside the invariant this method closes.
    ///
    /// A heal failure surfaces as an `EngineError` from the caller's first
    /// call, same as any other engine error -- not a swallowed or
    /// reordered error, and not a public-error-contract change. The guard
    /// is left uninitialized on error (`get_or_try_init` does not cache
    /// failures), so the next call retries rather than wedging this
    /// instance in a permanently-failed state.
    pub(super) async fn ensure_healed(&self) -> Result<(), EngineError> {
        // Type-erased: every read and write passes through here, and the
        // rebuild below reaches back to them, so the compiler's auto-trait
        // check would otherwise cycle through this future.
        let heal: std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<(), EngineError>> + Send + '_>,
        > = Box::pin(async { self.rebuild_index_from_manifests().await.map(|_| ()) });
        self.healed.once(|| heal).await
    }

    /// Scan the blob store for [`CommitManifest`] blobs and (re-)index each
    /// one, idempotently, returning how many were indexed.
    /// [`Self::rebuild_index_with_report`] is the same pass with the
    /// quarantined manifests named.
    #[tracing::instrument(skip(self))]
    pub async fn rebuild_index_from_manifests(&self) -> Result<usize, EngineError> {
        let report = self.rebuild_index_with_report().await?;
        for q in &report.quarantined {
            tracing::warn!(
                manifest = %q.manifest,
                principal = ?q.principal_id,
                reason = ?q.reason,
                "manifest quarantined: left out of the index"
            );
        }
        Ok(report.indexed)
    }

    /// Scan the blob store for [`CommitManifest`] blobs and (re-)index each
    /// one, idempotently, quarantining any it cannot index.
    ///
    /// Closes the ingest crash window: a crash between
    /// [`Self::store_blobs_and_manifest`]'s manifest write and
    /// [`Self::ingest_commit`]'s subsequent `indexer.index_commit` call
    /// leaves a manifest durably stored with no index entry yet; this
    /// completes the index write from the manifest's already-resolved
    /// `IndexableCommit`. It also serves full reconstruction: clearing the
    /// index and calling this rebuilds every manifest-backed commit from
    /// the blob store alone (root `AGENTS.md` invariant I1).
    ///
    /// **The index is a function of the blob set.** Manifests are indexed
    /// in canonical order (sequence, then principal id, then manifest
    /// hash), never the blob store's listing order, and every index write
    /// is order-independent (digests name sets of holders). The one
    /// exclusive claim is a principal's PG alias: if two manifests contest
    /// one, the earlier in canonical order wins.
    ///
    /// **A manifest the index cannot take never fails the rebuild.** It is
    /// quarantined with a typed [`QuarantineReason`] (malformed, naming
    /// blobs the store lacks, not bound to its principal, contesting a
    /// PG alias, or rivalling a commit already at its chain position), and so are that principal's
    /// later commits, so no chain is indexed with a gap. A manifest-shaped wire blob is
    /// quarantined too; only a backend failure fails the rebuild.
    ///
    /// This does not replay: it trusts the engine-written manifests plus
    /// the blob-presence and binding checks. The replaying rebuild is
    /// [`Self::rebuild_index_from_scratch_with_report`].
    #[tracing::instrument(skip(self))]
    pub async fn rebuild_index_with_report(&self) -> Result<RebuildReport, EngineError> {
        self.rebuild_pass(false).await
    }

    /// The rebuild pass. With `replay`, every manifest's blobs are also
    /// replayed onto its principal from genesis by the admission path
    /// ([`Self::build_commit`]), and a manifest whose commit the replay
    /// does not reproduce is quarantined ([`QuarantineReason::Unreplayable`]).
    pub(super) async fn rebuild_pass(&self, replay: bool) -> Result<RebuildReport, EngineError> {
        self.kept.clear();
        self.branches.clear_forks();
        self.states.clear();
        self.rebuild_pass_on(&self.indexer, replay).await
    }

    /// [`Self::rebuild_pass`] building into `index` rather than the
    /// engine's own, so a scan can run without touching the real index.
    pub(super) async fn rebuild_pass_on<X: Indexer + IndexerWrite>(
        &self,
        index: &X,
        replay: bool,
    ) -> Result<RebuildReport, EngineError> {
        // What was counted when the scan began: a write that lands during
        // it is kept, not overwritten by the scan's own total.
        let counted_at_start = self.stored_bytes();
        let Scan {
            found,
            mut verdict,
            verifier_rows,
        } = self.scan_store(index).await?;
        verifier_rows.keep_in(index).await?;
        let Found {
            mut manifests,
            mut branch_manifests,
            action_manifests,
            asserted,
            stored_bytes,
        } = found;

        manifests.sort_by(|(ha, a), (hb, b)| {
            (a.commit.sequence, &a.commit.principal_id, ha.as_bytes()).cmp(&(
                b.commit.sequence,
                &b.commit.principal_id,
                hb.as_bytes(),
            ))
        });
        let unbound = self.unbound_principals(&manifests).await?;
        verdict.quarantine_unbound(&manifests, &unbound);
        // Every later reader of a manifest reads it as the fork rule does, so
        // the ones that cannot be so read are classified here, once.
        drop_unreadable(&mut manifests, true, &unbound, &mut verdict);
        drop_unreadable(&mut branch_manifests, false, &unbound, &mut verdict);
        Self::note_self_revokes_of(index, manifests.iter().chain(&branch_manifests)).await?;

        let Walk {
            canonical: manifests,
            rest: branch_manifests,
        } = walk_chains(manifests, branch_manifests, &unbound, &asserted)?;
        let mut held = HeldRoots::new();
        for (_, m) in manifests.iter().chain(&branch_manifests) {
            held.entry(m.commit.principal_id.clone())
                .or_default()
                .push(held_of(&m.commit, &m.embedded)?);
        }

        // One memo for the whole rebuild: each embedded principal is replayed
        // once, whatever number of commits and actions pin it.
        let mut pass = Pass {
            replay,
            pins: PinSource::manifests(&manifests, &branch_manifests),
            replays: HashMap::new(),
            // What the last replaying rebuild quarantined: a pass that does
            // not replay cannot judge those manifests, so it keeps them out.
            skip: if replay {
                HashMap::new()
            } else {
                index.quarantined().await?.into_iter().collect()
            },
        };
        let histories = self
            .read_action_manifests(action_manifests, &pass.skip, &mut verdict.quarantined)
            .await?;
        let indexed = self
            .index_chains(index, &manifests, &unbound, &mut pass, &mut verdict)
            .await?;
        self.index_actions(index, histories, &mut pass, &mut verdict.quarantined)
            .await?;

        let branches = self
            .classify_branches(branch_manifests, &held, &mut verdict.quarantined)
            .await?;
        self.reconcile_branches(index, branches).await?;
        let written_during = self.stored_bytes().saturating_sub(counted_at_start);
        self.stored_bytes.store(
            stored_bytes.saturating_add(written_during),
            std::sync::atomic::Ordering::SeqCst,
        );

        let mut quarantined = verdict.quarantined;
        quarantined.sort_by_key(|q| *q.manifest.as_bytes());
        Ok(RebuildReport {
            indexed,
            quarantined,
        })
    }

    /// Read every blob of the store once, sorting each into what it is:
    /// the records of its kinds (the verifier's rows and the death and
    /// resync rows are written to `index` as they are met), the manifests
    /// to index, and what is quarantined.
    async fn scan_store<X: Indexer + IndexerWrite>(&self, index: &X) -> Result<Scan, EngineError> {
        let hashes: Vec<Blake3Hash> = self.blob_store.iter().await?.collect::<Result<_, _>>()?;
        let mut scan = Scan::default();
        for hash in hashes {
            let Some(data) = self.blob_store.get(&hash).await? else {
                continue;
            };
            scan.found.stored_bytes = scan
                .found
                .stored_bytes
                .saturating_add(u64::try_from(data.len()).unwrap_or(u64::MAX));
            self.scan_blob(&mut scan, index, hash, &data).await?;
        }
        Ok(scan)
    }

    /// Sort one blob of the store into `scan`.
    async fn scan_blob<X: Indexer + IndexerWrite>(
        &self,
        scan: &mut Scan,
        index: &X,
        hash: Blake3Hash,
        data: &[u8],
    ) -> Result<(), EngineError> {
        match RecordKind::of(data) {
            Some(RecordKind::Resync) => scan.resync(index, hash, data).await?,
            Some(RecordKind::Pin) => scan.pin(hash, data),
            Some(RecordKind::Position) => scan.position(hash, data),
            Some(RecordKind::Fork) => scan.fork(index, hash, data).await?,
            Some(RecordKind::Revoke) => scan.revoke(index, hash, data).await?,
            Some(RecordKind::ActionManifest) => scan.action(hash, data),
            Some(RecordKind::BranchManifest) => self.scan_branch(scan, hash, data).await?,
            Some(RecordKind::CommitManifest) => self.scan_commit(scan, hash, data).await?,
            None => scan.foreign(hash, data),
        }
        Ok(())
    }

    /// A retained branch's manifest: retained branches never reach the
    /// index, so a bad one costs only its own listing, never a chain
    /// position.
    async fn scan_branch(
        &self,
        scan: &mut Scan,
        hash: Blake3Hash,
        data: &[u8],
    ) -> Result<(), EngineError> {
        match decode_as::<CommitManifest>(RecordKind::BranchManifest, data) {
            Ok(mut m) if m.kind == BRANCH_MANIFEST_KIND => {
                m.commit.manifest = Some(hash);
                match self.check_manifest_supported(&hash, &m).await? {
                    Ok(()) => scan.found.branch_manifests.push((hash, m)),
                    Err(reason) => {
                        scan.verdict
                            .quarantine(hash, Some(m.commit.principal_id.clone()), reason);
                    },
                }
            },
            Ok(m) => scan.verdict.quarantine(
                hash,
                Some(m.commit.principal_id),
                QuarantineReason::Malformed(format!("branch manifest of kind {}", m.kind)),
            ),
            Err(e) => {
                scan.verdict
                    .quarantine(hash, None, QuarantineReason::Malformed(e.to_string()))
            },
        }
        Ok(())
    }

    /// A chain commit's manifest.
    async fn scan_commit(
        &self,
        scan: &mut Scan,
        hash: Blake3Hash,
        data: &[u8],
    ) -> Result<(), EngineError> {
        let mut manifest: CommitManifest = match decode_as(RecordKind::CommitManifest, data) {
            Ok(m) => m,
            Err(e) => {
                scan.verdict
                    .quarantine(hash, None, QuarantineReason::Malformed(e.to_string()));
                return Ok(());
            },
        };
        // Where a later read finds this commit's frame.
        manifest.commit.manifest = Some(hash);
        if let Err(reason) = self.check_manifest_supported(&hash, &manifest).await? {
            let principal_id = manifest.commit.principal_id;
            scan.verdict
                .break_chain_from(&principal_id, manifest.commit.sequence);
            scan.verdict.quarantine(hash, Some(principal_id), reason);
            return Ok(());
        }
        scan.found.manifests.push((hash, manifest));
        Ok(())
    }

    /// Note the keys a held commit revokes by its own signature as dead
    /// from the receipt of that commit, on every branch: derived from the
    /// manifests, which record when each was first seen (I1).
    async fn note_self_revokes_of<'m, X: Indexer + IndexerWrite>(
        index: &X,
        manifests: impl Iterator<Item = &'m (Blake3Hash, CommitManifest)>,
    ) -> Result<(), EngineError> {
        for (hash, manifest) in manifests {
            for tmb in self_revoked_keys(&manifest.commit) {
                index
                    .note_death(&tmb?, Cutoff(manifest.seen), *hash, &DeriveToken::new())
                    .await?;
            }
        }
        Ok(())
    }

    /// Index the canonical commits, in order, replaying each first when the
    /// pass replays. A commit the index cannot take is quarantined with
    /// every later commit of its principal, so no chain is indexed with a
    /// gap. Returns how many were indexed.
    async fn index_chains<X: Indexer + IndexerWrite>(
        &self,
        index: &X,
        manifests: &[(Blake3Hash, CommitManifest)],
        unbound: &HashMap<PrincipalGenesis, String>,
        pass: &mut Pass<'_>,
        verdict: &mut Verdict,
    ) -> Result<usize, EngineError> {
        let mut indexed = 0;
        for (hash, manifest) in manifests {
            let hash = *hash;
            let commit = &manifest.commit;
            if unbound.contains_key(&commit.principal_id) {
                continue;
            }
            if verdict
                .broken_from
                .get(&commit.principal_id)
                .is_some_and(|from| commit.sequence > *from)
            {
                verdict.quarantine(
                    hash,
                    Some(commit.principal_id.clone()),
                    QuarantineReason::Orphaned(
                        "an earlier commit of this principal was quarantined".into(),
                    ),
                );
                continue;
            }
            let refused = match pass.skip.get(&hash) {
                Some(why) => Err(format!("quarantined by the last scratch rebuild: {why}")),
                None if pass.replay => {
                    self.replay_manifest(&mut pass.replays, manifest, &pass.pins)
                        .await?
                },
                None => Ok(()),
            };
            if let Err(why) = refused {
                verdict.quarantine(
                    hash,
                    Some(commit.principal_id.clone()),
                    QuarantineReason::Unreplayable(why),
                );
                verdict.break_chain_at(&commit.principal_id, commit.sequence);
                continue;
            }
            if Self::index_manifest(index, hash, commit, verdict).await? {
                indexed += 1;
            }
        }
        Ok(indexed)
    }

    /// Write `commit` into `index`, re-pointing the chain where the index
    /// holds another commit at its position (it was built before a fork
    /// was resolved). `Ok(false)` is a commit the index refused, now
    /// quarantined in `verdict`.
    async fn index_manifest<X: Indexer + IndexerWrite>(
        index: &X,
        hash: Blake3Hash,
        commit: &IndexableCommit,
        verdict: &mut Verdict,
    ) -> Result<bool, EngineError> {
        let mut written = index.index_commit(commit, &DeriveToken::new()).await;
        if let Err(crate::index::IndexerError::Consistency(_)) = written {
            written = index
                .replace_chain_from(
                    &commit.principal_id,
                    commit.sequence,
                    std::slice::from_ref(commit),
                    &DeriveToken::new(),
                )
                .await;
        }
        let reason = match written {
            Ok(()) => return Ok(true),
            Err(crate::index::IndexerError::Conflict(why)) => QuarantineReason::Conflict(why),
            Err(crate::index::IndexerError::Consistency(why)) => QuarantineReason::Fork(why),
            Err(e) => return Err(e.into()),
        };
        verdict.quarantine(hash, Some(commit.principal_id.clone()), reason);
        verdict.break_chain_at(&commit.principal_id, commit.sequence);
        Ok(false)
    }

    /// Record each principal's action bundles once its chain is in, judged
    /// at their own `now` against the key history (SPEC 6.5). The naked
    /// revokes are not in force: a stored action was admitted when it
    /// arrived, and a revoke gates only what arrives after it (SPEC
    /// 14.12). A replaying pass keeps the ones its replay accepts; one that
    /// does not replay keeps those of a principal the index holds.
    async fn index_actions<X: Indexer + IndexerWrite>(
        &self,
        index: &X,
        histories: HashMap<PrincipalGenesis, ActionHistory>,
        pass: &mut Pass<'_>,
        quarantined: &mut Vec<QuarantinedManifest>,
    ) -> Result<(), EngineError> {
        let token = DeriveToken::new();
        for (principal_id, history) in histories {
            let mut orphaned = |bundle: HeldActions, reason| {
                quarantined.push(QuarantinedManifest {
                    manifest: bundle.manifest,
                    principal_id: Some(principal_id.clone()),
                    reason,
                });
            };
            let no_chain = || QuarantineReason::Orphaned("its principal has no chain".into());
            if pass.replay {
                let Some(principal) = pass.replays.get_mut(&principal_id) else {
                    for bundle in history {
                        orphaned(bundle, no_chain());
                    }
                    continue;
                };
                for bundle in history {
                    if let Err(e) = self
                        .apply_pins(principal, &pass.pins, &bundle.embedded)
                        .await
                    {
                        orphaned(bundle, QuarantineReason::Unreplayable(e.to_string()));
                        continue;
                    }
                    match cyphr::replay::replay_held(principal, &bundle.bundle).await {
                        Ok(_) => {
                            index
                                .keep_action(
                                    &principal_id,
                                    &bundle.manifest,
                                    &action_index_entries(
                                        &principal_id,
                                        &bundle.blobs,
                                        &bundle.bundle,
                                    )?,
                                    &token,
                                )
                                .await?;
                        },
                        Err(e) => orphaned(bundle, QuarantineReason::Unreplayable(e.to_string())),
                    }
                }
            } else if index.get_tip(&principal_id).await?.is_some() {
                for bundle in history {
                    index
                        .keep_action(
                            &principal_id,
                            &bundle.manifest,
                            &action_index_entries(&principal_id, &bundle.blobs, &bundle.bundle)?,
                            &token,
                        )
                        .await?;
                }
            } else {
                for bundle in history {
                    orphaned(bundle, no_chain());
                }
            }
        }
        Ok(())
    }

    /// Read back the scanned action manifests' bundles by principal,
    /// quarantining any whose blobs are missing or are not an
    /// action-only bundle, and, in a pass that does not replay, any the
    /// last scratch rebuild quarantined (`skip`).
    pub(super) async fn read_action_manifests(
        &self,
        manifests: Vec<(Blake3Hash, ActionManifest)>,
        skip: &HashMap<Blake3Hash, String>,
        quarantined: &mut Vec<QuarantinedManifest>,
    ) -> Result<HashMap<PrincipalGenesis, ActionHistory>, EngineError> {
        let mut histories: HashMap<PrincipalGenesis, ActionHistory> = HashMap::new();
        'manifests: for (hash, manifest) in manifests {
            let mut reject = |reason| {
                quarantined.push(QuarantinedManifest {
                    manifest: hash,
                    principal_id: Some(manifest.principal_id.clone()),
                    reason,
                });
            };
            if let Some(why) = skip.get(&hash) {
                reject(QuarantineReason::Unreplayable(format!(
                    "quarantined by the last scratch rebuild: {why}"
                )));
                continue;
            }
            let mut blobs = Vec::with_capacity(manifest.blob_hashes.len());
            for blob in &manifest.blob_hashes {
                let Some(data) = self.blob_store.get(blob).await? else {
                    reject(QuarantineReason::Unsupported(format!(
                        "action manifest {hash} names blob {blob}, which is not stored"
                    )));
                    continue 'manifests;
                };
                blobs.push(data);
            }
            match action_bundle(blobs) {
                Ok(bundle) => histories
                    .entry(manifest.principal_id.clone())
                    .or_default()
                    .push(HeldActions {
                        manifest: hash,
                        blobs: manifest.blob_hashes,
                        embedded: manifest.embedded,
                        bundle,
                    }),
                Err(why) => reject(QuarantineReason::Malformed(format!(
                    "action manifest {hash}: {why}"
                ))),
            }
        }
        for bundles in histories.values_mut() {
            replay_order(bundles);
        }
        Ok(histories)
    }

    /// Make the branch table of `index` the rows a rebuild derived: each
    /// is kept, and a row of a principal the index holds that the rebuild
    /// did not derive (a crash between a promotion's writes leaves one) is
    /// dropped, so the table is a function of the blobs (I1).
    pub(super) async fn reconcile_branches<X: Indexer + IndexerWrite>(
        &self,
        index: &X,
        derived: HashMap<PrincipalGenesis, Vec<BranchRow>>,
    ) -> Result<(), EngineError> {
        const PAGE: usize = 256;
        let token = DeriveToken::new();
        let mut after: Option<PrincipalGenesis> = None;
        loop {
            let page = index.principals_after(after.as_ref(), PAGE).await?;
            for summary in &page {
                let wanted = derived.get(&summary.principal_id);
                for row in index.branches(&summary.principal_id).await? {
                    if wanted.is_none_or(|rows| rows.iter().all(|r| r.id != row.id)) {
                        index
                            .drop_branch(&summary.principal_id, &row.id, &token)
                            .await?;
                    }
                }
            }
            match page.last() {
                Some(last) => after = Some(last.principal_id.clone()),
                None => break,
            }
        }
        for (principal_id, rows) in &derived {
            for row in rows {
                index.keep_branch(principal_id, row, &token).await?;
            }
        }
        Ok(())
    }

    /// Decide which stored manifests the canonical walk left out
    /// ([`walk_chains`]) are branches of the index just rebuilt. A branch is
    /// kept only if it forks the canonical chain: the canonical commit at
    /// its position exists and is a different commit, and its `pre` is the
    /// canonical parent's PR or the PR of a branch kept one position below
    /// (a branch extending a branch, as an unresolved fork's two extended
    /// heads leave). The rest are quarantined.
    ///
    /// The index is already final when this runs and is never read to
    /// decide the canonical chain here, so the result is a function of the
    /// blob set: manifests are taken by position, then in hash order, which
    /// fixes the order a branch can extend a kept branch. The retention
    /// caps ([`BRANCH_LIMIT`]) are admission rules and are not applied
    /// here.
    pub(super) async fn classify_branches(
        &self,
        mut branch_manifests: Vec<(Blake3Hash, CommitManifest)>,
        held: &HeldRoots,
        quarantined: &mut Vec<QuarantinedManifest>,
    ) -> Result<HashMap<PrincipalGenesis, Vec<BranchRow>>, EngineError> {
        branch_manifests.sort_by_key(|(hash, m)| (m.commit.sequence, *hash.as_bytes()));
        let mut kept: HashMap<PrincipalGenesis, Vec<BranchRow>> = HashMap::new();
        // The PRs of the branches kept so far, by principal and position.
        let mut kept_prs: std::collections::HashSet<(PrincipalGenesis, u64, TaggedDigest)> =
            std::collections::HashSet::new();
        for (hash, manifest) in branch_manifests {
            let CommitManifest {
                commit,
                kind,
                seen,
                embedded,
                ..
            } = manifest;
            let tip = commit.primary()?.commit_id.to_string();
            // A commit manifest that lost the canonical walk but extends a
            // held commit is fork evidence: whatever keeps it out of the
            // branch table, it is reported as a fork, never as damage.
            let child = held_of(&commit, &embedded)?;
            let fork = kind == COMMIT_MANIFEST_KIND
                && match &commit.pre {
                    None => commit.sequence == 0,
                    Some(_) => held.get(&commit.principal_id).is_some_and(|of_principal| {
                        of_principal.iter().any(|parent| child.extends(parent))
                    }),
                };
            let unless_fork = |why: String, otherwise: fn(String) -> QuarantineReason| {
                if fork {
                    QuarantineReason::Fork(why)
                } else {
                    otherwise(why)
                }
            };
            let mut reject = |reason: QuarantineReason| {
                quarantined.push(QuarantinedManifest {
                    manifest: hash,
                    principal_id: Some(commit.principal_id.clone()),
                    reason,
                });
            };
            let from = commit.sequence.saturating_sub(1);
            let chain = self
                .chain(&commit.principal_id, Some(from), Some(commit.sequence))
                .await?;
            // A branch past the canonical head (refused while the principal
            // was in Error) has no canonical commit at its position; its
            // `pre` still must name the head or a kept branch, below.
            let canonical = chain.iter().find(|c| c.sequence == commit.sequence);
            if canonical.is_some_and(|c| c.commit_id.to_string() == tip) {
                reject(QuarantineReason::Conflict(
                    "branch is the canonical commit at its position".into(),
                ));
                continue;
            }
            let parent = chain.iter().find(|c| c.sequence + 1 == commit.sequence);
            let on_branch = |pre: &TaggedDigest| {
                commit.sequence > 0
                    && kept_prs.contains(&(
                        commit.principal_id.clone(),
                        commit.sequence - 1,
                        pre.clone(),
                    ))
            };
            if commit.pre.as_ref() != parent.map(|c| &c.pr)
                && !commit.pre.as_ref().is_some_and(on_branch)
            {
                reject(unless_fork(
                    "branch's pre is not the canonical parent's PR".into(),
                    QuarantineReason::Orphaned,
                ));
                continue;
            }
            let of_principal = kept.entry(commit.principal_id.clone()).or_default();
            if of_principal
                .iter()
                .any(|b| b.id.to_string() == tip && b.sequence == commit.sequence)
            {
                continue;
            }
            // No quota here: the caps bound what ingest admits, and a
            // promotion retains its displaced commits past them, so a
            // quota in the rebuild would drop a once-canonical commit the
            // live store keeps (I1).
            match row_of(&commit, seen, hash, &embedded) {
                Ok(row) => of_principal.push(row),
                Err(why) => {
                    reject(QuarantineReason::Malformed(why.to_string()));
                    continue;
                },
            }
            for pr in &commit.prs {
                kept_prs.insert((commit.principal_id.clone(), commit.sequence, pr.clone()));
            }
        }
        Ok(kept)
    }

    /// A corruption detector, not a security boundary. Without replay: the
    /// genesis a principal's first sequence-0 manifest (in canonical
    /// order) discloses in its blobs ([`disclosed_genesis`]) must derive
    /// the principal id the manifests carry ([`record_key`]). Returns each failing principal with
    /// why; they are quarantined.
    ///
    /// Scope: a principal whose blobs disclose no genesis is not judged
    /// here (the replaying rebuild quarantines it), and when several
    /// sequence-0 manifests claim one id only the first is checked. The
    /// guarantee that a forged manifest cannot re-point a principal comes
    /// from the manifest keyspace plus the single writer
    /// ([`COMMIT_MANIFEST_PREFIX`], [`cyphr::replay::StoredCoz::to_wire`]), not from this
    /// check.
    pub(super) async fn unbound_principals(
        &self,
        manifests: &[(Blake3Hash, CommitManifest)],
    ) -> Result<HashMap<PrincipalGenesis, String>, EngineError> {
        let mut firsts: HashMap<&PrincipalGenesis, &CommitManifest> = HashMap::new();
        for (_, manifest) in manifests {
            if manifest.commit.sequence == 0 {
                firsts
                    .entry(&manifest.commit.principal_id)
                    .or_insert(manifest);
            }
        }
        let mut unbound = HashMap::new();
        let mut principals: Vec<&PrincipalGenesis> = manifests
            .iter()
            .map(|(_, m)| &m.commit.principal_id)
            .collect();
        principals.sort_unstable();
        principals.dedup();
        for principal_id in principals {
            let Some(first) = firsts.get(principal_id) else {
                unbound.insert(
                    principal_id.clone(),
                    "no sequence-0 manifest for the principal".to_string(),
                );
                continue;
            };
            // Blobs that form no commit disclose no genesis, and this pass
            // does not judge them (the replaying rebuild quarantines them).
            let bundle = match self.manifest_commit(first).await? {
                Ok(bundle) => bundle,
                Err(ShapeFault::Decode(_)) => continue,
                Err(count) => {
                    return Err(EngineError::MalformedBlob(format!(
                        "a commit manifest: {count}"
                    )));
                },
            };
            // Without a disclosed genesis the id cannot be proven from
            // blobs; this pass does not judge it (the replaying rebuild
            // quarantines it).
            let genesis = match disclosed_genesis(bundle.decoded()) {
                Some(Ok(genesis)) => genesis,
                None => continue,
                Some(Err(e)) => {
                    unbound.insert(
                        principal_id.clone(),
                        format!("genesis not derivable from its blobs: {e}"),
                    );
                    continue;
                },
            };
            // The key is a function of the record (I1: not of what a
            // manifest claims), so that one commit is replayed, not the
            // chain ([`record_key`]).
            let derived = record_key(&genesis, bundle.decoded()).await;
            // Strict by decision: the project is pre-1.0 with nothing
            // deployed, so a store keyed by a PG-to-be exists only in test
            // runs and needs no lenient branch.
            if derived.as_ref() != Some(principal_id) {
                unbound.insert(
                    principal_id.clone(),
                    "its first commit does not derive this id as its key".to_string(),
                );
            }
        }
        Ok(unbound)
    }

    /// Replay `commit`'s blobs onto its principal (`replays` holds each
    /// principal's state, advanced manifest by manifest in sequence order)
    /// and compare the commit the admission path builds with the one the
    /// manifest records. `Ok(Err(why))` is a manifest to quarantine.
    ///
    /// A principal is replayed from the genesis its sequence-0 blobs
    /// disclose ([`disclosed_genesis`]): every chain begins with a genesis
    /// commit (SPEC 5.1), so one that discloses none is quarantined.
    pub(super) async fn replay_manifest(
        &self,
        replays: &mut HashMap<PrincipalGenesis, cyphr::Principal<cyphr::eml::MemoryStorage>>,
        manifest: &CommitManifest,
        pins: &PinSource<'_>,
    ) -> Result<Result<(), String>, EngineError> {
        let commit = &manifest.commit;
        let bundle = match self.manifest_commit(manifest).await? {
            Ok(bundle) => bundle,
            Err(ShapeFault::Decode(why)) => {
                return Ok(Err(format!("its blobs do not replay: {why}")));
            },
            Err(count) => {
                return Err(EngineError::MalformedBlob(format!(
                    "a commit manifest: {count}"
                )));
            },
        };
        let principal = match replays.entry(commit.principal_id.clone()) {
            std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
            std::collections::hash_map::Entry::Vacant(e) => {
                let Some(genesis) = disclosed_genesis(bundle.decoded()) else {
                    return Ok(Err("its first commit discloses no genesis".into()));
                };
                let opened = match genesis {
                    Ok(genesis) => {
                        Self::principal_from_genesis(genesis, cyphr::eml::MemoryStorage::new())
                            .await
                    },
                    Err(e) => Err(e),
                };
                match opened {
                    Ok(principal) => e.insert(principal),
                    Err(e) => return Ok(Err(format!("genesis does not replay: {e}"))),
                }
            },
        };
        // The embedded principals the commit was admitted through are
        // replayed from the manifests themselves: the index that would
        // serve them is being rebuilt.
        if let Err(e) = self.apply_pins(principal, pins, &manifest.embedded).await {
            return Ok(Err(format!("an embedded principal does not replay: {e}")));
        }
        let built = Self::build_commit(
            principal,
            bundle.decoded(),
            &commit.principal_id,
            commit.sequence,
        )
        .await;
        let StagedBuild {
            commit: mut replayed,
            staged,
            ..
        } = match built {
            Ok(build) => build,
            Err(e) => return Ok(Err(format!("its blobs do not replay: {e}"))),
        };
        if let Err(e) = staged.commit().await {
            return Ok(Err(format!("its blobs do not replay: {e}")));
        }
        // `store_manifest` fills these in at ingest.
        replayed.manifest = commit.manifest;
        replayed.blob_hashes.clone_from(&commit.blob_hashes);
        for (coz, hash) in replayed.cozies.iter_mut().zip(&commit.blob_hashes) {
            coz.blob_hash = *hash;
        }
        let same = serde_json::to_value(&replayed).ok() == serde_json::to_value(commit).ok();
        Ok(if same {
            Ok(())
        } else {
            Err("it records a commit its blobs do not yield".into())
        })
    }

    /// The bundle a commit manifest records: its blobs grouped by its
    /// shape, with the keys its commit introduced.
    pub(super) async fn manifest_bundle(
        &self,
        manifest: &CommitManifest,
    ) -> Result<CommitWire, EngineError> {
        self.manifest_commit(manifest)
            .await?
            .map_err(|e| EngineError::MalformedBlob(format!("a commit manifest: {e}")))
    }

    /// [`Self::manifest_bundle`], with the blobs that form no commit left
    /// to the caller: a rebuild quarantines them, a read refuses them.
    pub(super) async fn manifest_commit(
        &self,
        manifest: &CommitManifest,
    ) -> Result<Result<CommitWire, ShapeFault>, EngineError> {
        let blobs = self.read_blobs(&manifest.commit.blob_hashes).await?;
        Ok(manifest
            .shape
            .commit(blobs, key_entries(&manifest.commit.keys)))
    }

    /// Discard the index and rebuild it from every durable manifest.
    ///
    /// The full-recovery form of [`Self::rebuild_index_from_manifests`]
    /// ([recovery-reindex], [recovery-convergence]): the index is a
    /// rebuildable cache of the blob store (root `AGENTS.md` I1), so
    /// clearing it first also drops any entry no manifest backs. `clear`
    /// requires a [`DeriveToken`] that only this crate can mint, which is
    /// why the clear lives here rather than at the call site.
    ///
    /// Unlike the heal pass, this rebuild trusts no manifest it can check:
    /// each principal is replayed from genesis through the admission path
    /// ([`Self::build_commit`]), manifest by manifest in sequence order, and
    /// a manifest recording a commit its blobs do not yield is quarantined
    /// ([`QuarantineReason::Unreplayable`]) with the rest of its chain, as
    /// is a principal whose sequence-0 blobs disclose no genesis (every
    /// chain begins with a genesis commit, SPEC 5.1).
    ///
    /// Known cost: the rebuild replays the whole store twice, the first
    /// time into a throwaway in-memory index (the quarantine set is
    /// written before the index is cleared, so a crash between the clear
    /// and the re-index cannot re-admit a quarantined manifest), and holds
    /// that index until the first pass ends. It is an operator-run
    /// recovery, not a request path, so the cost is accepted.
    #[tracing::instrument(skip(self))]
    pub async fn rebuild_index_from_scratch(&self) -> Result<usize, EngineError> {
        Ok(self.rebuild_index_from_scratch_with_report().await?.indexed)
    }

    /// [`Self::rebuild_index_from_scratch`], reporting what it quarantined.
    #[tracing::instrument(skip(self))]
    pub async fn rebuild_index_from_scratch_with_report(
        &self,
    ) -> Result<RebuildReport, EngineError> {
        // The quarantine set is written before the index is cleared. It
        // derives from a replaying scan, which runs into a throwaway index
        // first: a failure after the clear and before the re-index then
        // leaves a store whose next heal, which trusts the manifests and
        // honours the set, keeps a quarantined manifest out.
        let scan = self
            .rebuild_pass_on(&crate::index::MemoryIndexer::new(), true)
            .await?;
        self.indexer
            .set_quarantined(&Self::quarantine_set(&scan), &DeriveToken::new())
            .await?;
        self.indexer.clear(&DeriveToken::new()).await?;
        let report = self.rebuild_pass(true).await?;
        self.indexer
            .set_quarantined(&Self::quarantine_set(&report), &DeriveToken::new())
            .await?;
        // This pass is a full heal: without marking it, the first read
        // would run the trusting heal pass and re-index the manifests this
        // one quarantined. Already set means a heal ran earlier, which the
        // clear above has superseded either way.
        self.healed.mark();
        Ok(report)
    }

    /// The quarantine set a rebuild report records in the index.
    pub(super) fn quarantine_set(report: &RebuildReport) -> Vec<(Blake3Hash, String)> {
        report
            .quarantined
            .iter()
            .map(|q| (q.manifest, format!("{:?}", q.reason)))
            .collect()
    }
}

/// Remove the manifests the fork rule cannot read (a signer or key that is no
/// thumbprint) and quarantine each as malformed, a chain commit breaking its
/// principal's chain from there. A principal already quarantined as unbound
/// keeps that reason.
fn drop_unreadable(
    manifests: &mut Vec<(Blake3Hash, CommitManifest)>,
    canonical: bool,
    unbound: &HashMap<PrincipalGenesis, String>,
    verdict: &mut Verdict,
) {
    manifests.retain(|(hash, m)| {
        let Err(why) = held_of(&m.commit, &m.embedded) else {
            return true;
        };
        let principal_id = m.commit.principal_id.clone();
        if !unbound.contains_key(&principal_id) {
            if canonical {
                verdict.break_chain_from(&principal_id, m.commit.sequence);
            }
            verdict.quarantine(
                *hash,
                Some(principal_id),
                QuarantineReason::Malformed(format!("commit manifest {hash}: {why}")),
            );
        }
        false
    });
}
