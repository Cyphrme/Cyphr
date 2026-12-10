//! # Resync proofs
//!
//! The resync proofs of possession this node holds (SPEC 13, 15.8 item 2),
//! by principal and asserted tip: a cache of the resync records in the
//! blob store (I1), in the index's resync table, filled by the rebuild scan
//! and by [`StorageEngine::submit_resync`].

use std::collections::HashMap;

use cyphr::PrincipalGenesis;
use cyphr::fork::{Consensus, Judged, SignerAt, assessment, judge_pop};
use cyphr::replay::CommitBundle;
use cyphr::resync::{ParsedResync, VerifiedResync};
use cyphr::state::TaggedDigest;

use super::StorageEngine;
use super::branches::{Retained, held_of, retained_line};
use super::canonical::blob_hashes_of;
use super::error::EngineError;
use super::read::StoredChain;
use super::records::{EmbeddedPin, RecordKind, ResyncRecord, Shape, decode_as, encode_as};
use crate::KeyEntry;
use crate::blob::BlobStore;
use crate::index::{DeriveToken, IndexableCommit, Indexer, IndexerWrite, ResyncRow, TipState};

/// The Principal Roots each principal's held resync proofs assert, as a
/// rebuild's scan gathers them for the walk of the chains
/// ([`walk_chains`]): scan-local, the table is where they are held.
pub(super) type Asserted = HashMap<PrincipalGenesis, Vec<cyphr::fork::Asserted>>;

/// What [`StorageEngine::submit_resync`] did with a PoP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResyncReceipt {
    /// The principal's storage key.
    pub pg: cyphr::PrincipalGenesis,
    /// The asserted tip's PR.
    pub id: TaggedDigest,
    /// What was done with the PoP.
    pub outcome: ResyncOutcome,
}

/// What a PoP did: the three states `stored` and `promoted` can take
/// together (a promoted PoP is always stored).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResyncOutcome {
    /// This signer's PoP for this tip was already held: nothing was stored.
    AlreadyHeld,
    /// The PoP and its line are kept; the line did not become the chain.
    Kept,
    /// The PoP made the line it asserts the principal's chain.
    Promoted,
}

impl ResyncReceipt {
    /// Whether the PoP was stored by this call.
    #[must_use]
    pub fn stored(&self) -> bool {
        self.outcome != ResyncOutcome::AlreadyHeld
    }

    /// Whether the PoP made the line it asserts the principal's chain.
    #[must_use]
    pub fn promoted(&self) -> bool {
        self.outcome == ResyncOutcome::Promoted
    }
}

/// The commits a PoP's line carries that were not held, with the embedded
/// principals each was authorized through.
type Carried = Vec<(IndexableCommit, Vec<EmbeddedPin>)>;

/// What one `submit_resync` call reads once it holds the principal's write
/// lock, shared by the steps that follow.
#[derive(Clone, Copy)]
struct ResyncCall<'a> {
    pg: &'a PrincipalGenesis,
    genesis: &'a crate::Genesis,
    stored: &'a StoredChain,
    rivals: &'a [Retained],
    resync: &'a ParsedResync,
    line: &'a [CommitBundle],
}

/// What a PoP does to the verdict over everything held.
struct ResyncVerdict {
    /// The proof, verified against the signer's key at the asserted tip.
    proof: VerifiedResync,
    /// The proof makes another line the principal's chain.
    promote: bool,
    /// The carried commits are kept outside the caps.
    force: bool,
    /// The head of the verdict with the proof counted.
    head: Option<String>,
}

impl<B: BlobStore, I: Indexer + IndexerWrite, S: cyphr::eml::Storage> StorageEngine<B, I, S> {
    /// Accept a resync proof of possession (SPEC 13, 15.8 item 2) for the tip
    /// it asserts, keeping one blob per asserted PR. The proof names a tip's
    /// Principal Root as its `id` and is signed by a key active at that tip,
    /// `now` required and no window tested. The tip is held, or `line` carries
    /// the commits from a held commit up to it; a line is verified as any
    /// commit is, and its unheld commits are kept within the caps, or past
    /// them when the proof would change the standing or the fork point (rule
    /// X). Where the fork rule is Active on a line that is not the chain, that
    /// line becomes the chain outside the caps and the displaced chain is
    /// retained. The signer's key must not be dead at `now` (SPEC 6.4); a PoP
    /// by a signer who already has one for the tip stores nothing.
    ///
    /// # Errors
    ///
    /// [`EngineError::InvalidInput`] for a malformed proof,
    /// [`EngineError::NotFound`] for a principal not stored or a tip neither
    /// held nor carried, [`EngineError::Protocol`] for an inactive signer key
    /// or bad signature, [`EngineError::DeadKey`] for a revoked signer, and
    /// [`EngineError::BranchLimit`] for a line the caps refuse. A refusal
    /// stores nothing.
    pub async fn submit_resync(
        &self,
        pg: &PrincipalGenesis,
        resync: &ParsedResync,
        line: &[CommitBundle],
    ) -> Result<ResyncReceipt, EngineError> {
        self.writable()?;
        self.ensure_healed().await?;
        let pg = self
            .stored_id(pg)
            .await?
            .ok_or_else(|| EngineError::NotFound(format!("no principal {pg} is stored")))?;
        let pg = &pg;
        // A proof naming any hash family's spelling of a held PR asserts
        // that tip, as the first spelling does.
        let named = self.held_spelling(pg, resync.id()).await?;
        let resync = &match named {
            Some(held) => resync.clone().naming(held),
            None => resync.clone(),
        };
        let receipt = |outcome| ResyncReceipt {
            pg: pg.clone(),
            id: resync.id().clone(),
            outcome,
        };

        // Cheapest refusals first, before the line is read and before the
        // principal's write lock is taken, so a refusal costs what the
        // sender's PoP costs and not what its line does.
        self.refuse_resync_early(pg, resync).await?;
        if self.is_asserted(pg, resync.id(), resync.tmb()).await? {
            return Ok(receipt(ResyncOutcome::AlreadyHeld));
        }

        let genesis = self.genesis_of_stored(pg).await?;
        let lock = self.principal_lock(pg);
        let write = Self::lock_writes(&lock, pg).await;
        // Held across the line work below: this signer's PoP for this tip
        // that landed while this one waited for the lock leaves nothing to
        // do.
        if self.is_asserted(pg, resync.id(), resync.tmb()).await? {
            return Ok(receipt(ResyncOutcome::AlreadyHeld));
        }
        let stored = self.stored_entries(pg, None).await?;
        let rivals = self.retained(pg).await?;
        let call = ResyncCall {
            pg,
            genesis: &genesis,
            stored: &stored,
            rivals: &rivals,
            resync,
            line,
        };

        // The chain's state, read once under the lock: the signer and the
        // verdict both judge against it, and it is kept back below.
        let tip = self
            .indexer
            .get_tip(pg)
            .await?
            .ok_or_else(|| EngineError::NotFound(format!("principal {pg} has no tip")))?;
        let chain = self.verified(pg, Some(&genesis), &tip, &write).await?;
        let state = chain.principal.state();

        let (key, carried) = self.resync_signer(&call, state).await?;
        let verdict = self
            .resync_verdict(pg, resync, &key, &carried, &tip)
            .await?;

        let built: Vec<IndexableCommit> = carried.iter().map(|(c, _)| c.clone()).collect();
        // I1 order: the carried commits, then the record, then the chain.
        self.keep_carried(pg, carried, line, verdict.force).await?;
        self.keep_resync_record(pg, &verdict.proof).await?;
        if !verdict.promote {
            // The chain is unchanged: its state stands for the next use.
            self.keep(
                state.clone(),
                &tip.commit_id,
                tip.commit_count,
                chain.embeds,
                &write,
            );
            return Ok(receipt(ResyncOutcome::Kept));
        }
        self.promote_asserted_line(&call, verdict.head, built)
            .await?;
        Ok(receipt(ResyncOutcome::Promoted))
    }

    /// The spelling the chain, or else a retained rival, states for the held
    /// PR that `id` names in any hash family; `None` when `id` is no PR of a
    /// held commit.
    async fn held_spelling(
        &self,
        pg: &PrincipalGenesis,
        id: &TaggedDigest,
    ) -> Result<Option<TaggedDigest>, EngineError> {
        for holder in self.indexer.resolve_digest_holders(id).await? {
            if holder.pg.as_ref() != Some(pg) || !holder.principal_root {
                continue;
            }
            let Some(at) = holder.sequence else { continue };
            let at_seq = self.chain(pg, Some(at), Some(at)).await?;
            if let Some(first) = at_seq.first() {
                return Ok(Some(first.pr.clone()));
            }
        }
        for rival in self.retained(pg).await? {
            if rival.prs.contains(id) {
                return Ok(Some(rival.pr.clone()));
            }
        }
        Ok(None)
    }

    /// The refusals a PoP can earn before its line is read: the signer must
    /// be a key this principal ever held (its chain's or a retained
    /// branch's) and its signature must verify, and the key must not be
    /// dead at receipt.
    async fn refuse_resync_early(
        &self,
        pg: &PrincipalGenesis,
        resync: &ParsedResync,
    ) -> Result<(), EngineError> {
        let ever_held = match self.at_tip(pg).await? {
            Some(at_tip) => at_tip.ever_held_keys().contains(resync.tmb()),
            None => false,
        };
        if !ever_held {
            let retained_key = self
                .retained(pg)
                .await?
                .iter()
                .flat_map(|r| r.keys.iter())
                .find(|k| k.tmb == resync.tmb().to_b64())
                .and_then(|k| k.to_key().ok())
                .ok_or(EngineError::Protocol(cyphr::Error::UnknownKey))?;
            resync
                .clone()
                .verify(&retained_key)
                .map_err(|_| EngineError::Protocol(cyphr::Error::InvalidSignature))?;
        }
        if self.is_dead_on_receipt(resync.tmb()).await? {
            return Err(EngineError::DeadKey {
                key: resync.tmb().to_b64(),
            });
        }
        Ok(())
    }

    /// The signer's key at the asserted tip, and the commits of the carried
    /// line not yet held. The tip is on the chain, on a retained line, or
    /// at the end of the carried line.
    async fn resync_signer(
        &self,
        call: &ResyncCall<'_>,
        state: &cyphr::PrincipalState,
    ) -> Result<(cyphr::Key, Carried), EngineError> {
        let ResyncCall {
            pg,
            genesis,
            stored,
            rivals,
            resync,
            line,
        } = *call;
        let tip_id = resync.id();
        if let Some(at) = stored.prs.iter().position(|pr| pr == tip_id) {
            // The asserted tip is on the chain: the signer's key history,
            // read off the state at the chain's tip, says whether it was
            // active at that position, so nothing is replayed.
            let key = state
                .key_at_position(resync.tmb(), at as u64)
                .cloned()
                .ok_or(EngineError::Protocol(cyphr::Error::UnknownKey))?;
            Ok((key, Vec::new()))
        } else if let Some(rival) = rivals.iter().find(|r| r.pr == *tip_id) {
            let principal = self
                .replay_line(pg, genesis, stored, rivals, rival)
                .await?
                .ok_or_else(|| {
                    EngineError::MalformedBlob(format!(
                        "the retained line to {tip_id} no longer replays"
                    ))
                })?
                .principal;
            Ok((Self::active_key(&principal, resync.tmb())?, Vec::new()))
        } else if line.is_empty() {
            Err(EngineError::NotFound(format!(
                "the asserted tip {tip_id} is not held and no line carries it"
            )))
        } else {
            let attached = self
                .attach_line(
                    pg,
                    genesis,
                    stored,
                    rivals,
                    state,
                    line,
                    &tip_id.to_string(),
                )
                .await?
                .ok_or_else(|| {
                    EngineError::NotFound(format!(
                        "the line does not extend a held commit up to {tip_id}"
                    ))
                })?;
            self.refuse_dead_arrivals(pg, line, attached.commits.len())
                .await?;
            let key = Self::active_key(&attached.principal, resync.tmb())?;
            Ok((key, attached.commits))
        }
    }

    /// Arrivals pass the revoke gate: the first `count` bundles of `line`
    /// that are not already held are refused when a key they use is dead. A
    /// commit already held is not judged again (SPEC 14.12).
    async fn refuse_dead_arrivals(
        &self,
        pg: &PrincipalGenesis,
        line: &[CommitBundle],
        count: usize,
    ) -> Result<(), EngineError> {
        for bundle in line.iter().take(count) {
            let hashes = blob_hashes_of(bundle);
            let held = self.is_retained(pg, &hashes, &Shape::of(bundle)).await?
                || self.is_already_stored(pg, bundle).await?;
            if !held {
                self.refuse_dead(bundle).await?;
            }
        }
        Ok(())
    }

    /// What the proof does to the verdict over everything held: whether it
    /// makes a line the chain, and whether the commits it carries are kept
    /// past the caps (it changes the standing or the fork point).
    async fn resync_verdict(
        &self,
        pg: &PrincipalGenesis,
        pop: &ParsedResync,
        key: &cyphr::Key,
        carried: &Carried,
        tip: &TipState,
    ) -> Result<ResyncVerdict, EngineError> {
        let lowest = carried.iter().map(|(c, _)| c.sequence).min();
        let mut asserted = self.asserted(pg).await?;
        let held = self.held_with(pg, lowest).await?;
        let before = assessment(&held, &asserted);
        let tip_id = tip.commit_id.to_string();
        let chain_tip = Some(tip_id.as_str());
        let mut with_line = held;
        for (commit, embedded) in carried {
            with_line.push(held_of(commit, embedded)?);
        }
        // The one judgement of a proof: a signature that fails is refused,
        // and so is a key added after the fork point, which is no key of
        // the principal at the contest the proof would decide (SPEC 15.8,
        // 13). Nothing is kept before it.
        let proof = match judge_pop(pop.clone(), &with_line, |_, _| SignerAt::Key(key.clone())) {
            Judged::Speaks(proof) => {
                asserted.push(proof.asserted());
                *proof
            },
            Judged::Refuted => {
                return Err(EngineError::Protocol(cyphr::Error::InvalidSignature));
            },
            Judged::Silent | Judged::Unplaced => {
                return Err(EngineError::Protocol(cyphr::Error::UnknownKey));
            },
        };
        let after = assessment(&with_line, &asserted);
        let head = after.heads.first().map(ToString::to_string);
        let promote = after.consensus == Consensus::Active && head.as_deref() != chain_tip;
        let force =
            promote || after.consensus != before.consensus || after.fork_point != before.fork_point;
        Ok(ResyncVerdict {
            proof,
            promote,
            force,
            head,
        })
    }

    /// Keep the carried commits as retained branches, `force` lifting the
    /// caps. A refusal is answered through the principal's state.
    async fn keep_carried(
        &self,
        pg: &PrincipalGenesis,
        carried: Carried,
        line: &[CommitBundle],
        force: bool,
    ) -> Result<(), EngineError> {
        for ((commit, embedded), bundle) in carried.into_iter().zip(line) {
            if let Err(refusal) = self
                .keep_branch_with(bundle, commit, embedded.as_slice(), force)
                .await
            {
                return Err(self.answer_in_error(pg, refusal).await);
            }
        }
        Ok(())
    }

    /// Store the proof's record blob, make it durable, and index it by the
    /// tip it asserts.
    async fn keep_resync_record(
        &self,
        pg: &PrincipalGenesis,
        proof: &VerifiedResync,
    ) -> Result<(), EngineError> {
        let bytes = encode_resync_record(pg, proof)?;
        self.ensure_room(u64::try_from(bytes.len()).unwrap_or(u64::MAX))?;
        let record = self.put_counted(&bytes).await?;
        self.persist_record().await?;
        self.indexer
            .keep_resync(
                pg,
                &ResyncRow {
                    pr: proof.id().clone(),
                    signer: proof.tmb().clone(),
                    record,
                },
                &DeriveToken::new(),
            )
            .await?;
        Ok(())
    }

    /// Make the line ending at `head` the principal's chain. `built` is the
    /// commits this call carried.
    async fn promote_asserted_line(
        &self,
        call: &ResyncCall<'_>,
        head: Option<String>,
        built: Vec<IndexableCommit>,
    ) -> Result<(), EngineError> {
        let ResyncCall {
            pg,
            genesis,
            stored,
            ..
        } = *call;
        let head = head.ok_or_else(|| {
            EngineError::Indexer(crate::index::IndexerError::Consistency(format!(
                "the resync of {pg} promotes with no head"
            )))
        })?;
        let rivals = self.retained(pg).await?;
        let rival = rivals
            .iter()
            .find(|r| r.tip.tip.to_string() == head)
            .ok_or_else(|| {
                EngineError::Indexer(crate::index::IndexerError::Consistency(format!(
                    "the head {head} of {pg} is neither the chain's tip nor retained"
                )))
            })?;
        // A line this call carried whole was applied once already, to verify
        // it: the commits it built are the chain's, so the line is not
        // replayed again and n commits cost n applications. A line that
        // reaches back into commits already retained is replayed.
        let retained_line = retained_line(&rivals, rival);
        let (line, mut line_commits) = if built.len() == retained_line.len()
            && built
                .last()
                .map(|c| c.commit_ids.first())
                .is_some_and(|c| c.to_string() == head)
        {
            (retained_line, built)
        } else {
            let replayed = self
                .replay_line(pg, genesis, stored, &rivals, rival)
                .await?
                .ok_or_else(|| {
                    EngineError::MalformedBlob(format!(
                        "the retained line to {head} no longer replays"
                    ))
                })?;
            (replayed.line, replayed.line_commits)
        };
        self.promote_branch(pg, genesis, &line, &mut line_commits, None)
            .await?;
        Ok(())
    }

    /// The resync proofs held for `pg`: each asserted Principal
    /// Root and the thumbprint that signed it.
    pub(super) async fn asserted(
        &self,
        pg: &PrincipalGenesis,
    ) -> Result<Vec<cyphr::fork::Asserted>, EngineError> {
        Ok(self
            .indexer
            .resyncs(pg)
            .await?
            .into_iter()
            .map(|row| cyphr::fork::Asserted {
                pr: row.pr,
                signer: row.signer,
            })
            .collect())
    }

    /// Whether the proof by `signer` asserting the Principal Root `pr` is
    /// held: a proof is identified by the pair, not the root.
    pub(super) async fn is_asserted(
        &self,
        pg: &PrincipalGenesis,
        pr: &TaggedDigest,
        signer: &coz::Thumbprint,
    ) -> Result<bool, EngineError> {
        Ok(self
            .asserted(pg)
            .await?
            .iter()
            .any(|held| held.pr == *pr && held.signer == *signer))
    }

    /// The resync PoPs held for `pg`, one per asserted tip and signer, as
    /// the `{pay, sig}` coz each arrived in: what a peer fetches to reach
    /// the same verdict ([`Self::submit_resync`]).
    pub async fn resyncs(&self, pg: &PrincipalGenesis) -> Result<Vec<VerifiedResync>, EngineError> {
        let pg = self.canonical_pg(pg).await?;
        let mut proofs = Vec::new();
        for row in self.indexer.resyncs(&pg).await? {
            let data = self.blob_store.get(&row.record).await?.ok_or_else(|| {
                EngineError::MalformedBlob(format!(
                    "resync record {} is not in the blob store",
                    row.record
                ))
            })?;
            let record: ResyncRecord = decode_as(RecordKind::Resync, &data).map_err(|e| {
                EngineError::MalformedBlob(format!("resync record {}: {e}", row.record))
            })?;
            let bad = |why: &dyn std::fmt::Display| {
                EngineError::MalformedBlob(format!("resync record {}: {why}", row.record))
            };
            let key = record.key.to_key().map_err(|e| bad(&e))?;
            let proof = cyphr::resync::parse_resync(record.evidence.get().as_bytes())
                .and_then(|parsed| parsed.verify(&key))
                .map_err(|e| bad(&e))?;
            proofs.push(proof);
        }
        Ok(proofs)
    }
}

/// The resync record blob of a verified proof: its canonical evidence and
/// the key it verified under, so a rebuild checks it without replaying.
pub(super) fn encode_resync_record(
    pg: &PrincipalGenesis,
    proof: &VerifiedResync,
) -> Result<Vec<u8>, EngineError> {
    let evidence = serde_json::from_slice(&proof.evidence())
        .map_err(|e| EngineError::InvalidInput(format!("the proof is not JSON: {e}")))?;
    encode_as(
        RecordKind::Resync,
        &ResyncRecord {
            pg: pg.clone(),
            tip: proof.id().clone(),
            evidence,
            key: KeyEntry::of(proof.key()),
        },
    )
}
