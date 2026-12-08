//! # Resync proofs
//!
//! The resync proofs of possession this node holds (SPEC 13, 15.8 item 2),
//! by principal and asserted tip: a cache of the resync records in the
//! blob store (I1), in the index's resync table, filled by the rebuild scan
//! and by [`StorageEngine::submit_resync`].

use std::collections::HashMap;

use cyphr::fork::{Judged, SignerAt, judge_pop};
use cyphr::resync::Resync;

use super::branches::{Retained, retained_line};
use super::*;

/// The Principal Roots each principal's held resync proofs assert, as a
/// rebuild's scan gathers them for the walk of the chains
/// ([`walk_chains`]): scan-local, the table is where they are held.
pub(super) type Asserted = HashMap<PrincipalGenesis, Vec<cyphr::fork::Asserted>>;

/// A resync proof the engine holds for a tip, as it was received.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldResync {
    /// The proof's fields, as the core reads them.
    pub resync: Resync,
    /// The `{pay, sig}` envelope bytes it was received in.
    pub envelope: Vec<u8>,
}

/// What [`StorageEngine::submit_resync`] did with a PoP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResyncReceipt {
    /// The principal's storage key.
    pub principal_id: cyphr::PrincipalGenesis,
    /// The asserted tip's PR.
    pub id: String,
    /// `false` when this signer's PoP for this tip was already held:
    /// nothing was stored.
    pub stored: bool,
    /// The PoP made the line it asserts the principal's chain.
    pub promoted: bool,
}

/// The commits a PoP's line carries that were not held, with the embedded
/// principals each was authorized through.
type Carried = Vec<(IndexableCommit, Vec<EmbeddedPin>)>;

/// What one `submit_resync` call reads once it holds the principal's write
/// lock, shared by the steps that follow.
#[derive(Clone, Copy)]
struct ResyncCall<'a> {
    principal_id: &'a PrincipalGenesis,
    genesis: &'a crate::Genesis,
    stored: &'a StoredChain,
    rivals: &'a [Retained],
    resync: &'a Resync,
    line: &'a [WireBundle],
}

/// What a PoP does to the verdict over everything held.
struct ResyncVerdict {
    /// The proof makes another line the principal's chain.
    promote: bool,
    /// The carried commits are kept outside the caps.
    force: bool,
    /// The head of the verdict with the proof counted.
    head: Option<String>,
}

/// The envelope as JSON and the tip it asserts, once the proof it carries is
/// the one named.
fn parse_resync_envelope(
    resync: &Resync,
    envelope: &[u8],
) -> Result<(serde_json::Value, TaggedDigest), EngineError> {
    let pop: serde_json::Value = serde_json::from_slice(envelope)
        .map_err(|e| EngineError::InvalidInput(format!("the envelope is not JSON: {e}")))?;
    if cyphr::resync::parse_resync(&pop).map_err(|e| EngineError::InvalidInput(e.to_string()))?
        != *resync
    {
        return Err(EngineError::InvalidInput(
            "the envelope is not the proof named".into(),
        ));
    }
    let asserted_pr: TaggedDigest = resync.id.parse().map_err(|e| {
        EngineError::InvalidInput(format!("the proof's id is not a labelled root: {e}"))
    })?;
    Ok((pop, asserted_pr))
}

impl<B: BlobStore, I: Indexer + IndexerWrite, S: cyphr::eml::Storage> StorageEngine<B, I, S> {
    /// Accept a resync proof of possession (SPEC 13, 15.8 item 2) for the
    /// tip it asserts, and keep the record: one blob per asserted PR. The
    /// proof names a tip's Principal Root as its `id` and is signed, `now`
    /// required and no window tested, by a key active in the state at that
    /// tip. The tip is held, or `line` carries the commits from a held
    /// commit up to it; a line is verified as any commit is, and its
    /// commits not yet held are kept within the caps, or past them when
    /// the proof would change the standing or the fork point (rule X).
    /// Where the fork rule over everything held, the proof included, is
    /// Active on a line that is not the chain, that line becomes the chain
    /// outside the caps and the displaced chain is retained.
    ///
    /// The signer's key must not be dead at `now` (the revoke gate that
    /// applies to any arrival, SPEC 6.4). A PoP by a signer who already
    /// has one for the tip stores nothing; another signer's is a new proof.
    ///
    /// # Errors
    ///
    /// [`EngineError::InvalidInput`] for a malformed proof,
    /// [`EngineError::NotFound`] for a principal not stored or a tip not
    /// held and not carried, a [`EngineError::Protocol`] error when the
    /// signer is no active key at the tip or its signature does not
    /// verify, [`EngineError::DeadKey`] for a revoked signer, and
    /// [`EngineError::BranchLimit`] for a line whose commits the caps
    /// refuse and that changes nothing. A refusal stores nothing of the
    /// proof.
    pub async fn submit_resync(
        &self,
        principal_id: &PrincipalGenesis,
        resync: &Resync,
        envelope: &[u8],
        line: &[WireBundle],
    ) -> Result<ResyncReceipt, EngineError> {
        self.writable()?;
        self.ensure_healed().await?;
        let (pop, asserted_pr) = parse_resync_envelope(resync, envelope)?;
        let principal_id = self.stored_id(principal_id).await?.ok_or_else(|| {
            EngineError::NotFound(format!("no principal {principal_id} is stored"))
        })?;
        let principal_id = &principal_id;
        let receipt = |stored, promoted| ResyncReceipt {
            principal_id: principal_id.clone(),
            id: resync.id.clone(),
            stored,
            promoted,
        };

        // Cheapest refusals first, before the line is read and before the
        // principal's write lock is taken, so a refusal costs what the
        // sender's PoP costs and not what its line does.
        self.refuse_resync_early(principal_id, resync, &pop).await?;
        let signer = resync.tmb.to_b64();
        if self.is_asserted(principal_id, &resync.id, &signer).await? {
            return Ok(receipt(false, false));
        }

        let genesis = self.genesis_of_stored(principal_id).await?;
        let lock = self.principal_lock(principal_id);
        let write = Self::lock_writes(&lock, principal_id).await;
        // Held across the line work below: this signer's PoP for this tip
        // that landed while this one waited for the lock leaves nothing to
        // do.
        if self.is_asserted(principal_id, &resync.id, &signer).await? {
            return Ok(receipt(false, false));
        }
        // The peer's line in its one stored form, each commit decoded as a
        // commit by the core.
        let line = line
            .iter()
            .map(|b| Ok(b.decode_commit()?.to_wire()))
            .collect::<Result<Vec<_>, EngineError>>()?;
        let stored = self.stored_entries(principal_id, None).await?;
        let rivals = self.retained(principal_id).await?;
        let call = ResyncCall {
            principal_id,
            genesis: &genesis,
            stored: &stored,
            rivals: &rivals,
            resync,
            line: &line,
        };

        // The chain's state, read once under the lock: the signer and the
        // verdict both judge against it, and it is kept back below.
        let tip =
            self.indexer.get_tip(principal_id).await?.ok_or_else(|| {
                EngineError::NotFound(format!("principal {principal_id} has no tip"))
            })?;
        let chain = self
            .verified(principal_id, Some(&genesis), &tip, &write)
            .await?;
        let state = chain.principal.state();

        let (key, carried) = self.resync_signer(&call, state).await?;
        let verdict = self
            .resync_verdict(principal_id, &pop, &key, &carried, &tip)
            .await?;

        let built: Vec<IndexableCommit> = carried.iter().map(|(c, _)| c.clone()).collect();
        // I1 order: the carried commits, then the record, then the chain.
        self.keep_carried(principal_id, carried, &line, verdict.force)
            .await?;
        self.keep_resync_record(
            principal_id,
            resync,
            &pop,
            KeyEntry::of(&key),
            &resync.tmb,
            &asserted_pr,
        )
        .await?;
        if !verdict.promote {
            // The chain is unchanged: its state stands for the next use.
            self.keep(
                state.clone(),
                &tip.commit_id,
                tip.commit_count,
                chain.embeds,
                &write,
            );
            return Ok(receipt(true, false));
        }
        self.promote_asserted_line(&call, verdict.head, built)
            .await?;
        Ok(receipt(true, true))
    }

    /// The refusals a PoP can earn before its line is read: the signer must
    /// be a key this principal ever held (its chain's or a retained
    /// branch's) and its signature must verify, and the key must not be
    /// dead at receipt.
    async fn refuse_resync_early(
        &self,
        principal_id: &PrincipalGenesis,
        resync: &Resync,
        pop: &serde_json::Value,
    ) -> Result<(), EngineError> {
        let ever_held = match self.at_tip(principal_id).await? {
            Some(at_tip) => at_tip.ever_held_keys().contains(&resync.tmb),
            None => false,
        };
        if !ever_held {
            let retained_key = self
                .retained(principal_id)
                .await?
                .iter()
                .flat_map(|r| r.keys.iter())
                .find(|k| k.tmb == resync.tmb.to_b64())
                .and_then(|k| k.to_key().ok())
                .ok_or(EngineError::Protocol(cyphr::Error::UnknownKey))?;
            cyphr::resync::verify_resync(pop, &retained_key)
                .map_err(|_| EngineError::Protocol(cyphr::Error::InvalidSignature))?;
        }
        if self.is_dead_on_receipt(&resync.tmb).await? {
            return Err(EngineError::DeadKey {
                key: resync.tmb.to_b64(),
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
            principal_id,
            genesis,
            stored,
            rivals,
            resync,
            line,
        } = *call;
        if let Some(at) = stored.prs.iter().position(|pr| *pr == resync.id) {
            // The asserted tip is on the chain: the signer's key history,
            // read off the state at the chain's tip, says whether it was
            // active at that position, so nothing is replayed.
            let key = state
                .key_at_position(&resync.tmb, at as u64)
                .cloned()
                .ok_or(EngineError::Protocol(cyphr::Error::UnknownKey))?;
            Ok((key, Vec::new()))
        } else if let Some(rival) = rivals.iter().find(|r| r.pr == resync.id) {
            let principal = self
                .replay_line(principal_id, genesis, stored, rivals, rival)
                .await?
                .ok_or_else(|| {
                    EngineError::MalformedBlob(format!(
                        "the retained line to {} no longer replays",
                        resync.id
                    ))
                })?
                .principal;
            Ok((Self::active_key(&principal, &resync.tmb)?, Vec::new()))
        } else if line.is_empty() {
            Err(EngineError::NotFound(format!(
                "the asserted tip {} is not held and no line carries it",
                resync.id
            )))
        } else {
            let attached = self
                .attach_line(
                    principal_id,
                    genesis,
                    stored,
                    rivals,
                    state,
                    line,
                    &resync.id,
                )
                .await?
                .ok_or_else(|| {
                    EngineError::NotFound(format!(
                        "the line does not extend a held commit up to {}",
                        resync.id
                    ))
                })?;
            self.refuse_dead_arrivals(principal_id, line, attached.commits.len())
                .await?;
            let key = Self::active_key(&attached.principal, &resync.tmb)?;
            Ok((key, attached.commits))
        }
    }

    /// Arrivals pass the revoke gate: the first `count` bundles of `line`
    /// that are not already held are refused when a key they use is dead. A
    /// commit already held is not judged again (SPEC 14.12).
    async fn refuse_dead_arrivals(
        &self,
        principal_id: &PrincipalGenesis,
        line: &[WireBundle],
        count: usize,
    ) -> Result<(), EngineError> {
        for bundle in line.iter().take(count) {
            let hashes: Vec<Blake3Hash> = bundle
                .cozies()
                .map(|b| Blake3Hash::from_bytes(*blake3::hash(b).as_bytes()))
                .collect();
            let held = self
                .is_retained(principal_id, &hashes, &Shape::of(bundle))
                .await?
                || self.is_already_stored(principal_id, bundle).await?;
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
        principal_id: &PrincipalGenesis,
        pop: &serde_json::Value,
        key: &cyphr::Key,
        carried: &Carried,
        tip: &TipState,
    ) -> Result<ResyncVerdict, EngineError> {
        let lowest = carried.iter().map(|(c, _)| c.sequence).min();
        let mut asserted = self.asserted(principal_id).await?;
        let held = self.held_with(principal_id, lowest).await?;
        let before = assessment(&held, &asserted);
        let chain_tip = Some(tip.commit_id.as_str());
        let mut with_line = held;
        for (commit, embedded) in carried {
            with_line.push(held_of(commit, embedded)?);
        }
        // The one judgement of a proof: a signature that fails is refused,
        // and so is a key added after the fork point, which is no key of
        // the principal at the contest the proof would decide (SPEC 15.8,
        // 13). Nothing is kept before it.
        match judge_pop(pop, &with_line, |_, _| SignerAt::Key(key.clone())) {
            Judged::Speaks(proof) => asserted.push(proof),
            Judged::Refuted => {
                return Err(EngineError::Protocol(cyphr::Error::InvalidSignature));
            },
            Judged::Silent | Judged::Unplaced => {
                return Err(EngineError::Protocol(cyphr::Error::UnknownKey));
            },
        }
        let after = assessment(&with_line, &asserted);
        let head = after.heads.first().cloned();
        let promote = after.consensus == Consensus::Active && head.as_deref() != chain_tip;
        let force =
            promote || after.consensus != before.consensus || after.fork_point != before.fork_point;
        Ok(ResyncVerdict {
            promote,
            force,
            head,
        })
    }

    /// Keep the carried commits as retained branches, `force` lifting the
    /// caps. A refusal is answered through the principal's state.
    async fn keep_carried(
        &self,
        principal_id: &PrincipalGenesis,
        carried: Carried,
        line: &[WireBundle],
        force: bool,
    ) -> Result<(), EngineError> {
        for ((commit, embedded), bundle) in carried.into_iter().zip(line) {
            if let Err(refusal) = self
                .keep_branch_with(bundle, commit, embedded.as_slice(), force)
                .await
            {
                return Err(self.answer_in_error(principal_id, refusal).await);
            }
        }
        Ok(())
    }

    /// Store the proof's record blob, make it durable, and index it by the
    /// tip it asserts.
    async fn keep_resync_record(
        &self,
        principal_id: &PrincipalGenesis,
        resync: &Resync,
        pop: &serde_json::Value,
        key: KeyEntry,
        signer: &coz::Thumbprint,
        asserted_pr: &TaggedDigest,
    ) -> Result<(), EngineError> {
        let bytes = encode_as(
            RecordKind::Resync,
            &ResyncRecord {
                principal_id: principal_id.clone(),
                tip: resync.id.clone(),
                evidence: pop.clone(),
                key,
            },
        )?;
        self.ensure_room(u64::try_from(bytes.len()).unwrap_or(u64::MAX))?;
        let record = self.put_counted(&bytes).await?;
        self.persist_record().await?;
        self.indexer
            .keep_resync(
                principal_id,
                &ResyncRow {
                    pr: asserted_pr.clone(),
                    signer: signer.clone(),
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
            principal_id,
            genesis,
            stored,
            ..
        } = *call;
        let head = head.ok_or_else(|| {
            EngineError::Indexer(crate::index::IndexerError::Consistency(format!(
                "the resync of {principal_id} promotes with no head"
            )))
        })?;
        let rivals = self.retained(principal_id).await?;
        let rival = rivals.iter().find(|r| r.tip.tip == head).ok_or_else(|| {
            EngineError::Indexer(crate::index::IndexerError::Consistency(format!(
                "the head {head} of {principal_id} is neither the chain's tip nor retained"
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
                .and_then(|c| c.commit_ids.first())
                .is_some_and(|c| c.to_string() == head)
        {
            (retained_line, built)
        } else {
            let replayed = self
                .replay_line(principal_id, genesis, stored, &rivals, rival)
                .await?
                .ok_or_else(|| {
                    EngineError::MalformedBlob(format!(
                        "the retained line to {head} no longer replays"
                    ))
                })?;
            (replayed.line, replayed.line_commits)
        };
        self.promote_branch(principal_id, &line, &mut line_commits, None)
            .await?;
        Ok(())
    }

    /// The resync proofs held for `principal_id`: each asserted Principal
    /// Root and the thumbprint that signed it.
    pub(super) async fn asserted(
        &self,
        principal_id: &PrincipalGenesis,
    ) -> Result<Vec<cyphr::fork::Asserted>, EngineError> {
        Ok(self
            .indexer
            .resyncs(principal_id)
            .await?
            .into_iter()
            .map(|row| (row.pr.to_string(), row.signer.to_b64()))
            .collect())
    }

    /// Whether the proof by `signer` asserting the Principal Root `pr` is
    /// held: a proof is identified by the pair, not the root.
    pub(super) async fn is_asserted(
        &self,
        principal_id: &PrincipalGenesis,
        pr: &str,
        signer: &str,
    ) -> Result<bool, EngineError> {
        Ok(self
            .asserted(principal_id)
            .await?
            .iter()
            .any(|(held, by)| held == pr && by == signer))
    }

    /// The resync PoPs held for `principal_id`, one per asserted tip and signer, as
    /// the `{pay, sig}` coz each arrived in: what a peer fetches to reach
    /// the same verdict ([`Self::submit_resync`]).
    pub async fn resyncs(
        &self,
        principal_id: &PrincipalGenesis,
    ) -> Result<Vec<HeldResync>, EngineError> {
        let principal_id = self.canonical_principal_id(principal_id).await?;
        let mut proofs = Vec::new();
        for row in self.indexer.resyncs(&principal_id).await? {
            let data = self.blob_store.get(&row.record).await?.ok_or_else(|| {
                EngineError::MalformedBlob(format!(
                    "resync record {} is not in the blob store",
                    row.record
                ))
            })?;
            let record: ResyncRecord = decode_as(RecordKind::Resync, &data).map_err(|e| {
                EngineError::MalformedBlob(format!("resync record {}: {e}", row.record))
            })?;
            let resync = cyphr::resync::parse_resync(&record.evidence).map_err(|e| {
                EngineError::MalformedBlob(format!("resync record {}: {e}", row.record))
            })?;
            let envelope = serde_json::to_vec(&record.evidence).map_err(|e| {
                EngineError::MalformedBlob(format!("resync record {}: {e}", row.record))
            })?;
            proofs.push(HeldResync { resync, envelope });
        }
        Ok(proofs)
    }
}
