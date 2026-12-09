//! # Key death
//!
//! Naked revokes this node accepted, by thumbprint, with its receipt time of
//! each: the cutoff past which a key's arrivals are refused (SPEC 6.4).
//! The index's death table is a cache of the revoke records in the blob
//! store (I1), filled by the rebuild scan and by
//! [`StorageEngine::note_revoke`], the one way a naked revoke is recorded;
//! nothing of it is held in memory.

use cyphr::replay::{BundleRef, Decoded};
use cyphr::revoke::{Cutoff, VerifiedRevoke};

use super::{
    Blake3Hash, BlobStore, EngineError, Indexer, IndexerWrite, LockKey, RecordKind, RevokeRecord,
    StorageEngine, decode_as, encode_as,
};
use crate::index::IndexableCommit;
/// A naked revoke the engine holds for a key, verified again on every read
/// of its record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldRevoke {
    /// The revoke; its [`VerifiedRevoke::evidence`] is the envelope served
    /// to a peer.
    pub revoke: VerifiedRevoke,
}

/// The cutoffs one admission has read, so a bundle of many cozies by one key
/// reads the death table once for it.
#[derive(Default)]
struct Cutoffs(Vec<(coz::Thumbprint, Option<Cutoff>)>);

impl Cutoffs {
    /// Whether a statement of `tmb` dated `now` is stopped by the key's
    /// cutoff: the core's verdict ([`Cutoff::stops`]) on the cutoff the
    /// death table holds.
    async fn stops<B: BlobStore, I: Indexer + IndexerWrite, S: cyphr::eml::Storage>(
        &mut self,
        engine: &StorageEngine<B, I, S>,
        tmb: &coz::Thumbprint,
        now: i64,
    ) -> Result<bool, EngineError> {
        let known = self.0.iter().find(|(held, _)| held == tmb).map(|(_, c)| *c);
        let cutoff = match known {
            Some(cutoff) => cutoff,
            None => {
                let cutoff = engine.indexer.cutoff(tmb).await?.map(|(cutoff, _)| cutoff);
                self.0.push((tmb.clone(), cutoff));
                cutoff
            },
        };
        Ok(cutoff.is_some_and(|cutoff| cutoff.stops(Some(now))))
    }
}

/// Key death at admission (SPEC 6.4), the one check every path that hands the
/// engine a bundle passes (`/push`, gossip, witness sync, a verifier's
/// store): the refusal for `bundle` if a coz in it is signed by a revoked key
/// and dated at or after the key's cutoff, this node's receipt time of its
/// revoke ([`Cutoff`]). A key revoked inside a commit has the commit's
/// receipt as cutoff on every branch ([`self_revoked_keys`]).
///
/// Not retroactive: history signed before the cutoff stands, and a revoke
/// judges nothing already held (SPEC 14.12), so none changes a verified
/// state. Introducing a key is not refused (SPEC 6.4 rejects "further use"),
/// nor is a `key/revoke` coz. Re-introducing a key an in-chain commit revoked
/// is the core's rule, not this gate's: a naked revoke is in no commit's
/// causal past, so a rule depending on it would split holders of the same
/// messages. Holders with different receipt times can disagree about a coz
/// dated between them, and nothing re-joins them. A holder of a compromised
/// key can back-date below the cutoff; witness timestamps answer that, and
/// the owner recovers by mutating forward (SPEC 14.12) or by a resync PoP
/// ([`StorageEngine::submit_resync`], SPEC 15.8 item 2).
///
/// Refusal-only: it reads each coz's declared signer, `typ` and `now` before
/// any signature is checked, so a forgery can at worst refuse the bundle it
/// travels in, and must never admit or authorize on these fields.
impl<B: BlobStore, I: Indexer + IndexerWrite, S: cyphr::eml::Storage> StorageEngine<B, I, S> {
    /// Key death at admission: `Err` with the refusal described above when
    /// a coz of `bundle` is signed by a key whose [`Cutoff`] stops it. The
    /// verdict is the core's ([`Cutoff::stops`]); the cutoffs are read from
    /// the index's death table, so a fault reading it is an error here, not
    /// a key taken for alive.
    pub(super) async fn refuse_dead(&self, bundle: &impl Decoded) -> Result<(), EngineError> {
        let mut cutoffs = Cutoffs::default();
        // A data action a dead key signs is refused as the core refuses one
        // signed by a key revoked in the chain: `KeyRevoked`. That is the
        // answer whoever the key belonged to. Key death is global by
        // thumbprint (SPEC 6.4), so a dead key that was never this
        // principal's is answered `KeyRevoked` here too, where a live key
        // it never held is answered `UnknownKey` by the core: a client sees
        // the revoke, not the absence, when both are true.
        match bundle.kind() {
            BundleRef::Actions(actions) => {
                for coz in actions.actions() {
                    let header = coz.header();
                    if cutoffs.stops(self, &header.tmb, header.now).await? {
                        return Err(EngineError::Protocol(cyphr::Error::KeyRevoked));
                    }
                }
            },
            BundleRef::Commit(commit) => {
                for coz in commit.txs().iter().flatten() {
                    let header = coz.header();
                    let self_revoke = cyphr::parsed_coz::typ::has_suffix(
                        &header.typ,
                        cyphr::parsed_coz::typ::KEY_REVOKE,
                    );
                    if !self_revoke && cutoffs.stops(self, &header.tmb, header.now).await? {
                        return Err(EngineError::DeadKey {
                            key: header.tmb.to_b64(),
                        });
                    }
                }
            },
        }
        Ok(())
    }

    /// Whether `tmb` is dead for a statement this node receives now: a
    /// naked revoke of it is noted. A resync proof is judged by receipt, not
    /// by the date its signer wrote, which a holder of a revoked key
    /// controls; the core's rule for a statement with no date to judge by
    /// ([`Cutoff::stops`] of `None`) is that the cutoff stops it.
    pub(super) async fn is_dead_on_receipt(
        &self,
        tmb: &coz::Thumbprint,
    ) -> Result<bool, EngineError> {
        Ok(self
            .indexer
            .cutoff(tmb)
            .await?
            .is_some_and(|(cutoff, _)| cutoff.stops(None)))
    }

    /// Note the keys `commit` revokes by their own signature as dead from
    /// its receipt `seen`, on the evidence of its manifest `manifest`
    /// (SPEC 6.4). Called once the record that derives it is durable
    /// ([`Self::persist_record`]), so a row never names a blob a power cut
    /// can take; a rebuild reaches the same set from the manifests.
    pub(super) async fn note_self_revokes(
        &self,
        commit: &IndexableCommit,
        seen: i64,
        manifest: Blake3Hash,
    ) -> Result<(), EngineError> {
        for tmb in self_revoked_keys(commit) {
            self.indexer
                .note_death(
                    &tmb?,
                    Cutoff(seen),
                    manifest,
                    &crate::index::DeriveToken::new(),
                )
                .await?;
        }
        Ok(())
    }
}

impl<B: BlobStore, I: Indexer + IndexerWrite, S: cyphr::eml::Storage> StorageEngine<B, I, S> {
    /// Record a self-signed naked revoke (SPEC 6.4): the one way a key's
    /// death is written, whoever hands it over. `envelope` is the
    /// `{pay, sig, keys}` the revoke arrived in, verified here since a rebuild
    /// re-verifies it. A Coz-valid revoke is always accepted, pushed or
    /// relayed, whatever its `now` or `rvk`.
    ///
    /// The cutoff is `cutoff`, this node's own receipt time, never the
    /// revoke's `now` or `rvk` and never a relayer's (SPEC 14.12). A revoke is
    /// an admission gate only ([`StorageEngine::refuse_dead`]): a held message
    /// is never judged again, so recording one changes no answer about what
    /// is held. The earliest cutoff of a key stands, so the death table is the
    /// same in any arrival order and re-signing cannot grow the store. Key
    /// death is global by thumbprint, so the record names no principal. A key
    /// no stored principal holds is refused once the death table holds
    /// [`Self::with_max_dead_keys`] keys; the revoke of a held key is recorded
    /// regardless (SPEC 6.4).
    ///
    /// # Errors
    ///
    /// [`EngineError::InvalidInput`] for a revoke that is not Coz-valid or
    /// does not name `tmb`; [`EngineError::DeathSetFull`] past the ceiling;
    /// a storage error if the record cannot be written.
    pub async fn note_revoke(
        &self,
        tmb: &coz::Thumbprint,
        envelope: &[u8],
        cutoff: Cutoff,
    ) -> Result<(), EngineError> {
        let revoke = cyphr::revoke::parse_naked_revoke(envelope)
            .and_then(cyphr::revoke::ParsedRevoke::verify)
            .map_err(|e| EngineError::InvalidInput(e.to_string()))?;
        if revoke.tmb() != tmb {
            return Err(EngineError::InvalidInput(format!(
                "the envelope revokes {}, not {}",
                revoke.tmb().to_b64(),
                tmb.to_b64()
            )));
        }
        self.write_revoke(&revoke, cutoff).await
    }

    /// The cutoff the death table holds for `tmb`, if the key is dead.
    ///
    /// # Errors
    ///
    /// A storage error, from the index or the rebuild a first read runs.
    pub async fn cutoff_of(&self, tmb: &coz::Thumbprint) -> Result<Option<Cutoff>, EngineError> {
        self.ensure_healed().await?;
        Ok(self.indexer.cutoff(tmb).await?.map(|(cutoff, _)| cutoff))
    }

    /// The revoke record of `revoke`'s key, written when `cutoff` is
    /// earlier than the one held (`None` held: always, within the ceiling).
    async fn write_revoke(
        &self,
        revoke: &VerifiedRevoke,
        cutoff: Cutoff,
    ) -> Result<(), EngineError> {
        let tmb = revoke.tmb();
        let evidence = serde_json::from_slice(revoke.evidence())
            .map_err(|e| EngineError::InvalidInput(format!("the revoke is not JSON: {e}")))?;
        self.writable()?;
        self.ensure_healed().await?;
        // One lock for the whole death table, so two revokes of one key
        // store one record and concurrent revokes cannot overshoot the
        // ceiling.
        let lock = self.named_lock(LockKey::Deaths);
        let _one_death_at_a_time = lock.lock().await;
        let held_cutoff = self.indexer.cutoff(tmb).await?;
        if let Some((held, _)) = held_cutoff
            && cutoff >= held
        {
            return Ok(());
        }
        let bytes = encode_as(
            RecordKind::Revoke,
            &RevokeRecord {
                wrt: cutoff.0,
                evidence,
            },
        )?;
        let record = Blake3Hash::from_bytes(*blake3::hash(&bytes).as_bytes());
        // The revoke of a key a stored principal holds is recorded whatever
        // either ceiling (SPEC 6.4); a revoke of an unheld key is held to
        // them. A key already dead adds nothing to the death table's size.
        if !self.indexer.is_key_held(&tmb.to_b64()).await? {
            if held_cutoff.is_none()
                && let Some(ceiling) = self.max_dead_keys
                && self.indexer.death_count().await? >= ceiling
            {
                return Err(EngineError::DeathSetFull { ceiling });
            }
            self.ensure_room(u64::try_from(bytes.len()).unwrap_or(u64::MAX))?;
        }
        self.put_counted(&bytes).await?;
        // The caller is told the key was durably recorded dead (the
        // /revoke response), and a death-set a power cut can revert would
        // let a dead key's commits back in: durable before it is visible.
        self.persist_record().await?;
        self.indexer
            .note_death(tmb, cutoff, record, &crate::index::DeriveToken::new())
            .await?;
        Ok(())
    }

    /// Whether the engine holds a revoke record for `tmb` (base64url): the
    /// key is dead on this node, for every principal that holds it.
    ///
    /// # Errors
    ///
    /// A storage error from the rebuild a first read runs.
    pub async fn is_revoked(&self, tmb: &str) -> Result<bool, EngineError> {
        self.ensure_healed().await?;
        Ok(self.indexer.cutoff(&thumbprint_of(tmb)?).await?.is_some())
    }

    /// How many keys this node holds a revoke record for.
    ///
    /// # Errors
    ///
    /// A storage error from the rebuild a first read runs.
    pub async fn revoked_count(&self) -> Result<usize, EngineError> {
        self.ensure_healed().await?;
        Ok(usize::try_from(self.indexer.death_count().await?).unwrap_or(usize::MAX))
    }

    /// The naked revoke kept for `tmb`, as it was received, or `None` when
    /// the key is not dead of one: what a peer reads to verify the death
    /// itself.
    ///
    /// # Errors
    ///
    /// A storage error, or [`EngineError::MalformedBlob`] when the record
    /// the death table names is absent, unreadable or not a revoke record
    /// (a key a commit revoked by its own signature has the commit's
    /// manifest as its record).
    pub async fn revoke_of(
        &self,
        tmb: &coz::Thumbprint,
    ) -> Result<Option<HeldRevoke>, EngineError> {
        self.ensure_healed().await?;
        let Some((_, hash)) = self.indexer.cutoff(tmb).await? else {
            return Ok(None);
        };
        let data = self.blob_store.get(&hash).await?.ok_or_else(|| {
            EngineError::MalformedBlob(format!("revoke record {hash} is not in the blob store"))
        })?;
        let record: RevokeRecord = decode_as(RecordKind::Revoke, &data)
            .map_err(|e| EngineError::MalformedBlob(format!("revoke record {hash}: {e}")))?;
        let revoke = cyphr::revoke::parse_naked_revoke(record.evidence.get().as_bytes())
            .and_then(cyphr::revoke::ParsedRevoke::verify)
            .map_err(|why| {
                EngineError::MalformedBlob(format!("revoke record {hash} does not verify: {why}"))
            })?;
        Ok(Some(HeldRevoke { revoke }))
    }
}

/// The keys a commit revokes by their own signature: each `key/revoke` coz
/// of it names its signer (SPEC 6.4: "a self-signed declaration"). A key
/// so revoked is dead on this node from the commit's receipt, on every
/// branch ([`StorageEngine::note_self_revokes`]): the revoke is the node's, not one branch's.
pub(super) fn self_revoked_keys(
    commit: &IndexableCommit,
) -> impl Iterator<Item = Result<coz::Thumbprint, EngineError>> {
    commit
        .cozies
        .iter()
        .filter(|coz| {
            cyphr::parsed_coz::typ::has_suffix(&coz.typ, cyphr::parsed_coz::typ::KEY_REVOKE)
        })
        .map(|coz| Ok(coz.tmb.clone()))
}

/// The thumbprint a base64url string names: the spelling the index rows
/// and the wire carry, decoded at the one place the engine reads it.
pub(super) fn thumbprint_of(b64: &str) -> Result<coz::Thumbprint, EngineError> {
    use coz::base64ct::{Base64UrlUnpadded, Encoding};
    Base64UrlUnpadded::decode_vec(b64)
        .map(coz::Thumbprint::from_bytes)
        .map_err(|_| EngineError::MalformedBlob(format!("`{b64}` is not a base64url thumbprint")))
}
