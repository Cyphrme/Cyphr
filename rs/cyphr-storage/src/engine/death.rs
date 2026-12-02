//! # Key death
//!
//! Naked revokes this node accepted, by thumbprint, with its receipt time of
//! each: the cutoff past which a key's arrivals are refused (SPEC 6.4).
//! The index's death table is a cache of the revoke records in the blob
//! store (I1), filled by the rebuild scan and by
//! [`StorageEngine::record_revoke`]; nothing of it is held in memory.

use cyphr::replay::WireBundle;
use cyphr::revoke::{Cutoff, NakedRevoke};

use super::{
    Blake3Hash, BlobStore, EngineError, Indexer, IndexerWrite, LockKey, REVOKE_RECORD_PREFIX,
    RevokeRecord,
    StorageEngine,
};
use crate::index::IndexableCommit;
/// A verified naked revoke and the envelope bytes it arrived in
/// (`{pay, sig, keys}`): what is stored and served on.
#[derive(Debug, Clone, Copy)]
pub struct RevokeOffer<'a> {
    /// The revoke, verified by [`cyphr::revoke::verify_naked_revoke`].
    pub revoke: &'a NakedRevoke,
    /// The envelope it was verified from.
    pub envelope: &'a [u8],
}

/// A naked revoke the engine holds for a key, as it was received.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldRevoke {
    /// The revoke, verified again on every read of its record.
    pub revoke: NakedRevoke,
    /// The envelope bytes it was received in.
    pub envelope: Vec<u8>,
}

/// Verify a naked revoke's `{pay, sig, keys}` envelope by the one core
/// rule ([`cyphr::revoke::verify_naked_revoke`]).
pub(super) fn verify_revoke(evidence: &serde_json::Value) -> Result<NakedRevoke, String> {
    cyphr::revoke::verify_naked_revoke(evidence).map_err(|e| e.to_string())
}

/// The envelope `bytes` as JSON and the revoke it verifies to, which must
/// be `revoke`: the typed statement and the bytes it is stored with are one
/// revoke, or the call is refused.
fn envelope_of(revoke: &NakedRevoke, bytes: &[u8]) -> Result<serde_json::Value, EngineError> {
    let envelope: serde_json::Value = serde_json::from_slice(bytes)
        .map_err(|e| EngineError::InvalidInput(format!("the envelope is not JSON: {e}")))?;
    let verified = verify_revoke(&envelope).map_err(EngineError::InvalidInput)?;
    if verified != *revoke {
        return Err(EngineError::InvalidInput(
            "the envelope is not the revoke named".into(),
        ));
    }
    Ok(envelope)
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

/// Key death at admission (SPEC 6.4), the one check every path that hands
/// the engine a bundle passes (`/push`, gossip, witness sync, a verifier's
/// store): the refusal for `bundle` if a coz in it is signed by a revoked
/// key and the coz is dated at or after the key's cutoff, this node's
/// receipt time of its revoke (its [`Cutoff`]; the spec author on #203:
/// "A revoked stops the key at the time the revoke was received", "honor it
/// from the witness's own receipt time"). A key revoked inside a commit has
/// the same cutoff, the commit's receipt, on every branch
/// ([`self_revoked_keys`]). Introducing a revoked key is not refused: the
/// introduction is the introducer's act, not the key's (SPEC 6.4 rejects
/// "further use of the revoked key"), and a revoke is in no commit's causal
/// past, so a rule that depends on it splits holders of the same messages.
/// A coz the revoked key itself signs, dated within the window between two
/// holders' receipt times of its revoke, is still admitted by one and
/// refused by the other, and nothing re-joins them (no retrospection, SPEC
/// 14.12).
///
/// Not retroactive: history a key signed before the cutoff stands, so a
/// node that learned the revoke first still syncs it. A coz that revokes
/// its own signer is never refused: it can only end the key (SPEC 6.4:
/// "sign a standard revoke, a subsequent `key/delete` ... and commit").
///
/// The revokes are read here, against what arrives, and held in no
/// principal's state: a revoke judges nothing already held (SPEC 14.12), so
/// no verified state changes when one is recorded.
///
/// The key's holder chooses `now`, so a holder of a compromised key can
/// date a commit below the cutoff. That is not prevented here: the spec
/// author on #203, "Back dating should be obvious to a durable network of
/// witnesses", answers it with witness timestamps, and the owner recovers
/// by mutating the principal forward (SPEC 14.12). Where that leaves both
/// branches extended, the fork is in Error (rule E) and the exit is a
/// resync PoP asserting the owner's tip ([`StorageEngine::submit_resync`],
/// SPEC 15.8 item 2).
///
/// Refusal-only: it reads each coz's declared signer, `typ` and `now`
/// before any signature is checked, so a forgery can at worst refuse the
/// bundle it travels in. It must never admit or authorize on these fields.
impl<B: BlobStore, I: Indexer + IndexerWrite, S: cyphr::eml::Storage> StorageEngine<B, I, S> {
    /// Key death at admission: `Err` with the refusal described above when
    /// a coz of `bundle` is signed by a key whose [`Cutoff`] stops it. The
    /// verdict is the core's ([`Cutoff::stops`]); the cutoffs are read from
    /// the index's death table, so a fault reading it is an error here, not
    /// a key taken for alive.
    pub(super) async fn refuse_dead(&self, bundle: &WireBundle) -> Result<(), EngineError> {
        // A bundle that does not decode is refused by the admission that
        // follows; this gate only names a dead key.
        let Ok(decoded) = bundle.decode() else {
            return Ok(());
        };
        let mut cutoffs = Cutoffs::default();
        // A data action a dead key signs is refused as the core refuses one
        // signed by a key revoked in the chain: `KeyRevoked`. That is the
        // answer whoever the key belonged to. Key death is global by
        // thumbprint (SPEC 6.4), so a dead key that was never this
        // principal's is answered `KeyRevoked` here too, where a live key
        // it never held is answered `UnknownKey` by the core: a client sees
        // the revoke, not the absence, when both are true.
        for coz in decoded.action_cozies() {
            let header = coz.header();
            if cutoffs.stops(self, &header.tmb, header.now).await? {
                return Err(EngineError::Protocol(cyphr::Error::KeyRevoked));
            }
        }
        for coz in decoded.txs().iter().flatten() {
            let header = coz.header();
            let self_revoke =
                cyphr::parsed_coz::typ::has_suffix(&header.typ, cyphr::parsed_coz::typ::KEY_REVOKE);
            if !self_revoke && cutoffs.stops(self, &header.tmb, header.now).await? {
                return Err(EngineError::DeadKey {
                    key: header.tmb.to_b64(),
                });
            }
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
        seen: Option<i64>,
        manifest: Blake3Hash,
    ) -> Result<(), EngineError> {
        for tmb in self_revoked_keys(commit) {
            self.indexer
                .note_death(
                    &tmb?,
                    Cutoff(seen.unwrap_or_default()),
                    manifest,
                    &crate::index::DeriveToken::new(),
                )
                .await?;
        }
        Ok(())
    }
}

impl<B: BlobStore, I: Indexer + IndexerWrite, S: cyphr::eml::Storage> StorageEngine<B, I, S> {
    /// Record a self-signed naked revoke (SPEC 6.4), received by this node
    /// at `wrt` (its Witness Receipt Timestamp, Unix seconds), as a revoke
    /// record in the blob store. `evidence` is the `{pay, sig, key}`
    /// envelope the revoke arrived in; it is verified here, since a
    /// rebuild re-verifies it. A Coz-valid revoke is always accepted,
    /// pushed or relayed, whatever its `now` or `rvk` (the spec author on
    /// #203: "Coz valid revokes are always accepted").
    ///
    /// The key's cutoff is `wrt`, never the revoke's own `now` or `rvk`
    /// (#203: "honor it from the witness's own receipt time"; SPEC 14.12).
    /// A revoke is an admission gate and nothing else: a message the key
    /// signs that arrives after it is refused iff its own `now` is at or
    /// after the cutoff ([`StorageEngine::refuse_dead`], transactions and data actions
    /// alike). A held message is never judged again, live or on
    /// rebuild (SPEC 14.12: "Principals must explicitly mutate their state
    /// forward"), so recording a revoke changes no answer about what is
    /// held. A relayed
    /// revoke gets this node's receipt time, never the relayer's. The
    /// caller supplies `wrt` from its clock.
    ///
    /// The first revoke of a key accepted stands and is never replaced: a
    /// later one stores nothing, so re-signing cannot grow the store and a
    /// clock stepping back cannot lower the cutoff. Key death is global by
    /// thumbprint, so the record names no principal.
    ///
    /// # Errors
    ///
    /// [`EngineError::InvalidInput`] for a revoke that is not Coz-valid or
    /// not self-signed; a storage error if the record cannot be written.
    pub async fn record_revoke(
        &self,
        revoke: &NakedRevoke,
        envelope: &[u8],
        wrt: i64,
    ) -> Result<(), EngineError> {
        let evidence = envelope_of(revoke, envelope)?;
        self.write_revoke(&revoke.tmb, evidence, wrt, |_| false)
            .await
    }

    /// A verifier's note of a naked revoke it verified (the network
    /// library's store), cutting the key off at `cutoff`, this verifier's
    /// own receipt time. Unlike [`Self::record_revoke`] the earliest
    /// cutoff stands, not the first accepted: a verifier learns of a
    /// revoke from several peers and holds the earliest receipt, which the
    /// death table and a rebuild keep by the same rule. A cutoff no
    /// earlier than the one held stores nothing.
    ///
    /// # Errors
    ///
    /// As [`Self::record_revoke`].
    pub async fn note_revoke(
        &self,
        tmb: &coz::Thumbprint,
        envelope: &[u8],
        cutoff: Cutoff,
    ) -> Result<(), EngineError> {
        let json: serde_json::Value = serde_json::from_slice(envelope)
            .map_err(|e| EngineError::InvalidInput(format!("the envelope is not JSON: {e}")))?;
        let revoke = verify_revoke(&json).map_err(EngineError::InvalidInput)?;
        if revoke.tmb != *tmb {
            return Err(EngineError::InvalidInput(format!(
                "the envelope revokes {}, not {}",
                revoke.tmb.to_b64(),
                tmb.to_b64()
            )));
        }
        self.write_revoke(tmb, json, cutoff.0, |held| cutoff < held)
            .await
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

    /// The revoke record of `revoke`'s key, written when `replaces` says
    /// the cutoff `wrt` is to stand over the one held (`None` held: always).
    async fn write_revoke(
        &self,
        tmb: &coz::Thumbprint,
        evidence: serde_json::Value,
        wrt: i64,
        replaces: impl Fn(Cutoff) -> bool,
    ) -> Result<(), EngineError> {
        self.writable()?;
        self.ensure_healed().await?;
        // Held across the write, so two revokes of one key store one record.
        let lock = self.named_lock(LockKey::Revoke(tmb.to_string()));
        let _one_record = lock.lock().await;
        if let Some((held, _)) = self.indexer.cutoff(tmb).await?
            && !replaces(held)
        {
            return Ok(());
        }
        let mut bytes = REVOKE_RECORD_PREFIX.to_vec();
        serde_json::to_writer(&mut bytes, &RevokeRecord { wrt, evidence })
            .map_err(|e| EngineError::MalformedBlob(format!("revoke record serialize: {e}")))?;
        let record = Blake3Hash::from_bytes(*blake3::hash(&bytes).as_bytes());
        // The revoke of a key a stored principal holds is recorded whatever
        // the ceiling (SPEC 6.4); a revoke of an unheld key is held to it.
        if self.indexer.get_key(&tmb.to_b64()).await?.is_none() {
            self.ensure_room(u64::try_from(bytes.len()).unwrap_or(u64::MAX))?;
        }
        self.put_counted(&bytes).await?;
        // The caller is told the key was durably recorded dead (the
        // /revoke response), and a death-set a power cut can revert would
        // let a dead key's commits back in: durable before it is visible.
        self.persist_record().await?;
        self.indexer
            .note_death(tmb, Cutoff(wrt), record, &crate::index::DeriveToken::new())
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
        let json = data.strip_prefix(REVOKE_RECORD_PREFIX).ok_or_else(|| {
            EngineError::MalformedBlob(format!("blob {hash} is not a revoke record"))
        })?;
        let record: RevokeRecord = serde_json::from_slice(json)
            .map_err(|e| EngineError::MalformedBlob(format!("revoke record {hash}: {e}")))?;
        let revoke = verify_revoke(&record.evidence).map_err(|why| {
            EngineError::MalformedBlob(format!("revoke record {hash} does not verify: {why}"))
        })?;
        let envelope = serde_json::to_vec(&record.evidence)
            .map_err(|e| EngineError::MalformedBlob(format!("revoke record {hash}: {e}")))?;
        Ok(Some(HeldRevoke { revoke, envelope }))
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
        .map(|coz| thumbprint_of(&coz.tmb))
}

/// The thumbprint a base64url string names: the spelling the index rows
/// and the wire carry, decoded at the one place the engine reads it.
pub(super) fn thumbprint_of(b64: &str) -> Result<coz::Thumbprint, EngineError> {
    use coz::base64ct::{Base64UrlUnpadded, Encoding};
    Base64UrlUnpadded::decode_vec(b64)
        .map(coz::Thumbprint::from_bytes)
        .map_err(|_| EngineError::MalformedBlob(format!("`{b64}` is not a base64url thumbprint")))
}
