//! # A verifier's state
//!
//! What a node that verifies peers (the server's gossip, the CLI's
//! verifier) keeps in the engine beside the principals it stores: the pin
//! of each peer URL, how far each principal's chain was verified, the
//! resync proofs it accepted, and the key deaths it noted. One pattern for
//! all of it, the one the death and resync rows already follow: a record
//! blob is the truth, an index row names it, and a rebuild refills the rows
//! from the blobs (I1). The pin and position records are the node's own
//! observations, as a revoke record's receipt time is; the proofs and
//! revokes are re-verified on rebuild.

use std::collections::HashMap;

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::multihash::MultihashDigest;
use cyphr::resync::VerifiedResync;
use cyphr::state::TaggedDigest;
use cyphr::{PrincipalGenesis, PrincipalRoot};

use super::StorageEngine;
use super::error::EngineError;
use super::locks::LockKey;
use super::records::{Pin, PinRecord, PositionRecord, RecordKind, encode_as};
use crate::blob::{Blake3Hash, BlobStore};
use crate::index::{DeriveToken, Indexer, IndexerWrite, PinRow, PositionRow, ResyncRow};

/// How far a verifier verified a principal's chain, as the engine holds it:
/// the principal, the commits verified, the Principal Root after the last,
/// and the newest statement date accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldPosition {
    /// The principal whose chain was verified.
    pub pg: PrincipalGenesis,
    /// The commits verified.
    pub height: u64,
    /// The Principal Root after commit `height - 1`.
    pub tip: PrincipalRoot,
    /// The newest statement `now` accepted for the principal.
    pub latest_now: i64,
}

/// What [`StorageEngine::advance_position`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Advance {
    /// The position was the one the caller read, and is now the one it
    /// offered.
    Applied,
    /// The position held is not the one the caller read: nothing was
    /// written.
    Moved,
}

/// The digests of `tip`, one per variant, as the index and the records
/// hold them.
fn digests_of(tip: &PrincipalRoot) -> Result<Vec<TaggedDigest>, EngineError> {
    use cyphr::state::StateDigest as _;
    let multihash = tip.as_multihash();
    multihash
        .algorithms()
        .map(|alg| multihash.tagged(alg).map_err(EngineError::from))
        .collect()
}

/// The Principal Root the `digests` name.
fn root_of(digests: &[TaggedDigest]) -> Result<PrincipalRoot, EngineError> {
    let variants = digests
        .iter()
        .map(|d| (d.alg(), d.as_bytes().to_vec().into_boxed_slice()))
        .collect();
    Ok(PrincipalRoot(MultihashDigest::new(variants)?))
}

impl PinRecord {
    /// The URL and the row that names `blob` as this record.
    pub(super) fn row(self, record: Blake3Hash) -> (String, PinRow) {
        (
            self.url,
            PinRow {
                pg: match self.pin {
                    Pin::Pinned { pg, .. } => Some(pg),
                    Pin::Unpinned => None,
                },
                seq: self.seq,
                record,
            },
        )
    }
}

impl PositionRecord {
    /// The principal and the row that names `blob` as this record.
    pub(super) fn row(self, record: Blake3Hash) -> (PrincipalGenesis, PositionRow) {
        (
            self.pg,
            PositionRow {
                seq: self.seq,
                height: self.height,
                tip: self.tip,
                latest_now: self.latest_now,
                record,
            },
        )
    }
}

/// Whether the row `(held, held_record)` stands over `(seq, record)`: the
/// greater `seq`, and between equal ones the smaller record hash.
fn stands(held: u64, held_record: &Blake3Hash, seq: u64, record: &Blake3Hash) -> bool {
    held > seq || (held == seq && held_record.as_bytes() <= record.as_bytes())
}

/// The newest pin and position rows a scan found, by URL and by principal:
/// scan-local, the tables are where they are held.
#[derive(Default)]
pub(super) struct VerifierRows {
    pins: HashMap<String, PinRow>,
    positions: HashMap<PrincipalGenesis, PositionRow>,
}

impl VerifierRows {
    /// Take a pin row the scan found: the greatest `seq` of a URL stands.
    /// Between equal `seq`, which only a corrupt store holds, the smaller
    /// record hash does, so the answer does not depend on listing order.
    pub(super) fn pin(&mut self, url: String, row: PinRow) {
        match self.pins.get(&url) {
            Some(held) if stands(held.seq, &held.record, row.seq, &row.record) => {},
            _ => {
                self.pins.insert(url, row);
            },
        }
    }

    /// Take a position row the scan found, by the same rule.
    pub(super) fn position(&mut self, pg: PrincipalGenesis, row: PositionRow) {
        match self.positions.get(&pg) {
            Some(held) if stands(held.seq, &held.record, row.seq, &row.record) => {},
            _ => {
                self.positions.insert(pg, row);
            },
        }
    }

    /// Write the rows into `index`, each only where the row there is older:
    /// a row at the same `seq` is kept, for it may hold a date a position
    /// record does not.
    pub(super) async fn keep_in<X: Indexer + IndexerWrite>(
        self,
        index: &X,
    ) -> Result<(), EngineError> {
        for (url, row) in self.pins {
            if index
                .pin_of(&url)
                .await?
                .is_none_or(|held| held.seq < row.seq)
            {
                index.keep_pin(&url, &row, &DeriveToken::new()).await?;
            }
        }
        for (pg, row) in self.positions {
            if index
                .position_of(&pg)
                .await?
                .is_none_or(|held| held.seq < row.seq)
            {
                index.keep_position(&pg, &row, &DeriveToken::new()).await?;
            }
        }
        Ok(())
    }
}

impl<B: BlobStore, I: Indexer + IndexerWrite, S: cyphr::eml::Storage> StorageEngine<B, I, S> {
    /// The position the engine holds for `pg`, as a verifier last advanced
    /// it through any URL.
    ///
    /// # Errors
    ///
    /// A storage error; a position that cannot be read is never `None`.
    pub async fn position(
        &self,
        pg: &PrincipalGenesis,
    ) -> Result<Option<HeldPosition>, EngineError> {
        self.ensure_healed().await?;
        self.indexer
            .position_of(pg)
            .await?
            .map(|row| held_position(pg, &row))
            .transpose()
    }

    /// The principal the verifier's `url` is pinned to, with that
    /// principal's position.
    ///
    /// # Errors
    ///
    /// A storage error, or an index that names a pin whose position it
    /// does not hold.
    pub async fn pinned(&self, url: &str) -> Result<Option<HeldPosition>, EngineError> {
        self.ensure_healed().await?;
        let Some(PinRow { pg: Some(pg), .. }) = self.indexer.pin_of(url).await? else {
            return Ok(None);
        };
        let row = self.indexer.position_of(&pg).await?.ok_or_else(|| {
            EngineError::Indexer(crate::index::IndexerError::Consistency(format!(
                "{url} is pinned to {pg}, whose position is not held"
            )))
        })?;
        held_position(&pg, &row).map(Some)
    }

    /// Move the position of `to.pg` from `from` to `to` and bind `url` to
    /// it, if and only if the engine still holds `from`, in every field
    /// (`None`: none held): one critical section, under a lock named for
    /// the principal and one for the URL. A refusal writes nothing, not
    /// even a record, so no record of a losing call exists.
    ///
    /// A record is put only when something a rebuild must reproduce
    /// changes: a position record when the height or the tip does (and at
    /// the first), a pin record when the URL's principal does. A date that
    /// moves alone is a row value. `evidence` is the verified statement the
    /// move rests on, as received, kept in the records.
    ///
    /// # Errors
    ///
    /// A storage error; nothing is changed by one but what a crash between
    /// a record and its row can leave, which the next heal or rebuild
    /// takes.
    pub async fn advance_position(
        &self,
        url: &str,
        from: Option<&HeldPosition>,
        to: &HeldPosition,
        evidence: &[u8],
    ) -> Result<Advance, EngineError> {
        self.writable()?;
        self.ensure_healed().await?;
        // The URL first, then the principal, everywhere both are taken.
        let url_lock = self.named_lock(LockKey::Pin(url.to_string()));
        let _url = url_lock.lock().await;
        let pg_lock = self.named_lock(LockKey::Position(to.pg.to_string()));
        let _principal = pg_lock.lock().await;

        let held = self.indexer.position_of(&to.pg).await?;
        let to_tip = digests_of(&to.tip)?;
        let same_as_read = match (&held, from) {
            (None, None) => true,
            (Some(row), Some(read)) => {
                read.pg == to.pg
                    && read.height == row.height
                    && digests_of(&read.tip)? == row.tip
                    && read.latest_now == row.latest_now
            },
            _ => false,
        };
        if !same_as_read {
            return Ok(Advance::Moved);
        }

        let moved = held
            .as_ref()
            .is_none_or(|row| row.height != to.height || row.tip != to_tip);
        let pin = self.indexer.pin_of(url).await?;
        let rebind = pin.as_ref().and_then(|row| row.pg.as_ref()) != Some(&to.pg);
        let dated = held
            .as_ref()
            .is_none_or(|row| row.latest_now != to.latest_now);
        if !moved && !rebind && !dated {
            return Ok(Advance::Applied);
        }

        // Records first, durable, then the rows that name them (I1).
        let position_row = if moved {
            let seq = held.as_ref().map_or(1, |row| row.seq + 1);
            let bytes = encode_as(
                RecordKind::Position,
                &PositionRecord {
                    pg: to.pg.clone(),
                    seq,
                    height: to.height,
                    tip: to_tip,
                    latest_now: to.latest_now,
                    evidence: Base64UrlUnpadded::encode_string(evidence),
                },
            )?;
            self.ensure_room(u64::try_from(bytes.len()).unwrap_or(u64::MAX))?;
            let record = self.put_counted(&bytes).await?;
            Some(PositionRow {
                seq,
                height: to.height,
                tip: digests_of(&to.tip)?,
                latest_now: to.latest_now,
                record,
            })
        } else {
            held.map(|row| PositionRow {
                latest_now: to.latest_now,
                ..row
            })
        };
        let pin_row = if rebind {
            let seq = pin.as_ref().map_or(1, |row| row.seq + 1);
            let bytes = encode_as(
                RecordKind::Pin,
                &PinRecord {
                    url: url.to_owned(),
                    seq,
                    pin: Pin::Pinned {
                        pg: to.pg.clone(),
                        evidence: Base64UrlUnpadded::encode_string(evidence),
                    },
                },
            )?;
            self.ensure_room(u64::try_from(bytes.len()).unwrap_or(u64::MAX))?;
            let record = self.put_counted(&bytes).await?;
            Some(PinRow {
                pg: Some(to.pg.clone()),
                seq,
                record,
            })
        } else {
            None
        };
        if moved || rebind {
            self.persist_record().await?;
        }
        if let Some(row) = position_row {
            self.indexer
                .keep_position(&to.pg, &row, &DeriveToken::new())
                .await?;
        }
        if let Some(row) = pin_row {
            self.indexer
                .keep_pin(url, &row, &DeriveToken::new())
                .await?;
        }
        Ok(Advance::Applied)
    }

    /// Forget the pin at `url`: the one explicit way to re-pin a peer. The
    /// position stays. A URL not pinned stores nothing.
    ///
    /// # Errors
    ///
    /// A storage error.
    pub async fn forget_pin(&self, url: &str) -> Result<(), EngineError> {
        self.writable()?;
        self.ensure_healed().await?;
        let lock = self.named_lock(LockKey::Pin(url.to_string()));
        let _url = lock.lock().await;
        let Some(held) = self
            .indexer
            .pin_of(url)
            .await?
            .filter(|row| row.pg.is_some())
        else {
            return Ok(());
        };
        let seq = held.seq + 1;
        let bytes = encode_as(
            RecordKind::Pin,
            &PinRecord {
                url: url.to_owned(),
                seq,
                pin: Pin::Unpinned,
            },
        )?;
        self.ensure_room(u64::try_from(bytes.len()).unwrap_or(u64::MAX))?;
        let record = self.put_counted(&bytes).await?;
        self.persist_record().await?;
        self.indexer
            .keep_pin(
                url,
                &PinRow {
                    pg: None,
                    seq,
                    record,
                },
                &DeriveToken::new(),
            )
            .await?;
        Ok(())
    }

    /// Keep a resync proof a verifier checked as accepted for `pg`: one
    /// record per asserted tip, in the table the engine's own resync proofs
    /// are held in. The proof carries the key that verified it, kept so a
    /// rebuild verifies it again without a held principal. A proof for a
    /// tip already held stores nothing.
    ///
    /// # Errors
    ///
    /// A storage error.
    pub async fn record_resync(
        &self,
        pg: &PrincipalGenesis,
        proof: &VerifiedResync,
    ) -> Result<(), EngineError> {
        self.writable()?;
        self.ensure_healed().await?;
        let pg = self.canonical_pg(pg).await?;
        let lock = self.named_lock(LockKey::Resync(pg.to_string(), proof.id().to_string()));
        let _one_record = lock.lock().await;
        if self.is_asserted(&pg, proof.id(), proof.tmb()).await? {
            return Ok(());
        }
        let bytes = super::resync::encode_resync_record(&pg, proof)?;
        self.ensure_room(u64::try_from(bytes.len()).unwrap_or(u64::MAX))?;
        let record = self.put_counted(&bytes).await?;
        self.persist_record().await?;
        self.indexer
            .keep_resync(
                &pg,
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
}

/// The position `row` holds for `pg`.
fn held_position(pg: &PrincipalGenesis, row: &PositionRow) -> Result<HeldPosition, EngineError> {
    Ok(HeldPosition {
        pg: pg.clone(),
        height: row.height,
        tip: root_of(&row.tip)?,
        latest_now: row.latest_now,
    })
}
