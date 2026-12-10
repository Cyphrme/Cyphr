//! The prover: it builds the certificate the verifier checks, reading what
//! it needs from the commits (their roots and Principal Tree children) and,
//! for the paths and consistency proofs, from the log.

use std::future::Future;
use std::pin::Pin;

use super::wire::{
    BindingW, Cert, Children, ConsW, EndW, OpenerW, OpeningW, PathW, StitchW, Terminal,
};
use super::{Cause as ProofError, Certificate, Claim, ProveError, Root};
use crate::commit_root::hash_alg_to_u64;
use crate::state::TaggedDigest;
use crate::{Commit, HashAlg, Principal};

/// A level's boundary openings and its openers.
type Level = (Vec<EndW>, Vec<OpenerW>);

/// One hop of a plan: the stitch at leaf `s` in `family`'s tree of `size`
/// leaves.
struct Hop {
    family: HashAlg,
    s: u64,
    size: u64,
}

fn unprovable(what: impl Into<String>) -> ProofError {
    ProofError::Unprovable(what.into())
}

/// The certificate as a verifier will read it: what the prover built is
/// serialized and parsed back, so a certificate the parser would refuse is
/// an error here and never an answer a client cannot read.
fn checked(cert: Cert) -> Result<Certificate, ProofError> {
    let built = Certificate(cert);
    let wire = serde_json::to_value(&built).map_err(|e| unprovable(e.to_string()))?;
    serde_json::from_value(wire)
        .map_err(|e| unprovable(format!("the certificate does not parse back: {e}")))
}

fn storage(e: impl ToString) -> ProofError {
    ProofError::Storage(e.to_string())
}

impl<S: eml::Storage> Principal<S> {
    /// The principal's root at `size` commits (the Principal Root of commit
    /// `size - 1`); `None` for 0 or a size past the log.
    #[must_use]
    pub fn root_at(&self, size: u64) -> Option<Root> {
        let commit = self.commit_at(usize::try_from(size.checked_sub(1)?).ok()?)?;
        Some(Root {
            size,
            pr: commit.pr().clone(),
        })
    }

    fn held(&self, i: u64) -> Result<&Commit, ProofError> {
        usize::try_from(i)
            .ok()
            .and_then(|i| self.commit_at(i))
            .ok_or_else(|| unprovable(format!("commit {i} is not held")))
    }

    /// The epochs of `alg`: `[start, end)` leaf ranges, `end` open as
    /// `u64::MAX`.
    fn epochs_of(&self, alg: HashAlg) -> Vec<(u64, u64)> {
        let id = hash_alg_to_u64(alg);
        self.commit_trees()
            .epochs()
            .into_iter()
            .find_map(|(i, e)| (i == id).then_some(e))
            .unwrap_or_default()
    }

    /// The start of `alg`'s epoch containing leaf `i`.
    fn epoch_start(&self, alg: HashAlg, i: u64) -> Option<u64> {
        self.epochs_of(alg)
            .into_iter()
            .find_map(|(a, e)| (a <= i && i < e).then_some(a))
    }

    /// The families a stitch at commit `s` yields: what the arrow's `pre`
    /// binds (the arrow family's variant if `PR_{s-1}` has it, else every
    /// variant).
    fn yields(&self, s: u64) -> Result<Vec<HashAlg>, ProofError> {
        let g = self
            .held(s)?
            .commit_tx()
            .0
            .last()
            .and_then(|z| z.arrow())
            .and_then(|a| a.algorithms().next())
            .ok_or_else(|| unprovable(format!("commit {s} has no arrow")))?;
        let pre = &self.held(s - 1)?.pr().0;
        Ok(if pre.contains(g) {
            vec![g]
        } else {
            pre.algorithms().collect()
        })
    }

    /// The hops from the Principal Root at `size` to a family that was
    /// active at leaf `p` (for membership; `one_epoch` asks for one epoch
    /// from `p` through the size, for consistency, which does not cross a
    /// gap), and that family and its size.
    fn plan(
        &self,
        size: u64,
        p: u64,
        one_epoch: bool,
    ) -> Result<(Vec<Hop>, HashAlg, u64), ProofError> {
        let reaches = |f: HashAlg, a: u64| {
            if one_epoch {
                a <= p
            } else {
                self.epoch_start(f, p).is_some()
            }
        };
        let start = |size: u64, families: &[HashAlg]| -> Result<(HashAlg, u64), ProofError> {
            let mut best: Option<(u64, HashAlg)> = None;
            for &f in families {
                let a = self
                    .epoch_start(f, size - 1)
                    .ok_or_else(|| unprovable(format!("{f} is not active at leaf {}", size - 1)))?;
                if reaches(f, a) {
                    return Ok((f, a));
                }
                if best.is_none_or(|(b, _)| a < b) {
                    best = Some((a, f));
                }
            }
            best.map(|(a, f)| (f, a))
                .ok_or_else(|| unprovable("no family is active"))
        };
        let mut hops = Vec::new();
        let top: Vec<HashAlg> = self.held(size - 1)?.pr().0.algorithms().collect();
        let (mut family, mut a) = start(size, &top)?;
        let mut size = size;
        loop {
            if reaches(family, a) {
                return Ok((hops, family, size));
            }
            // Stitch at the start of the family's epoch: the farthest back
            // it can go, read from the epoch timeline without looking at
            // any commit but the one stitched.
            let s = a;
            hops.push(Hop { family, s, size });
            (family, a) = start(s, &self.yields(s)?)?;
            size = s;
        }
    }

    /// The Principal Tree root's children of commit `i`'s Principal Root. A
    /// root with no State Root (the principal removed its last key and holds
    /// no data) is refused: its first child would be the Commit Root, and
    /// the list alone does not name which child is which, so a verifier
    /// cannot tell a Commit Root from a nonce there.
    fn cells_of(&self, i: u64) -> Result<Children, ProofError> {
        let commit = self.held(i)?;
        if commit.sr().is_none() {
            return Err(ProofError::NoStateRoot(format!(
                "commit {i} left no state root"
            )));
        }
        Children::new(commit.pt_children().clone()).map_err(unprovable)
    }

    async fn path(&self, alg: HashAlg, index: u64, size: u64) -> Result<PathW, ProofError> {
        let proof = self
            .commit_trees()
            .inclusion_proof_at(hash_alg_to_u64(alg), index, size)
            .await
            .map_err(storage)?
            .ok_or_else(|| unprovable(format!("no {alg} path to {index} of {size}")))?;
        Ok(PathW {
            alg,
            index,
            size,
            steps: proof.path,
        })
    }

    async fn consistency(&self, alg: HashAlg, from: u64, to: u64) -> Result<ConsW, ProofError> {
        // Equal sizes carry no proof: the roots are compared.
        let proof = if from == to {
            eml::ConsistencyProof {
                boundary_hash: Vec::new(),
                peak_path: Vec::new(),
                new_peaks: Vec::new(),
                split_index: 0,
            }
        } else {
            self.commit_trees()
                .consistency_proof_between(hash_alg_to_u64(alg), from, to)
                .await
                .map_err(storage)?
                .ok_or_else(|| unprovable(format!("no {alg} consistency {from} to {to}")))?
        };
        Ok(ConsW { alg, proof })
    }

    /// What the Commit Root of a log of `size` commits binds.
    async fn binding_at(&self, size: u64) -> Result<BindingW, ProofError> {
        self.commit_trees()
            .binding_at(size)
            .await
            .map(BindingW)
            .map_err(storage)
    }

    /// Commit `s` opened for a stitch.
    async fn opening_at(&self, s: u64) -> Result<OpeningW, ProofError> {
        let commit = self.held(s)?;
        let (closing_tx, mutations) = (commit.commit_tx(), commit.mutations());
        // Admission refuses every commit transaction of several cozies.
        let [closing] = closing_tx.0.as_slice() else {
            return Err(unprovable(format!(
                "commit {s}: its commit transaction has several cozies"
            )));
        };
        let algs: Vec<HashAlg> = commit.pr().0.algorithms().collect();
        let g = closing
            .arrow()
            .and_then(|a| a.algorithms().next())
            .ok_or_else(|| unprovable(format!("commit {s} has no arrow")))?;
        // The arrow family's variant first: the one the arrow binds when
        // the forward State Root has it.
        let mut fwd: Vec<(HashAlg, Vec<u8>)> = commit
            .sr()
            .map(|sr| {
                sr.0.variants()
                    .iter()
                    .map(|(&a, b)| (a, b.to_vec()))
                    .collect()
            })
            .unwrap_or_default();
        fwd.sort_by_key(|(a, _)| *a != g);
        Ok(OpeningW {
            tr_map: crate::commit_root::commit_leaf(&commit.tr().0, &algs)
                .map_err(|e| unprovable(e.to_string()))?,
            txs: mutations
                .iter()
                .map(|tx| {
                    tx.0.iter()
                        .map(|c| {
                            TaggedDigest::new(c.hash_alg(), c.czd().as_bytes().to_vec())
                                .map_err(|e| unprovable(e.to_string()))
                        })
                        .collect()
                })
                .collect::<Result<_, _>>()?,
            coz: closing.raw().wire().get().as_bytes().to_vec(),
            fwd,
            cells: self.cells_of(s - 1)?,
            binding: self.binding_at(s).await?,
        })
    }

    /// The boundary of `alg`'s tree of `size` leaves (less `skip`): each
    /// leaf shown as its commit, or as a null where `alg` had no leaf; and
    /// an opener for each run of null mountains that is not last, at the
    /// first leaf `alg` has after it. `member` is the leaf the level's own
    /// path reaches, which pins its mountain.
    fn bounds(
        &self,
        alg: HashAlg,
        size: u64,
        skip: Option<u64>,
        member: Option<u64>,
    ) -> Pin<Box<dyn Future<Output = Result<Level, ProofError>> + Send + '_>> {
        Box::pin(async move {
            let mut ends = Vec::new();
            for index in crate::commit_root::boundary_leaves(size) {
                if Some(index) == skip {
                    continue;
                }
                let commit = self.held(index)?;
                let txs = if commit.tr().0.get(alg).is_some() {
                    let bundle = crate::replay::WireBundle::of_commit(commit);
                    Some(bundle.txs)
                } else {
                    None
                };
                ends.push(EndW {
                    index,
                    txs,
                    steps: self.path(alg, index, size).await?.steps,
                });
            }
            let mut openers = Vec::new();
            let mut in_run = false;
            for (first, leaves) in crate::commit_root::mountains(size) {
                let within = |i: u64| first <= i && i - first < leaves;
                let pinned = member.is_some_and(within)
                    || ends.iter().any(|e| e.txs.is_some() && within(e.index));
                if !pinned {
                    in_run = true;
                    continue;
                }
                if std::mem::take(&mut in_run) {
                    openers.push(self.opener(alg, size, first, leaves).await?);
                }
            }
            Ok((ends, openers))
        })
    }

    /// The opener of the run of nulls before the mountain `first`, `leaves`
    /// wide: the commit where `alg` next has a leaf.
    async fn opener(
        &self,
        alg: HashAlg,
        size: u64,
        first: u64,
        leaves: u64,
    ) -> Result<OpenerW, ProofError> {
        let x = self
            .epochs_of(alg)
            .into_iter()
            .map(|(a, _)| a)
            .filter(|&a| first <= a && a - first < leaves)
            .min()
            .ok_or_else(|| unprovable(format!("{alg} has no leaf in the mountain at {first}")))?;
        let g = self
            .yields(x)?
            .into_iter()
            .min()
            .ok_or_else(|| unprovable(format!("commit {x} yields no family")))?;
        let (bounds, openers) = self.bounds(g, x, None, None).await?;
        Ok(OpenerW {
            index: x,
            leaf: self.path(alg, x, size).await?,
            opening: self.opening_at(x).await?,
            bounds,
            openers,
        })
    }

    async fn stitches(&self, hops: &[Hop]) -> Result<Vec<StitchW>, ProofError> {
        let mut out = Vec::with_capacity(hops.len());
        for hop in hops {
            let (bounds, openers) = self.bounds(hop.family, hop.size, None, Some(hop.s)).await?;
            out.push(StitchW {
                alg: hop.family,
                leaf: self.path(hop.family, hop.s, hop.size).await?,
                opening: self.opening_at(hop.s).await?,
                bounds,
                openers,
            });
        }
        Ok(out)
    }

    /// The certificate for `claim` at `size` commits: that a commit is at
    /// an index (the prover reads the index only), that the log extends an
    /// earlier size.
    ///
    /// # Errors
    ///
    /// [`ProveError::Question`] for an index or size the log does not hold,
    /// or a log whose last commit left no State Root;
    /// [`ProveError::Unavailable`] when the store fails.
    pub async fn prove(&self, size: u64, claim: &Claim) -> Result<Certificate, ProveError> {
        match claim {
            Claim::Member { index, .. } => self.membership_certificate(size, *index).await,
            Claim::Extends { from, .. } => self.extension_certificate(*from, size).await,
        }
        .map_err(Into::into)
    }

    async fn membership_certificate(
        &self,
        size: u64,
        index: u64,
    ) -> Result<Certificate, ProofError> {
        if index >= size || size > self.commit_count() as u64 {
            return Err(unprovable(format!(
                "no commit {index} in a log of {size} of the {} held",
                self.commit_count()
            )));
        }
        let top = self.cells_of(size - 1)?;
        let top_binding = self.binding_at(size).await?;
        let (hops, family, cur) = self.plan(size, index, false)?;
        let stitches = self.stitches(&hops).await?;
        let terminal = Terminal::Path(self.path(family, index, cur).await?);
        let (bounds, openers) = self.bounds(family, cur, Some(index), Some(index)).await?;
        checked(Cert {
            top,
            top_binding,
            base: None,
            stitches,
            terminal,
            bounds,
            openers,
        })
    }

    async fn extension_certificate(&self, from: u64, to: u64) -> Result<Certificate, ProofError> {
        if from == 0 || from > to || to > self.commit_count() as u64 {
            return Err(unprovable(format!(
                "no extension from {from} to {to} in the {} commits held",
                self.commit_count()
            )));
        }
        let (base, top) = (self.cells_of(from - 1)?, self.cells_of(to - 1)?);
        let (base_binding, top_binding) =
            (self.binding_at(from).await?, self.binding_at(to).await?);
        let (hops, family, cur) = self.plan(to, from - 1, true)?;
        let stitches = self.stitches(&hops).await?;
        let terminal = Terminal::Consistency(self.consistency(family, from, cur).await?);
        let (bounds, openers) = self.bounds(family, cur, None, None).await?;
        checked(Cert {
            top,
            top_binding,
            base: Some((base, base_binding)),
            stitches,
            terminal,
            bounds,
            openers,
        })
    }

    /// Test support: a path to leaf `index` in family `alg`'s tree of `size`
    /// leaves, as the wire's terminal object. It builds what a forger
    /// would too: for an index at which `alg` was inactive, the path to
    /// that position's null leaf.
    ///
    /// # Errors
    ///
    /// [`ProofError::Unprovable`] if `alg` never had a tree.
    #[cfg(feature = "test-utils")]
    #[doc(hidden)]
    pub async fn log_path(
        &self,
        alg: HashAlg,
        index: u64,
        size: u64,
    ) -> Result<serde_json::Value, ProveError> {
        let p = self.path(alg, index, size).await?;
        Ok(super::wire::terminal_json(&Terminal::Path(p)).map_err(storage)?)
    }

    /// Test support: commit `index` opened as a stitch opens it, as the
    /// wire's opening object.
    ///
    /// # Errors
    ///
    /// [`ProofError::Unprovable`] if the commit is not held or has no
    /// arrow or state root to open.
    #[cfg(feature = "test-utils")]
    #[doc(hidden)]
    pub async fn log_opening(&self, index: u64) -> Result<serde_json::Value, ProveError> {
        let o = self.opening_at(index).await?;
        Ok(super::wire::opening_json(&o).map_err(storage)?)
    }

    /// Test support: a consistency proof in family `alg`'s tree between two
    /// sizes, as the wire's terminal object, including sizes at which
    /// `alg` had no tree yet (nulls), as a forger would build.
    ///
    /// # Errors
    ///
    /// [`ProofError::Unprovable`].
    #[cfg(feature = "test-utils")]
    #[doc(hidden)]
    pub async fn family_consistency(
        &self,
        alg: HashAlg,
        from: u64,
        to: u64,
    ) -> Result<serde_json::Value, ProveError> {
        let c = self.consistency(alg, from, to).await?;
        Ok(super::wire::terminal_json(&Terminal::Consistency(c)).map_err(storage)?)
    }
}
