//! Inclusion and consistency proofs over a principal's trees.

use super::Principal;
use crate::error::{Error, Result};
use crate::state::HashAlg;

impl<S: eml::Storage> Principal<S> {
    // ========================================================================
    // MALT Proof Generation
    // ========================================================================

    /// Generate an inclusion proof for the commit at `index` in the
    /// per-algorithm MALT for `alg`.
    ///
    /// The returned proof can be verified standalone with
    /// [`malt::verify_inclusion`] using the tree's root and the
    /// corresponding [`MaltHasher`](crate::commit_root::MaltHasher).
    ///
    /// # Errors
    ///
    /// - [`Error::UnsupportedAlgorithm`] if `alg` has no MALT.
    /// - Propagates [`malt::Error`] for empty tree or out-of-bounds index.
    pub async fn inclusion_proof(&self, alg: HashAlg, index: u64) -> Result<crate::InclusionProof> {
        let alg_id = crate::commit_root::hash_alg_to_u64(alg);
        if !self.log.has_algorithm(alg_id) {
            return Err(Error::UnsupportedAlgorithm(alg.to_string()));
        }
        self.log
            .inclusion_proof(alg_id, index)
            .await
            .map_err(|e| Error::Storage(e.to_string()))
    }

    /// Generate a consistency proof from `old_size` to the current tree
    /// size for the per-algorithm MALT at `alg`.
    ///
    /// The returned proof can be verified standalone with
    /// [`verify_consistency`] using the old and new roots and the
    /// corresponding [`MaltHasher`](crate::commit_root::MaltHasher).
    ///
    /// # Errors
    ///
    /// - [`Error::UnsupportedAlgorithm`] if `alg` has no MALT.
    /// - Propagates [`Error`] for invalid old_size.
    pub async fn consistency_proof(
        &self,
        alg: HashAlg,
        old_size: u64,
    ) -> Result<crate::ConsistencyProof> {
        let alg_id = crate::commit_root::hash_alg_to_u64(alg);
        if !self.log.has_algorithm(alg_id) {
            return Err(Error::UnsupportedAlgorithm(alg.to_string()));
        }
        self.log
            .consistency_proof(alg_id, old_size)
            .await
            .map_err(|e| Error::Storage(e.to_string()))
    }
}
