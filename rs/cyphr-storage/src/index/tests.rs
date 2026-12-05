//! `MemoryIndexer` run of the shared `Indexer` conformance suite.

use super::{conformance, *};

/// Backs the `Indexer` contract (tips, chains, digest and PG-alias
/// resolution, conflicts, holder sets, position-keyed idempotency) for
/// the in-memory backend: it runs every shared function in
/// [`super::conformance`], the same bar `FjallIndexer` is held to. Unit:
/// the `Indexer` trait seam is internal; no end-to-end route names a
/// backend-independent contract.
#[tokio::test]
async fn memory_indexer_passes_the_shared_conformance_suite() {
    conformance::run_all(|| (MemoryIndexer::new(), ())).await;
}

/// Backs R-P1 (a proof is identified by root and signer) at the `Indexer`
/// seam: two signers' proofs on one root are both kept. Turns red if a row
/// is keyed by the root alone, so the second replaces the first. Unit: the
/// seam is internal. The implementer lists the function in `run_all` and
/// drops this wrapper.
#[tokio::test]
#[ignore = "RED(proof-retain)"]
async fn memory_indexer_keeps_each_signers_proof_on_a_root() {
    conformance::resyncs_of_one_root_are_kept_per_signer(&MemoryIndexer::new()).await;
}
