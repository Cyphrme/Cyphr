//! # Cyphr
//!
//! Self-sovereign identity protocol implementation.
//!
//! Cyphr enables password-free authentication via public key cryptography,
//! multi-device key management, and Authenticated Atomic Actions (AAA).
//!
//! Built on [Coz](https://github.com/Cyphrme/Coz) cryptographic messaging.
//!
//! ## Feature Levels
//!
//! - **Level 1**: Single static key
//! - **Level 2**: Key replacement
//! - **Level 3**: Multi-key management
//! - **Level 4**: Arbitrary data (AAA)

#![warn(missing_docs)]
#![warn(rust_2018_idioms)]
#![forbid(unsafe_code)]

pub mod action;
pub mod commit;
/// Commit Root logic.
pub mod commit_root;
pub mod draft;
/// Embedded principals at default weight (SPEC §10.3, §10.5, §10.7).
pub mod embedded;
pub mod error;
/// Fork resolution (SPEC 15.5-15.8): the one rule over held commits.
pub mod fork;
mod grown;
pub mod key;
/// Principal lifecycle state derivation (SPEC.md §11).
pub mod lifecycle;
/// Explicit merge (SPEC 11.5.1).
pub mod merge;
pub mod multihash;
/// Nonces (SPEC §10.1, §10.2).
pub mod nonce;
pub mod parsed_coz;
pub mod principal;
/// Work counters for tests that pin cost.
#[cfg(any(test, feature = "test-utils"))]
pub mod probe;
/// Pinned roots and certificates: membership and extension across
/// hash-algorithm epochs.
pub mod proof;
/// Replay of stored commit bundles: one entry point for every consumer.
pub mod replay;
/// Resync proof-of-possession validity (SPEC 13, 15.8): the one rule every
/// consumer calls.
pub mod resync;
/// Naked-revoke validity (SPEC 6.4): the one rule every consumer calls.
pub mod revoke;
pub mod signer;
pub mod state;
/// The owner of every state-tree component, on canonical-kt (`ckt`) trees.
mod state_trees;
// ...
/// Transaction structure definitions.
pub mod transaction;
/// Transaction root (TR, TMR, TCR) computations.
pub mod transaction_root;

#[cfg(test)]
mod restructure_props;

// Re-exports
pub use action::Action;
pub use commit::{Commit, CommitScope, GenesisDates, PendingCommit, PreparedCommit, StagedCommit};
pub use draft::{CozDraft, PayEncoding, PreparedCoz};
pub use commit_root::{
    CommitRoot, CommitTrees, ForkStorage, MaltHasher, verify_consistency, verify_inclusion,
};
pub use embedded::{DEFAULT_BUDGET, EmbedReport, EmbedStatus, NoTips, Tip, TipSource, Tracking};
// The full `eml` crate, re-exported so a durable-storage caller (e.g.
// `cyphr-storage`'s `StorageEngine<B, I, S>`) can name `eml::Storage` and
// `eml::MemoryStorage` — the bound and default for `Principal`'s storage
// type parameter — without taking its own direct dependency on `eml`.
pub use eml;
// EML/polydigest proof types.
// Re-exported so consumers can verify proofs without depending on `eml`/`polydigest` directly.
pub use eml::{ConsistencyProof, InclusionProof, LeafProof};
pub use error::Error;
pub use key::Key;
pub use merge::{MergeClaim, MergeStatus, merge_status};
pub use multihash::MultihashDigest;
pub use parsed_coz::{CozKind, ParsedCoz, VerifiedCoz, compute_cad, compute_czd, verify_coz};
pub use principal::{Principal, PrincipalState, StateProjection};
pub use proof::{KeyOpening, verify_key_inclusion, verify_transaction_inclusion};
#[cfg(any(test, feature = "test-utils"))]
pub use state::compute_pr;
pub use state::{
    AuthRoot, DataRoot, HashAlg, KeyRoot, PrincipalGenesis, PrincipalRoot, StateDigest, StateRoot,
};
pub use state_trees::{Component, data_root_of};
#[cfg(any(test, feature = "test-utils"))]
pub use state_trees::{StateTrees, TreeRoots};
pub use transaction::Transaction;
pub use transaction_root::{TransactionCommitRoot, TransactionMutationRoot, TransactionRoot};

// Compiles every Rust block in the README as a doctest, so a quick-start
// that stops matching the API fails `cargo test --doc`.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
