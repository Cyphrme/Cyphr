//! # Test Fixtures
//!
//! Types and generation logic for Cyphr integration test fixtures.
//!
//! This crate provides:
//! - **Pool**: Key pool parsing and validation (`pool.toml`)
//! - **Intent**: Test intent definitions (`*.toml`)
//! - **Golden**: Generated test output (`*.json`)
//! - **Bundle**: Conformant wire bundles (a genesis commit) for engine tests
//! - **Kit**: the key wrapper, clock and pool path the integration tests share
//!
//! ## Architecture
//!
//! ```text
//! ┌─────────────────┐    generate()    ┌─────────────────┐
//! │  Intent (TOML)  │ ──────────────►  │  Golden (JSON)  │
//! │  Human-editable │                  │  Real Coz msgs  │
//! └─────────────────┘                  └─────────────────┘
//! ```
//!
//! **Invariant**: `golden = f(intent, pool)` — deterministic, stateless.

#![warn(missing_docs)]
#![warn(rust_2018_idioms)]

pub mod built;
pub mod bundle;
pub mod error;
pub mod fork;
pub mod golden;
pub mod intent;
pub mod kit;
pub mod pool;
pub mod push;
pub mod sign;
pub mod spawn;

pub use cyphr_storage::index::labelled_digest as td;
pub use cyphr_storage::{CommitEntry, KeyEntry};
pub use error::Error;
pub use golden::{
    Generator, Golden, GoldenCoz, GoldenExpected, GoldenKey, GoldenPeer, GoldenSetup, generate,
};
pub use intent::Intent;
pub use pool::{Pool, PoolKey};
pub use push::PushWire;
pub use sign::sign_unchecked;
