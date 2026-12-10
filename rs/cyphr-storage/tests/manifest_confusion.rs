//! Engine-level manifest confusion (finding H1): the storage engine's own
//! contract, independent of the HTTP layer.
//!
//! Claim: `StorageEngine::submit_commit` stores caller-supplied coz blobs
//! raw in the blob store that also holds the engine's `CommitManifest`
//! blobs, and `rebuild_index_from_manifests` must never index a
//! caller-supplied blob as if it were a manifest. A coz's signature covers
//! only `pay`, so a validly signed coz can carry top-level `kind` and
//! `commit` members shaped like a manifest.
//!
//! Every ingest path that stores a caller blob raw is covered:
//! - the transaction path (`ingest_commit`'s blobs). The server's witness sync (`sync.rs`) calls
//!   this same `submit_commit`, so this test is also its test; a separate witness-sync test would
//!   re-run the identical engine code.
//! - the action-only path (`engine/ingest.rs`, "Action-only bundle"), which stores blobs raw with
//!   no manifest at all.
//!
//! Fix-agnostic: each red test accepts `Ok` or `Err` from the crafted
//! submit and runs the rebuild and the index assertions either way, so it
//! turns green under "reject at ingest" and under "store but never
//! interpret as a manifest". Each failed on an index assertion before the
//! manifest keyspace separated manifests from wire blobs.
//!
//! Run: `cargo test -p cyphr-storage --test manifest_confusion --
//! --include-ignored`.

#[path = "manifest_confusion/canonical.rs"]
mod canonical;
#[path = "manifest_confusion/ingest.rs"]
mod ingest;
#[path = "manifest_confusion/quarantine.rs"]
mod quarantine;
#[path = "manifest_confusion/rebuild.rs"]
mod rebuild;
#[path = "manifest_confusion/replay.rs"]
mod replay;
#[path = "manifest_confusion/store_failures.rs"]
mod store_failures;
#[path = "manifest_confusion/support.rs"]
mod support;
