//! `GET /branches?pg=<id>` lists every retained branch of a principal (G1).
//!
//! A commit that forks a stored principal is still refused as its tip
//! (409), but is retained as a verified non-tip branch; the route reports
//! each branch's tip, its `pre`, its sequence and whether it is the
//! canonical chain.

mod common;
#[path = "branches/error_reads.rs"]
mod error_reads;
#[path = "branches/fork_table.rs"]
mod fork_table;
#[path = "branches/key_delete.rs"]
mod key_delete;
#[path = "branches/listing.rs"]
mod listing;
#[path = "branches/quota.rs"]
mod quota;
#[path = "branches/resolution.rs"]
mod resolution;
#[path = "branches/revokes.rs"]
mod revokes;
#[path = "branches/support.rs"]
mod support;
#[path = "branches/theft.rs"]
mod theft;
