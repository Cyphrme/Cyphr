//! Integration tests for `cyphr-storage`, one binary: each file is a module here so the
//! suite links once instead of once per file.

#![recursion_limit = "256"]

#[path = "../common/mod.rs"]
mod common;

mod action_store;
mod adversarial_sweep;
#[cfg(feature = "verifier")]
mod anchored_genesis;
mod blob_label;
mod branch_store;
mod ceiling;
mod clock_floor;
mod commit_identity;
mod committed_tip;
mod dead_key_arrival;
mod durable_ingest_recovery;
mod engine_boundaries;
mod exact_pay_bytes;
mod fork_aware_rebuild;
mod fork_state_restart;
mod fork_tables_engine;
mod fork_tables_schema;
mod head_is_bound;
mod header_parity;
mod index_tables;
mod invited_genesis;
mod line_wire_labels;
mod locate_principal;
mod lock_map;
mod mixed_algorithm_genesis;
mod no_replay;
mod no_resident_fork_state;
mod pay_roundtrip_replay;
mod pg_alias_reindex;
mod pulled_pairing;
mod pulled_resync_fault;
mod record_codec;
mod refused_bundle_fault;
mod rekey;
mod replay_equivalence;
mod resync_bad_signature;
mod resync_identity;
mod resync_rival_signer;
mod revoked_genesis;
mod rider_fork_verdict;
mod rival_store_fault;
mod rival_verification;
mod seen_required;
mod spent_challenge;
mod spent_invite;
mod state_cache;
mod state_trees_cold_load;
mod storage_ceiling;
mod storage_gates;
mod stored_versions;
mod typed_digests;
mod wire_keys;
