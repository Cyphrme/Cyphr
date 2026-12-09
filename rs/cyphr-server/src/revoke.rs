//! Witness ingest of an uncommitted `key/revoke` coz, a "naked revoke"
//! (SPEC.md §6.4), under the **disclosed-key** model.
//!
//! A witness accepts a naked revoke iff it is self-signed: the request
//! DISCLOSES the public key, verification recomputes `tmb = H(disclosed pub)`
//! and checks the signature against that same key. A revoke signed by another
//! key fails the signature check, and a disclosed key that does not hash to
//! `tmb` fails the bind, so there is no third-party path. Verification reads
//! no server state, so a poisoned index entry (an attacker's pub under a
//! victim's `tmb`) cannot block the victim's own emergency revoke (§6.4), and
//! the server need not have seen the key: a Level 1 principal has no commit
//! (SPEC 3.1, 5.1) yet must be able to self-revoke.
//!
//! The death set is bounded instead by the operator's quota
//! (`[limits] max_dead_keys`) and the `/revoke` rate buckets. Past the quota
//! the revoke of a key some stored principal holds is still recorded; the
//! revoke of a Level 1 key the server never saw is refused (`507`), so a flood
//! of junk revokes can deny that one case until the operator raises the quota.

use coz::Thumbprint;
use cyphr::revoke::{Cutoff, ParsedRevoke, RevokeFailure, VerifiedRevoke, parse_naked_revoke};

use crate::error::AppError;

/// Verify a naked-revoke request against its DISCLOSED key -- replay-free,
/// self-signed-only, and reading no server state.
///
/// The request bytes are handed to core's [`parse_naked_revoke`] as
/// received, so the one rule decides its shape (`keys` of exactly one key,
/// the singular `key` prohibited, no member repeated), its payload as sent
/// and its signature. A malformed envelope, bad `rvk`, oversize payload,
/// wrong `typ`, or a disclosed key that does not hash to its `tmb` is a
/// 400; a signature that does not verify is a 401. The
/// [`VerifiedRevoke`] it returns carries the canonical evidence the death
/// set stores: only the signed coz and the one disclosed key, nothing else
/// the sender added.
pub fn interpret(envelope: &[u8]) -> Result<VerifiedRevoke, AppError> {
    // The refusal text is the sender's own material, never reflected back.
    parse_naked_revoke(envelope)
        .and_then(ParsedRevoke::verify)
        .map_err(|e| match e {
            RevokeFailure::BadSignature => {
                AppError::unauthorized("revoke signature does not verify")
            },
            other => AppError::bad_request(other.to_string()),
        })
}

/// Record a verified naked revoke in the engine, the one store of deaths
/// every capability consults. `/revoke` and the gossip and witness-sync
/// recorders come through here; the cutoff is this node's own receipt
/// time.
///
/// The engine's blob-store record is the truth (I1; it judges admission
/// and forks, and a rebuild re-verifies it). The engine also holds the
/// operator's ceiling (`[limits] max_dead_keys`): past it the revoke of a
/// key no stored principal holds is refused (507) before anything is
/// written, while the revoke of a held key is still recorded (SPEC 6.4).
///
/// # Errors
///
/// The engine's refusal or storage fault, or the ceiling.
pub async fn record_revoke(
    state: &crate::AppState,
    tmb: &Thumbprint,
    envelope: &[u8],
) -> Result<(), AppError> {
    state
        .engine
        .note_revoke(tmb, envelope, Cutoff(crate::auth::server_now()))
        .await
        .map_err(AppError::engine)
}
