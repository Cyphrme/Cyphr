//! Signed server receipts: commit-acceptance and tip attestations
//! (`docs/specs/receipts.md`).
//!
//! A receipt is a Coz message the server signs through a
//! [`ReceiptSigner`] -- the one attest path for every server signature
//! (commit receipts and tip reports). The signer is a seam:
//! it wraps the server's [`ServerIdentity`] today and any non-exportable
//! key later, without this module learning key bytes. Each kind gets its
//! own `typ` so no signature can be replayed across purposes, the same
//! replay-across-purposes closure bearer tokens
//! ([`ServerIdentity::issue_login_token`](super::auth::token)) apply.
//!
//! Issuance is stateless (`docs/specs/receipts.md`): nothing
//! here persists a receipt or a received-at time. The recipient holds the
//! trust object; the server signs and forgets.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use cyphr::signer::SignerError;
use cyphr::state::TaggedDigest;
use cyphr::{CozDraft, PayEncoding, PrincipalGenesis};
// The canonical report parse lives in the network library; this re-export
// keeps `receipt::TipReport` one type, not two.
pub use cyphr_net::{
    COMMIT_RECEIPT_TYP, HELD_REPORT_TYP, SERVER_REPORT_TYP, TIP_REPORT_TYP, TipReport,
};
use cyphr_storage::index::types::TipState;
use serde_json::Value;

use crate::AppState;
use crate::auth::ServerIdentity;
use crate::error::AppError;

/// A signing backend for server statements: the server-side counterpart of
/// [`cyphr::signer::Signer`], object-safe and `Send` so it can sit behind
/// an `Arc<dyn ReceiptSigner>` in shared state (the core trait's future is
/// deliberately not `Send`, for WebCrypto, so it cannot be used as-is).
///
/// The signer owns signature canonicality, as in the core contract: the
/// receipt constructor verifies what it returns and refuses a signature
/// that does not verify.
pub trait ReceiptSigner: Send + Sync {
    /// Coz algorithm name of the key.
    fn alg(&self) -> &str;

    /// Public key bytes, in the form `coz::verify_json` accepts.
    fn pub_key(&self) -> &[u8];

    /// Sign the Coz `cad`, returning the signature or why the backend
    /// could not.
    fn sign<'a>(
        &'a self,
        cad: &'a coz::Cad,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, SignerError>> + Send + 'a>>;
}

impl ReceiptSigner for ServerIdentity {
    fn alg(&self) -> &str {
        ServerIdentity::alg(self).name()
    }

    fn pub_key(&self) -> &[u8] {
        ServerIdentity::pub_key(self)
    }

    fn sign<'a>(
        &'a self,
        cad: &'a coz::Cad,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, SignerError>> + Send + 'a>> {
        Box::pin(async move {
            // An in-memory key never suspends, so the synchronous path is
            // exact and spares a non-`Send` future crossing this boundary.
            self.signer().sign_now(cad)
        })
    }
}

/// Why a statement was not signed. Server-side only: an unsigned answer
/// carries no reason on the wire, because an unauthenticated statement is
/// not something a client can act on; the reason goes to the log.
#[derive(Debug, thiserror::Error)]
pub enum ReceiptError {
    /// The signer's algorithm or key does not yield a thumbprint.
    #[error("signer key is unusable: {0}")]
    Key(&'static str),
    /// The payload did not serialize or canonicalize.
    #[error("statement payload could not be composed: {0}")]
    Compose(String),
    /// The signing backend failed, or returned a signature that does not
    /// verify.
    #[error("signer: {0}")]
    Signer(#[from] SignerError),
}

/// The post-commit roots a receipt attests, exactly as the tip payload
/// carries them (`docs/specs/http-envelope.md` `[envelope-r-cr]`).
///
/// Nested under the `roots` claim so its `pr` (the post-commit Principal
/// Root) never collides with the receipt's top-level `pg` claim (the
/// attested principal's genesis identifier) -- the two are different
/// facts that happen to share a SPEC field name.
///
/// `sr`, `ar` and `cr` are `Option<String>`. A principal that is
/// key-established but has not yet finalized a data commit has no commit
/// root (#147); a Dead principal (SPEC 11) has no AR, and no SR unless it
/// holds data (SPEC 3.7). The absence is typed here rather than signaled by
/// an empty-string sentinel: `None` serializes to JSON `null` on the wire
/// ([`Roots::to_value`]), never `""`. `pr` is always present once a
/// principal exists, so it stays a mandatory `String`.
#[derive(Debug, Clone)]
pub struct Roots {
    pub pr: TaggedDigest,
    pub sr: Option<TaggedDigest>,
    pub ar: Option<TaggedDigest>,
    pub cr: Option<TaggedDigest>,
}

impl Roots {
    fn to_value(&self) -> Value {
        serde_json::json!({
            "pr": self.pr,
            "sr": self.sr,
            "ar": self.ar,
            "cr": self.cr,
        })
    }
}

/// Compose and sign a commit-acceptance receipt for `/push`'s statement
/// slot.
///
/// `pg` is the attested principal's genesis identifier; `sequence` is the
/// accepted commit's 0-indexed position (the post-state tip's
/// `commit_count - 1`); `roots` is the post-state roots exactly as the
/// tip payload carries them.
///
/// # Errors
///
/// [`ReceiptError`]: a malformed field, an unusable key, or a signer
/// failure.
pub async fn commit_receipt(
    signer: &dyn ReceiptSigner,
    now: i64,
    pg: &PrincipalGenesis,
    sequence: u64,
    commit_id: &TaggedDigest,
    roots: &Roots,
) -> Result<coz::CozJson, ReceiptError> {
    sign_statement(
        signer,
        now,
        COMMIT_RECEIPT_TYP,
        [
            ("pg", Value::String(pg.to_string())),
            ("sequence", Value::from(sequence)),
            ("commit_id", Value::String(commit_id.to_string())),
            ("roots", roots.to_value()),
        ],
    )
    .await
}

/// Compose and sign a tip report for `/tip`'s statement slot.
///
/// As [`commit_receipt`], plus the tip payload's `commit_count` and
/// `last_updated`, since a tip report attests the whole principal's
/// current state, not just the one commit that produced it.
///
/// # Errors
///
/// As [`commit_receipt`].
#[allow(clippy::too_many_arguments)]
pub async fn tip_report(
    signer: &dyn ReceiptSigner,
    now: i64,
    pg: &PrincipalGenesis,
    sequence: u64,
    commit_id: &TaggedDigest,
    roots: &Roots,
    commit_count: u64,
    last_updated: i64,
) -> Result<coz::CozJson, ReceiptError> {
    sign_statement(
        signer,
        now,
        TIP_REPORT_TYP,
        [
            ("pg", Value::String(pg.to_string())),
            ("sequence", Value::from(sequence)),
            ("commit_id", Value::String(commit_id.to_string())),
            ("roots", roots.to_value()),
            ("commit_count", Value::from(commit_count)),
            ("last_updated", Value::from(last_updated)),
        ],
    )
    .await
}

/// Compose and sign the statement `/server` carries: the one claim it makes
/// is the principal the server speaks for. A peer learns its pin from it,
/// so it is signed by a key of that principal's chain and says nothing
/// else; the genesis key hint travels beside it, outside the signature.
///
/// # Errors
///
/// As [`commit_receipt`].
pub async fn server_report(
    signer: &dyn ReceiptSigner,
    now: i64,
    pg: &PrincipalGenesis,
) -> Result<coz::CozJson, ReceiptError> {
    sign_statement(
        signer,
        now,
        SERVER_REPORT_TYP,
        [("pg", Value::String(pg.to_string()))],
    )
    .await
}

/// One head a held statement names, as the engine reports it.
#[derive(Debug, Clone)]
pub struct HeldClaim {
    pub commit_id: TaggedDigest,
    pub sequence: u64,
    pub held_since: i64,
}

/// Compose and sign the statement `/tip` carries while the principal is in
/// Error (SPEC 15.5): the fork point and each head with the time this
/// server first stored it (SPEC 13.6 "first_seen"). It claims nothing
/// canonical: no `roots`, no `commit_id`, no `sequence`, because in Error
/// no commit is the principal's tip.
///
/// # Errors
///
/// As [`commit_receipt`].
pub async fn held_report(
    signer: &dyn ReceiptSigner,
    now: i64,
    pg: &PrincipalGenesis,
    fork_point: &cyphr::fork::ForkPoint,
    heads: &[HeldClaim],
) -> Result<coz::CozJson, ReceiptError> {
    sign_statement(
        signer,
        now,
        HELD_REPORT_TYP,
        [
            ("pg", Value::String(pg.to_string())),
            (
                "fork_point",
                serde_json::json!({"height": fork_point.height, "pre": fork_point.pre}),
            ),
            (
                "heads",
                Value::Array(
                    heads
                        .iter()
                        .map(|h| {
                            serde_json::json!({
                                "commit_id": h.commit_id,
                                "sequence": h.sequence,
                                "held_since": h.held_since,
                            })
                        })
                        .collect(),
                ),
            ),
        ],
    )
    .await
}

/// The one signing path: the kind's claims after `alg`/`now`/`tmb`/`typ`
/// (the order the pinned receipt vectors fix, so `AsBuilt`), signed through
/// `signer`, and refused when the signature does not verify under the
/// signer's own key.
async fn sign_statement<const N: usize>(
    signer: &dyn ReceiptSigner,
    now: i64,
    typ: &str,
    claims: [(&str, Value); N],
) -> Result<coz::CozJson, ReceiptError> {
    let (alg, pub_key) = (signer.alg(), signer.pub_key());
    let tmb = coz::compute_thumbprint_for_alg(alg, pub_key).ok_or(ReceiptError::Key(
        "no thumbprint for this algorithm and key",
    ))?;
    let fields = claims
        .into_iter()
        .map(|(name, value)| (name.to_string(), value))
        .collect();
    let prepared = CozDraft::new(typ, now, fields, PayEncoding::AsBuilt)
        .prepare(alg, &tmb)
        .map_err(|e| match e {
            cyphr::Error::UnsupportedAlgorithm(_) => {
                ReceiptError::Key("algorithm cannot hash a payload")
            },
            other => ReceiptError::Compose(other.to_string()),
        })?;
    let sig = signer.sign(prepared.cad()).await?;
    let signed = prepared.finish_verified(sig, pub_key).map_err(|_| {
        SignerError::Backend("signature does not verify under the signer's key".into())
    })?;
    Ok(coz::CozJson {
        pay: signed.pay().clone(),
        sig: signed.sig().to_vec(),
    })
}

// ========================================================================
// Signing a statement for a response
// ========================================================================

/// The attestor's signed held statement over `error`, `None` without a
/// signer or when it cannot be signed (logged).
pub(crate) async fn held_statement(
    state: &Arc<AppState>,
    principal_id: &PrincipalGenesis,
    error: &cyphr_storage::engine::ErrorState,
) -> Option<coz::CozJson> {
    let signer = state.attestor_signer()?;
    let pg = principal_id;
    let claims: Vec<HeldClaim> = error
        .heads
        .iter()
        .map(|h| HeldClaim {
            commit_id: h.commit_id.clone(),
            sequence: h.sequence,
            held_since: h.held_since,
        })
        .collect();
    match held_report(
        signer.as_ref(),
        crate::auth::server_now(),
        pg,
        &error.fork_point,
        &claims,
    )
    .await
    {
        Ok(coz) => Some(coz),
        Err(reason) => {
            tracing::warn!(
                principal = %principal_id,
                %reason,
                "held statement could not be signed; answering unsigned"
            );
            None
        },
    }
}

/// The accepted commit's 0-indexed sequence position: `commit_count`'s
/// checked predecessor (#98/#156). `commit_count == 0` can only mean a
/// desynchronized or corrupted tip -- `MemoryIndexer::index_commit`
/// computes `commit_count` as the chain's own length, so `get_tip` never
/// returns `0` for an existing principal today -- but nothing in the TYPE
/// enforces that invariant, so a caller-reachable zero is treated as an
/// internal error rather than trusted to never wrap a plain subtraction.
fn commit_sequence(commit_count: u64) -> Result<u64, AppError> {
    match commit_count {
        0 => Err(AppError::internal(
            "tip commit_count is zero: cannot derive sequence",
        )),
        n => Ok(n - 1),
    }
}

/// The roots of the commit tip `t` names, re-derived from the blob store
/// and required to agree with the index, so no statement attests a state
/// the chain does not hold.
///
/// The derivation is bounded to that commit
/// ([`StorageEngine::derive_roots_at`]) and, for a commit this process
/// admitted, already known: a commit landing after `t` was read cannot make
/// the two disagree, so a disagreement is a genuine index/chain divergence
/// (a 500), never a race to be waited out. The one exception, a fork
/// resolved under the read so that the chain no longer has that commit
/// there, is the caller's to retry: a 409.
///
/// [`StorageEngine::derive_roots_at`]: cyphr_storage::engine::StorageEngine::derive_roots_at
async fn attested_roots(state: &Arc<AppState>, t: &TipState) -> Result<Roots, AppError> {
    let derived = state
        .engine
        .derive_roots_at(t)
        .await
        .map_err(|e| AppError::internal(format!("attestation root re-derivation failed: {e}")))?
        .ok_or_else(|| {
            AppError::conflict(format!(
                "the chain of {} no longer holds commit {} at position {}: read the tip again",
                t.principal_id,
                t.commit_id,
                t.commit_count.saturating_sub(1)
            ))
        })?;

    if derived.pr != t.pr || derived.sr != t.sr || derived.ar != t.ar || derived.cr != t.cr {
        return Err(AppError::internal(format!(
            "attestation roots disagree with the index for commit {} of {}",
            t.commit_id, t.principal_id
        )));
    }
    Ok(Roots {
        pr: derived.pr,
        sr: derived.sr,
        ar: derived.ar,
        cr: derived.cr,
    })
}

/// Sign a tip-report attestation over an already-fetched tip state `t` --
/// the claim set `/tip` and `/patch` both need (identity, entry/root
/// binding, `now`), factored out so `/patch`'s envelope signing (K10) reuses
/// exactly `/tip`'s signing path rather than a second one. Returns `Ok(None)`
/// when the server holds no signing identity (the legacy unsigned path).
pub(crate) async fn sign_tip_attestation(
    state: &Arc<AppState>,
    t: &TipState,
) -> Result<Option<coz::CozJson>, AppError> {
    let Some(signer) = state.attestor_signer() else {
        return Ok(None);
    };

    let roots = attested_roots(state, t).await?;
    let sequence = commit_sequence(t.commit_count)?;
    // The tip is true whether or not the server could attest it: a signer
    // that cannot sign degrades the answer to unsigned, with the typed
    // reason in the log (it is not a wire field -- an unsigned statement
    // is unauthenticated, so a client cannot act on a reason it carries).
    match tip_report(
        signer.as_ref(),
        crate::auth::server_now(),
        &t.principal_id,
        sequence,
        &t.commit_id,
        &roots,
        t.commit_count,
        t.last_updated,
    )
    .await
    {
        Ok(coz) => Ok(Some(coz)),
        Err(reason) => {
            tracing::warn!(
                principal = %t.principal_id,
                %reason,
                "tip attestation could not be signed; answering unsigned"
            );
            Ok(None)
        },
    }
}

/// The held statement an Error `/patch` carries, or `None` to serve it
/// unsigned (bounded range, no attestor, or a failure to sign).
pub(crate) async fn held_patch_statement(
    state: &Arc<AppState>,
    pr: &PrincipalGenesis,
    bounded: bool,
) -> Option<coz::CozJson> {
    if bounded {
        return None;
    }
    let error = state.engine.error_state(pr).await.ok().flatten()?;
    let principal_id = state.engine.get_tip(pr).await.ok().flatten()?.principal_id;
    held_statement(state, &principal_id, &error).await
}

/// The attestation `/patch` attaches to a served range, or `None` to serve
/// it unsigned.
///
/// The tip `t` is read AFTER the entries, so it can be newer than what was
/// served; an attestation is only true of the response when the range
/// reaches the attested tip. `served_end` is the last served entry's commit
/// id; with no entries, the range is empty and reaches the tip only when it
/// starts at the attested tip's commit count, i.e. the resync anchor is the
/// attested tip. Positions are compared, not digest strings, so an anchor in
/// any algorithm's spelling counts.
pub(crate) async fn sign_patch_envelope(
    state: &Arc<AppState>,
    t: &TipState,
    pr: &PrincipalGenesis,
    bounded: bool,
    served_end: Option<&TaggedDigest>,
    from: Option<u64>,
) -> Option<coz::CozJson> {
    if bounded {
        tracing::debug!(
            principal = %pr,
            "patch response bounded by `to`; serving unsigned to avoid attesting a later \
             state than what was actually served"
        );
        return None;
    }
    let reaches = match served_end {
        Some(end) => *end == t.commit_id,
        None => from == Some(t.commit_count),
    };
    match sign_tip_attestation(state, t).await {
        Ok(Some(coz)) if reaches => Some(coz),
        Ok(Some(_)) => {
            tracing::debug!(
                principal = %pr,
                "patch range does not reach the attested tip; serving unsigned"
            );
            None
        },
        Ok(None) => None,
        Err(err) => {
            tracing::warn!(
                principal = %pr,
                error = %err,
                "patch envelope signing unavailable; serving unsigned"
            );
            None
        },
    }
}

#[cfg(test)]
mod tests;
