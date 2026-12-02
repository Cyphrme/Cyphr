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
//! Issuance is stateless (decision D2, `docs/specs/receipts.md`): nothing
//! here persists a receipt or a received-at time. The recipient holds the
//! trust object; the server signs and forgets.

use std::future::Future;
use std::pin::Pin;

use cyphr::PrincipalGenesis;
use cyphr::signer::{SignerError, SoftwareSigner};
use cyphr::state::TaggedDigest;
// The canonical report parse lives in the network library; this re-export
// keeps `receipt::TipReport` one type, not two.
pub use cyphr_net::{
    COMMIT_RECEIPT_TYP, HELD_REPORT_TYP, SERVER_REPORT_TYP, TIP_REPORT_TYP, TipReport,
};
use serde_json::Value;

use crate::auth::ServerIdentity;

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
            let tmb = ServerIdentity::alg(self)
                .compute_thumbprint(ServerIdentity::pub_key(self))
                .ok_or_else(|| SignerError::Backend("identity thumbprint unavailable".into()))?;
            let software = SoftwareSigner::new(
                ServerIdentity::alg(self).name(),
                self.prv_key(),
                ServerIdentity::pub_key(self),
                &tmb,
            );
            // An in-memory key never suspends, so the synchronous path is
            // exact and spares a non-`Send` future crossing this boundary.
            software.sign_now(cad)
        })
    }
}

/// Why a statement was not signed. Server-side only: an unsigned answer
/// carries no reason on the wire, because an unauthenticated statement is
/// not something a client can act on; the reason goes to the log.
#[derive(Debug, thiserror::Error)]
pub enum ReceiptError {
    /// A field to be attested is not a canonical identifier or digest.
    #[error("{field}: {source}")]
    Field {
        field: &'static str,
        source: cyphr::error::Error,
    },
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
    pub pr: String,
    pub sr: Option<String>,
    pub ar: Option<String>,
    pub cr: Option<String>,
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
    commit_id: impl Into<String>,
    roots: &Roots,
) -> Result<coz::CozJson, ReceiptError> {
    let commit_id = commit_id.into();
    validate(&commit_id, roots)?;
    sign_statement(
        signer,
        now,
        COMMIT_RECEIPT_TYP,
        [
            ("pg", Value::String(pg.to_string())),
            ("sequence", Value::from(sequence)),
            ("commit_id", Value::String(commit_id)),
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
    commit_id: impl Into<String>,
    roots: &Roots,
    commit_count: u64,
    last_updated: i64,
) -> Result<coz::CozJson, ReceiptError> {
    let commit_id = commit_id.into();
    validate(&commit_id, roots)?;
    sign_statement(
        signer,
        now,
        TIP_REPORT_TYP,
        [
            ("pg", Value::String(pg.to_string())),
            ("sequence", Value::from(sequence)),
            ("commit_id", Value::String(commit_id)),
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
    pub commit_id: String,
    pub sequence: u64,
    pub held_since: Option<i64>,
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
    let digest = |field: &'static str, s: &str| {
        s.parse::<TaggedDigest>()
            .map(drop)
            .map_err(|source| ReceiptError::Field { field, source })
    };
    if let Some(pre) = &fork_point.pre {
        digest("fork_point.pre", pre)?;
    }
    for head in heads {
        digest("heads.commit_id", &head.commit_id)?;
    }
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

/// Refuse to sign a malformed value: every identifier/digest-bearing field
/// is parsed (and discarded) at construction, not just at the wire
/// boundary, so a value that is not valid never reaches a signature.
///
/// The id is a [`PrincipalGenesis`], so it is already a well-formed
/// labelled id; only the roots and the commit id are parsed here.
fn validate(commit_id: &str, roots: &Roots) -> Result<(), ReceiptError> {
    fn digest(field: &'static str, s: &str) -> Result<(), ReceiptError> {
        s.parse::<TaggedDigest>()
            .map(drop)
            .map_err(|source| ReceiptError::Field { field, source })
    }
    digest("commit_id", commit_id)?;
    digest("roots.pr", &roots.pr)?;
    // `sr`, `ar` and `cr` may legitimately be absent (a Dead principal has
    // no AR; a principal that has not finalized a commit has no CR, #147).
    // A present value still must parse as a `TaggedDigest`.
    for (field, root) in [
        ("roots.sr", &roots.sr),
        ("roots.ar", &roots.ar),
        ("roots.cr", &roots.cr),
    ] {
        if let Some(root) = root {
            digest(field, root)?;
        }
    }
    Ok(())
}

/// The key `signer` signs under, as the core reads one: what the core's one
/// signature rule verifies against.
pub(crate) fn signer_key(signer: &dyn ReceiptSigner) -> Option<cyphr::Key> {
    let tmb = coz::compute_thumbprint_for_alg(signer.alg(), signer.pub_key())?;
    cyphr::Key::new(signer.alg().to_string(), tmb, signer.pub_key().to_vec()).ok()
}

/// The one signing path: stamp `alg`/`now`/`tmb`/`typ`, add the kind's
/// claims, sign the payload's `cad` through `signer`, and refuse a
/// signature that does not verify under the signer's own key.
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

    let mut pay = coz::Pay::new();
    pay.alg = Some(alg.to_string());
    pay.now = Some(now);
    pay.tmb = Some(tmb);
    pay.typ = Some(typ.to_string());
    for (name, value) in claims {
        pay.extra.insert(name.to_string(), value);
    }

    let pay_json = serde_json::to_vec(&pay).map_err(|e| ReceiptError::Compose(e.to_string()))?;
    let cad = cyphr::parsed_coz::compute_cad(&pay_json, alg)
        .ok_or(ReceiptError::Key("algorithm cannot hash a payload"))?;
    let sig = signer.sign(&cad).await?;
    let key = signer_key(signer).ok_or(ReceiptError::Key(
        "no thumbprint for this algorithm and key",
    ))?;
    if cyphr::parsed_coz::verify_signed(&pay_json, &sig, &key).is_err() {
        return Err(SignerError::Backend(
            "signature does not verify under the signer's key".into(),
        )
        .into());
    }
    let pay = serde_json::to_value(&pay).map_err(|e| ReceiptError::Compose(e.to_string()))?;
    Ok(coz::CozJson { pay, sig })
}
