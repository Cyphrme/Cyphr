//! The one validity rule for a resync proof of possession (SPEC 13,
//! 15.8 item 2): a `resync/create` coz signed outside any commit, naming
//! the Principal Root of the tip the principal asserts.
//!
//! The coz is `{pay, sig}`. `pay.id` is the asserted tip's PR (a digest in
//! the coz's `alg`), `pay.tmb` the signer, `pay.now` required. The proof
//! mutates no root. Two steps, because the signer is a key of the
//! *asserted* state, which only a holder of that state can name:
//! [`parse_resync`] reads the bytes received into a [`ParsedResync`], and
//! [`ParsedResync::verify`] checks the signature against the key the holder
//! finds at the tip, making the [`VerifiedResync`] that alone can be kept
//! or served on. Every consumer -- a storage engine, a verifier, a relying
//! party -- calls these, so no path accepts what another refuses.

use coz::Thumbprint;
use coz::base64ct::{Base64UrlUnpadded, Encoding};
use serde_json::Value;

use crate::key::Key;
use crate::parsed_coz::parse_pay;
use crate::replay::StoredCoz;
use crate::state::TaggedDigest;

/// `<authority>/cyphr/resync/create`, as a typ suffix. Not among
/// [`crate::parsed_coz::typ`]'s constants: those name the kinds a commit
/// carries, and a resync proof is signed outside any commit.
pub const RESYNC_CREATE: &str = "cyphr/resync/create";

/// A resync proof of possession read from the bytes received, its
/// signature not yet checked. Nothing stores or forwards one: only the
/// [`VerifiedResync`] it verifies into.
#[derive(Debug, Clone)]
pub struct ParsedResync {
    coz: StoredCoz,
    tmb: Thumbprint,
    id: TaggedDigest,
    now: i64,
}

/// A resync proof whose signature verified against the key of the state it
/// asserts.
#[derive(Debug, Clone)]
pub struct VerifiedResync {
    coz: StoredCoz,
    tmb: Thumbprint,
    id: TaggedDigest,
    now: i64,
    key: Key,
}

macro_rules! resync_fields {
    ($t:ty) => {
        impl $t {
            /// The signing key.
            #[must_use]
            pub fn tmb(&self) -> &Thumbprint {
                &self.tmb
            }

            /// The asserted tip's Principal Root.
            #[must_use]
            pub fn id(&self) -> &TaggedDigest {
                &self.id
            }

            /// The time the signer declared. Required; no window is tested
            /// on receipt (a window would make the effect depend on when a
            /// holder hears of the proof), so it decides only the key-death
            /// gate.
            #[must_use]
            pub fn now(&self) -> i64 {
                self.now
            }
        }
    };
}
resync_fields!(ParsedResync);
resync_fields!(VerifiedResync);

impl VerifiedResync {
    /// The key the signature verified under: kept with the proof so what is
    /// stored can be verified again without the state it was found in.
    #[must_use]
    pub fn key(&self) -> &Key {
        &self.key
    }

    /// The proof as the one `{"pay": ..., "sig": "..."}` object: the pay in
    /// Coz's canonical form, nothing else the sender added. What is stored
    /// and served.
    #[must_use]
    pub fn evidence(&self) -> Vec<u8> {
        self.coz.to_wire()
    }

    /// What the proof asserts, as the fork rule reads it: the tip's root and
    /// the signer.
    #[must_use]
    pub fn asserted(&self) -> crate::fork::Asserted {
        crate::fork::Asserted {
            pr: self.id.clone(),
            signer: self.tmb.clone(),
        }
    }
}

/// Why a resync proof was not accepted.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ResyncFailure {
    /// The envelope is not `{pay, sig}` with the fields a proof needs.
    #[error("resync proof is malformed: {0}")]
    Malformed(&'static str),
    /// The coz is not a `resync/create`.
    #[error("coz typ `{0}` is not a resync/create")]
    NotAResync(String),
    /// The key does not hash to the signer's thumbprint, or its algorithm
    /// is not the coz's.
    #[error("the key is not the proof's signer")]
    KeyMismatch,
    /// The signature does not verify against the key.
    #[error("the resync signature does not verify")]
    BadSignature,
}

fn text<'a>(v: Option<&'a Value>, what: &'static str) -> Result<&'a str, ResyncFailure> {
    v.and_then(Value::as_str)
        .ok_or(ResyncFailure::Malformed(what))
}

/// Read one resync envelope `{pay, sig}` from the bytes received.
///
/// # Errors
///
/// A [`ResyncFailure`] naming the first field it lacks; a repeated member
/// anywhere is malformed.
pub fn parse_resync(bytes: &[u8]) -> Result<ParsedResync, ResyncFailure> {
    #[derive(serde::Deserialize)]
    struct Members<'a> {
        #[serde(borrow)]
        pay: Option<&'a serde_json::value::RawValue>,
    }
    let envelope = parse_pay(bytes).map_err(|e| match e {
        crate::error::Error::DuplicatePayMember => ResyncFailure::Malformed("a member is repeated"),
        _ => ResyncFailure::Malformed("not a JSON object"),
    })?;
    let members: Members<'_> =
        serde_json::from_slice(bytes).map_err(|_| ResyncFailure::Malformed("not a JSON object"))?;
    let raw_pay = members.pay.ok_or(ResyncFailure::Malformed("no pay"))?;
    let pay = &envelope["pay"];
    let sig = Base64UrlUnpadded::decode_vec(text(envelope.get("sig"), "no sig")?)
        .map_err(|_| ResyncFailure::Malformed("sig is not base64url"))?;
    let typ = text(pay.get("typ"), "pay has no typ")?;
    if !crate::parsed_coz::typ::has_suffix(typ, RESYNC_CREATE) {
        return Err(ResyncFailure::NotAResync(typ.to_owned()));
    }
    let id = text(pay.get("id"), "pay names no id")?
        .parse::<TaggedDigest>()
        .map_err(|_| ResyncFailure::Malformed("id is not a labelled root"))?;
    let now = pay
        .get("now")
        .and_then(Value::as_i64)
        .ok_or(ResyncFailure::Malformed("pay has no integer now"))?;
    let tmb = Base64UrlUnpadded::decode_vec(text(pay.get("tmb"), "pay names no tmb")?)
        .map(Thumbprint::from_bytes)
        .map_err(|_| ResyncFailure::Malformed("tmb is not base64url"))?;
    let coz = StoredCoz::new(raw_pay.get().as_bytes(), sig)
        .map_err(|_| ResyncFailure::Malformed("pay is not a coz payload"))?;
    Ok(ParsedResync { coz, tmb, id, now })
}

impl ParsedResync {
    /// The same proof read as asserting its tip by `pr`, another hash
    /// family's spelling of the PR it names (SPEC 3.7.1, 12.1: every variant
    /// of a root names it). The signed bytes are untouched.
    #[must_use]
    pub fn naming(mut self, pr: TaggedDigest) -> Self {
        self.id = pr;
        self
    }

    /// The proof in the one stored form, `{"pay": ..., "sig": "..."}` with the
    /// pay in Coz's canonical form: the bytes [`VerifiedResync::evidence`]
    /// writes once it verifies, so a proof kept before it can be checked is
    /// the same bytes after.
    #[must_use]
    pub fn to_wire(&self) -> Vec<u8> {
        self.coz.to_wire()
    }

    /// Check the signature against `key`, the signer as the holder finds it
    /// in the asserted state.
    ///
    /// # Errors
    ///
    /// A [`ResyncFailure`] naming the first rule the proof breaks.
    pub fn verify(self, key: &Key) -> Result<VerifiedResync, ResyncFailure> {
        crate::parsed_coz::verify_signed(self.coz.pay_json(), self.coz.sig(), key)
            .map(drop)
            .map_err(|e| {
                use crate::error::Error;
                match e {
                    // The pay does not name this key: no `alg` (SPEC 2.3.1),
                    // another `alg`, or another `tmb`.
                    Error::MalformedPayload | Error::AlgMismatch | Error::UnknownKey => {
                        ResyncFailure::KeyMismatch
                    },
                    Error::InvalidSignature | Error::UnsupportedAlgorithm(_) => {
                        ResyncFailure::BadSignature
                    },
                    // `verify_signed` returns no other variant; fail closed.
                    _ => ResyncFailure::BadSignature,
                }
            })?;
        Ok(VerifiedResync {
            coz: self.coz,
            tmb: self.tmb,
            id: self.id,
            now: self.now,
            key: key.clone(),
        })
    }
}
