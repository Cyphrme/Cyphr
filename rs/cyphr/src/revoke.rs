//! The one validity rule for a naked revoke (SPEC 6.4): a `key/revoke` coz
//! signed outside any commit, by the key it names.
//!
//! The check reads nothing but the envelope, as received. It discloses the
//! public key, requires that key to hash to the named `tmb` and to verify
//! the coz's own signature, so a revoke signed by any other key is refused:
//! a peer can serve a revoke but cannot forge one. Reading and verifying
//! are two types: [`parse_naked_revoke`] reads the bytes into a
//! [`ParsedRevoke`], and only [`ParsedRevoke::verify`] makes the
//! [`VerifiedRevoke`] that can be stored or served on.
//!
//! A naked revoke is valid iff it is Coz-valid: a `key/revoke` typ, `rvk`
//! an integer in `1..=2^53-1`, the payload within the Coz revoke size
//! limit, a self-signature. `now` is not required, and nothing about the
//! revoke's own time decides anything: the cutoff is the receiving node's
//! own receipt time, never the revoke's `now` or `rvk` (SPEC 14.12). Every
//! consumer -- the client's verifier, the server's `POST /revoke`,
//! gossip ingest and the storage engine's record -- calls this rule, so no
//! path can accept what another refuses.

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;

use coz::Thumbprint;
use coz::base64ct::{Base64UrlUnpadded, Encoding};
use serde_json::Value;

use crate::error::Error;
use crate::key::Key;
use crate::parsed_coz::{parse_pay, verify_signed};

/// The instant a revoke takes a key out: the key is dead from here on
/// (SPEC 6.4). The one place the comparison is made, so no consumer
/// decides "revoked at `now`" or "which of two revokes stands" itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Cutoff(pub i64);

impl Cutoff {
    /// Whether a statement dated `now` is stopped by this cutoff: always
    /// when it carries no date, otherwise from the cutoff on.
    #[must_use]
    pub fn stops(self, now: Option<i64>) -> bool {
        now.is_none_or(|n| n >= self.0)
    }

    /// Whether a period of a key's life that ends at `until` (`None`: still
    /// open) runs past this cutoff and so is cut short by it. A period
    /// ending exactly at the cutoff is not.
    #[must_use]
    pub(crate) fn runs_past(self, until: Option<i64>) -> bool {
        until.is_none_or(|u| u > self.0)
    }

    /// Where a period that began at `from` ends when this cutoff cuts it:
    /// at the cutoff, but no earlier than the period began.
    #[must_use]
    pub(crate) fn end_of_period_from(self, from: i64) -> i64 {
        self.0.max(from)
    }

    /// The cutoff that stands when two revokes of one key are known: the
    /// earlier, whichever arrived first.
    #[must_use]
    pub fn earliest(self, other: Cutoff) -> Cutoff {
        self.min(other)
    }
}

/// The keys a holder knows to be revoked and each one's [`Cutoff`]: what a
/// holder keeps once it has verified a revoke, so it can refuse a statement
/// the cutoff stops. One map for every holder, so none decides itself which
/// of two revokes of a key stands: the earliest.
///
/// Keyed by the thumbprint's bytes, since `Thumbprint` is neither `Ord`
/// nor `Hash`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeadKeys {
    by_tmb: BTreeMap<Vec<u8>, i64>,
}

impl DeadKeys {
    /// Note `tmb` revoked from `cutoff`, keeping the earliest if it was
    /// already noted. Whether the key was not known dead before.
    pub fn note(&mut self, tmb: &Thumbprint, cutoff: Cutoff) -> bool {
        match self.by_tmb.entry(tmb.as_bytes().to_vec()) {
            Entry::Vacant(slot) => {
                slot.insert(cutoff.0);
                true
            },
            Entry::Occupied(mut held) => {
                let earliest = Cutoff(*held.get()).earliest(cutoff);
                held.insert(earliest.0);
                false
            },
        }
    }

    /// The cutoff of `tmb`, if it is known revoked.
    #[must_use]
    pub fn cutoff(&self, tmb: &Thumbprint) -> Option<Cutoff> {
        self.by_tmb.get(tmb.as_bytes()).copied().map(Cutoff)
    }

    /// Whether a revoke of `tmb` stops a statement dated `now` (`None`:
    /// undated).
    #[must_use]
    pub fn stops(&self, tmb: &Thumbprint, now: Option<i64>) -> bool {
        self.cutoff(tmb).is_some_and(|c| c.stops(now))
    }

    /// Every key known revoked with its cutoff, in thumbprint order.
    pub fn iter(&self) -> impl Iterator<Item = (Thumbprint, Cutoff)> + '_ {
        self.by_tmb
            .iter()
            .map(|(tmb, at)| (Thumbprint::from_bytes(tmb.clone()), Cutoff(*at)))
    }
}

/// A naked revoke read from the bytes received, its signature not yet
/// checked. Nothing stores or forwards one: only the [`VerifiedRevoke`] it
/// verifies into.
#[derive(Debug, Clone)]
pub struct ParsedRevoke {
    /// The pay in Coz's canonical form (the bytes its `cad` hashes), kept
    /// as received otherwise: member order is the signed order. Not a
    /// [`StoredCoz`](crate::replay::StoredCoz): a naked revoke needs no
    /// `now`, which that type requires.
    pay_json: Vec<u8>,
    sig: Vec<u8>,
    key: Key,
    tmb: Thumbprint,
    rvk: i64,
}

/// A naked revoke whose self-signature verified: the one form that can be
/// recorded or served on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedRevoke {
    tmb: Thumbprint,
    rvk: i64,
    evidence: Vec<u8>,
}

impl VerifiedRevoke {
    /// The revoked key.
    #[must_use]
    pub fn tmb(&self) -> &Thumbprint {
        &self.tmb
    }

    /// The revocation time the coz declared. It decides nothing: a key's
    /// cutoff is the receiver's own clock when it accepts the revoke
    /// (SPEC 14.12).
    #[must_use]
    pub fn rvk(&self) -> i64 {
        self.rvk
    }

    /// The revoke as one canonical `{"pay", "sig", "keys": [{"alg",
    /// "pub"}]}` envelope: the pay in Coz's canonical form, the one
    /// disclosed key, and nothing else the sender added. It verifies again
    /// with no index, and is what is stored and forwarded.
    #[must_use]
    pub fn evidence(&self) -> &[u8] {
        &self.evidence
    }
}

/// Why a served naked revoke was not accepted.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum RevokeFailure {
    /// The envelope is not `{pay, sig, keys: [{alg, pub}]}`.
    #[error("naked revoke is malformed: {0}")]
    Malformed(&'static str),
    /// The coz is not a `key/revoke`.
    #[error("coz typ `{0}` is not a key/revoke")]
    NotARevoke(String),
    /// `rvk` is absent or outside `1..=2^53-1`.
    #[error("rvk is not an integer in 1..=2^53-1")]
    BadRvk,
    /// The payload as received exceeds the Coz revoke size limit.
    #[error("revoke payload is {size} bytes, over the {max}-byte limit")]
    TooLarge {
        /// The received payload size.
        size: usize,
        /// The limit ([`coz::RVK_MAX_SIZE`]).
        max: usize,
    },
    /// The disclosed key does not hash to the revoked `tmb`, or its
    /// algorithm is unsupported.
    #[error("the disclosed key does not hash to the revoked thumbprint")]
    KeyMismatch,
    /// The signature does not verify against the disclosed key.
    #[error("the revoke signature does not verify")]
    BadSignature,
}

fn text<'a>(v: Option<&'a Value>, what: &'static str) -> Result<&'a str, RevokeFailure> {
    v.and_then(Value::as_str)
        .ok_or(RevokeFailure::Malformed(what))
}

/// Read one naked-revoke envelope `{pay, sig, keys: [{alg, pub}]}` from the
/// bytes received: the signer is disclosed in `keys`, an array of exactly
/// one key (SPEC 4.6.1). The pay is kept as received (a repeated member
/// anywhere is refused) and the size limit is measured on it.
///
/// # Errors
///
/// A [`RevokeFailure`] naming the first rule the envelope breaks. The
/// signature is not checked here ([`ParsedRevoke::verify`]).
pub fn parse_naked_revoke(bytes: &[u8]) -> Result<ParsedRevoke, RevokeFailure> {
    #[derive(serde::Deserialize)]
    struct Members<'a> {
        #[serde(borrow)]
        pay: Option<&'a serde_json::value::RawValue>,
    }
    let envelope = parse_pay(bytes).map_err(|e| match e {
        Error::DuplicatePayMember => RevokeFailure::Malformed("a member is repeated"),
        _ => RevokeFailure::Malformed("not a JSON object"),
    })?;
    let members: Members<'_> =
        serde_json::from_slice(bytes).map_err(|_| RevokeFailure::Malformed("not a JSON object"))?;
    let raw_pay = members
        .pay
        .ok_or(RevokeFailure::Malformed("no pay"))?
        .get()
        .as_bytes();
    let pay = &envelope["pay"];
    let sig = Base64UrlUnpadded::decode_vec(text(envelope.get("sig"), "no sig")?)
        .map_err(|_| RevokeFailure::Malformed("sig is not base64url"))?;
    // SPEC 4.6.1 lists the singular `key` as prohibited, with or without
    // `keys`.
    if envelope.get("key").is_some() {
        return Err(RevokeFailure::Malformed("key is prohibited; use keys"));
    }
    let key = match envelope
        .get("keys")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
    {
        Some([key]) => key,
        _ => return Err(RevokeFailure::Malformed("keys is not an array of one key")),
    };
    let alg = text(key.get("alg"), "key has no alg")?;
    let public = Base64UrlUnpadded::decode_vec(text(key.get("pub"), "key has no pub")?)
        .map_err(|_| RevokeFailure::Malformed("pub is not base64url"))?;

    let typ = text(pay.get("typ"), "pay has no typ")?;
    if !crate::parsed_coz::typ::has_suffix(typ, crate::parsed_coz::typ::KEY_REVOKE) {
        return Err(RevokeFailure::NotARevoke(typ.to_owned()));
    }
    let rvk = pay
        .get("rvk")
        .and_then(Value::as_i64)
        .filter(|r| coz::is_valid_rvk(*r))
        .ok_or(RevokeFailure::BadRvk)?;
    // Parsed only to ask coz whether this payload is a revoke over the
    // limit; `coz` owns that rule, and the typ check above already
    // established it is one. The size is the received bytes': whitespace
    // the sender wrote counts.
    let parsed: coz::Pay = serde_json::from_value(pay.clone())
        .map_err(|_| RevokeFailure::Malformed("pay is not a coz payload"))?;
    if coz::validate_revoke_size(&parsed, raw_pay.len()).is_err() {
        return Err(RevokeFailure::TooLarge {
            size: raw_pay.len(),
            max: coz::RVK_MAX_SIZE,
        });
    }
    crate::parsed_coz::check_revoke_members(&parsed)
        .map_err(|_| RevokeFailure::Malformed("revoke now is out of range or id is present"))?;
    let tmb = Base64UrlUnpadded::decode_vec(text(pay.get("tmb"), "pay names no tmb")?)
        .map(Thumbprint::from_bytes)
        .map_err(|_| RevokeFailure::Malformed("tmb is not base64url"))?;

    let key = Key::from_pub_key(alg, public).map_err(|_| RevokeFailure::KeyMismatch)?;
    let pay_json = coz::canonical(raw_pay, None)
        .map_err(|_| RevokeFailure::Malformed("pay is not a coz payload"))?;
    Ok(ParsedRevoke {
        pay_json,
        sig,
        key,
        tmb,
        rvk,
    })
}

impl ParsedRevoke {
    /// The revoked key the envelope names.
    #[must_use]
    pub fn tmb(&self) -> &Thumbprint {
        &self.tmb
    }

    /// Check the self-signature against the disclosed key.
    ///
    /// # Errors
    ///
    /// [`RevokeFailure::BadSignature`] for a signature that does not
    /// verify; [`RevokeFailure::KeyMismatch`] for a pay that names another
    /// algorithm or key than the disclosed one.
    pub fn verify(self) -> Result<VerifiedRevoke, RevokeFailure> {
        verify_signed(&self.pay_json, &self.sig, &self.key)
            .map(drop)
            .map_err(|e| match e {
                Error::MalformedPayload => RevokeFailure::Malformed("pay has no alg"),
                Error::AlgMismatch | Error::UnknownKey | Error::UnsupportedAlgorithm(_) => {
                    RevokeFailure::KeyMismatch
                },
                Error::InvalidSignature => RevokeFailure::BadSignature,
                // `verify_signed` returns no other variant; fail closed.
                _ => RevokeFailure::BadSignature,
            })?;
        let mut evidence = crate::replay::open_coz_wire(&self.pay_json, &self.sig);
        evidence.extend_from_slice(b",\"keys\":[");
        evidence.extend_from_slice(
            serde_json::json!({
                "alg": self.key.alg(),
                "pub": Base64UrlUnpadded::encode_string(self.key.pub_key()),
            })
            .to_string()
            .as_bytes(),
        );
        evidence.extend_from_slice(b"]}");
        Ok(VerifiedRevoke {
            tmb: self.tmb,
            rvk: self.rvk,
            evidence,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dead_keys_keep_the_earliest_cutoff_and_stop_from_it() {
        let a = Thumbprint::from_bytes(vec![1; 32]);
        let b = Thumbprint::from_bytes(vec![2; 32]);
        let mut dead = DeadKeys::default();
        assert_eq!(dead.cutoff(&a), None);
        assert!(!dead.stops(&a, None));

        assert!(dead.note(&a, Cutoff(100)));
        assert!(!dead.note(&a, Cutoff(50)), "a second note is not first");
        assert!(!dead.note(&a, Cutoff(200)));
        assert_eq!(dead.cutoff(&a), Some(Cutoff(50)));

        assert!(dead.stops(&a, None));
        assert!(dead.stops(&a, Some(50)));
        assert!(!dead.stops(&a, Some(49)));
        assert!(!dead.stops(&b, Some(1_000)), "another key is not stopped");
    }
}
