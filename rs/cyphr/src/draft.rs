//! The one way the workspace signs a coz: a [`CozDraft`] (`typ`, `now`, its
//! own members, a [`PayEncoding`]) signed by a [`Signer`], which alone
//! supplies the pay's `alg` and `tmb`. A pay is never assembled by hand
//! next to a hash and a signature call, so no coz can claim a key it was
//! not signed by, and what is signed is what a verifier re-derives.

use serde_json::{Map, Value};

use crate::error::{Error, Result};
use crate::replay::StoredCoz;
use crate::signer::{Signer, SoftwareSigner};

/// How a draft's members are laid out in the signed pay. The signature
/// covers the order, so each statement kind pins one and its vectors fix it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PayEncoding {
    /// Every member sorted by name at every depth: what chain cozies and
    /// the corpus use.
    Canonical,
    /// `alg`, `now`, `tmb`, `typ` (the order of Coz's own `Pay`), then the
    /// draft's members as inserted: what receipts and bearer tokens sign.
    AsBuilt,
}

/// The members the API owns; a draft that names one is refused, because the
/// signer's key (not the caller) decides `alg` and `tmb`, and `typ` and
/// `now` are the draft's own parameters.
const OWNED: [&str; 4] = ["alg", "tmb", "typ", "now"];

/// An unsigned coz: its `typ`, its `now`, the members it carries beyond
/// the signer's `alg` and `tmb`, and the encoding it is signed in.
#[derive(Debug, Clone)]
pub struct CozDraft {
    typ: String,
    now: i64,
    fields: Map<String, Value>,
    encoding: PayEncoding,
}

impl CozDraft {
    /// A draft of `typ` at `now` carrying `fields`.
    #[must_use]
    pub fn new(typ: &str, now: i64, fields: Map<String, Value>, encoding: PayEncoding) -> Self {
        Self {
            typ: typ.to_owned(),
            now,
            fields,
            encoding,
        }
    }

    /// The pay for the key `alg`/`tmb`, hashed and ready to sign.
    ///
    /// # Errors
    ///
    /// - [`Error::MalformedPayload`]: the draft names `alg`, `tmb`, `typ` or `now` among its
    ///   members, or its members do not serialize
    /// - [`Error::UnsupportedAlgorithm`]: no `cad` exists under `alg`
    pub fn prepare(&self, alg: &str, tmb: &coz::Thumbprint) -> Result<PreparedCoz> {
        if self.fields.keys().any(|k| OWNED.contains(&k.as_str())) {
            return Err(Error::MalformedPayload);
        }
        let mut pay = Map::new();
        let mut put = |name: &str, value: Value| {
            pay.insert(name.to_owned(), value);
        };
        put("alg", Value::from(alg));
        put("now", Value::from(self.now));
        put("tmb", Value::from(tmb.to_b64()));
        put("typ", Value::from(self.typ.as_str()));
        for (name, value) in &self.fields {
            put(name, value.clone());
        }
        let mut pay = Value::Object(pay);
        if self.encoding == PayEncoding::Canonical {
            crate::replay::canonicalize(&mut pay);
        }
        let pay_json = serde_json::to_vec(&pay).map_err(|_| Error::MalformedPayload)?;
        let cad = crate::parsed_coz::compute_cad(&pay_json, alg)
            .ok_or_else(|| Error::UnsupportedAlgorithm(alg.to_owned()))?;
        Ok(PreparedCoz {
            pay,
            pay_json,
            alg: alg.to_owned(),
            cad,
        })
    }

    /// Sign the draft as `signer`.
    ///
    /// # Errors
    ///
    /// - [`Error::Signer`]: the backend failed
    /// - [`Error::InvalidSignature`]: the signature does not verify under the signer's key (the
    ///   signer owns low-S canonicality, see [`crate::signer`])
    /// - as [`prepare`](Self::prepare)
    pub async fn sign<S: Signer + ?Sized>(&self, signer: &S) -> Result<StoredCoz> {
        let prepared = self.prepare(signer.alg(), signer.tmb())?;
        let sig = signer.sign(prepared.cad()).await?;
        prepared.finish(sig)
    }

    /// [`sign`](Self::sign) for an in-memory signer, which never suspends,
    /// so no executor is needed and the future's `Send`ness is not in play.
    ///
    /// # Errors
    ///
    /// As [`sign`](Self::sign).
    pub fn sign_now(&self, signer: &SoftwareSigner) -> Result<StoredCoz> {
        let prepared = self.prepare(signer.alg(), signer.tmb())?;
        let sig = signer.sign_now(prepared.cad())?;
        prepared.finish(sig)
    }
}

/// A draft's pay, fixed for one key: the `cad` to sign, and the step that
/// turns the signature into a [`StoredCoz`]. For a backend that signs
/// elsewhere than a [`Signer`] (`prepare`, sign, then
/// [`finish`](Self::finish)).
#[derive(Debug)]
pub struct PreparedCoz {
    pay: Value,
    pay_json: Vec<u8>,
    alg: String,
    cad: coz::Cad,
}

impl PreparedCoz {
    /// The canonical hash of the pay: the message to sign.
    #[must_use]
    pub fn cad(&self) -> &coz::Cad {
        &self.cad
    }

    /// The pay the signature covers, parsed for reading.
    #[must_use]
    pub fn pay(&self) -> &Value {
        &self.pay
    }

    /// The pay's bytes: what the signature covers.
    #[must_use]
    pub fn pay_json(&self) -> &[u8] {
        &self.pay_json
    }

    /// The signed coz for `sig`, unchecked.
    ///
    /// # Errors
    ///
    /// The core's refusal of the pay (an `alg` outside its table).
    pub fn finish(self, sig: Vec<u8>) -> Result<StoredCoz> {
        use crate::replay::WireError;
        StoredCoz::new(&self.pay_json, sig).map_err(|e| match e {
            WireError::Protocol(e) | WireError::Header(e) => e,
            WireError::NotJson
            | WireError::MissingPay
            | WireError::BadSig
            | WireError::KeyFields
            | WireError::Key(_)
            | WireError::Misplaced
            | WireError::EmptyTransaction
            | WireError::Shape(_)
            | WireError::EmptyBundle
            | WireError::Rider
            | WireError::StrayKeys
            | WireError::MissingKey
            | WireError::CzdMismatch
            | WireError::CadMismatch
            | WireError::StrayKey { .. }
            | WireError::DuplicateKeyEntry { .. } => Error::MalformedPayload,
        })
    }

    /// The signed coz, after checking `sig` verifies under `pub_key`: for a
    /// caller that hands the coz to a peer with no verifier of its own in
    /// between, so a backend that signs badly is caught where the cause is
    /// named.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidSignature`] when it does not verify; otherwise as
    /// [`finish`](Self::finish).
    pub fn finish_verified(self, sig: Vec<u8>, pub_key: &[u8]) -> Result<StoredCoz> {
        if coz::verify_json(&self.pay_json, &sig, &self.alg, pub_key) != Some(true) {
            return Err(Error::InvalidSignature);
        }
        self.finish(sig)
    }
}
