//! Replay of stored commit bundles.
//!
//! A bundle is what one push carries, in the JSON wire form of SPEC 4.6.2,
//! and is one of two kinds ([`Bundle`]): the bundle of one commit
//! ([`CommitBundle`]: `txs`, the commit's transactions, each an ordered
//! array of cozies with the commit transaction last, and `keys`, the public
//! keys the cozies of `txs` introduce), or data actions ([`ActionBundle`]:
//! the wire `actions` member, SPEC 4.8.1, which are not transactions and
//! are not chained). A commit has no `actions` member, so a bundle of both
//! is refused when decoded, as is a bundle of neither. A bundle arrives one
//! of two ways, as a new submission ([`stage_bundle`], [`replay_bundle`]:
//! the storage engine's ingest) or as history already admitted somewhere
//! ([`replay_held`]: rebuild, load, a client following a peer), and both
//! apply it by the same rule below, so a bundle means one thing on every
//! path.
//!
//! The order rule: every transaction of a commit is applied through
//! [`CommitScope::apply_tx`] inside one commit scope and the commit is
//! finalized. Each transaction's cozies are verified against the state the
//! transaction meets and applied one by one, so the transaction is one leaf
//! of TR, `TX = MR(czd0, czd1?, ...)` (SPEC 3.7.5), and all its cozies
//! share one `typ` (4.1). An action bundle forms no commit: its actions are
//! held in DT (SPEC 4.8.1: actions "are not chained, and are recorded in
//! DT", "Ordered by `now`"; 3.7 step 2), so a later `ds/create` includes
//! them (4.8.2). Whether a held action counts is read from the key timeline
//! when DT is read.
//!
//! [`CommitScope::apply_tx`]: crate::commit::CommitScope::apply_tx

use coz::Czd;
use coz::base64ct::{Base64UrlUnpadded, Encoding};
use serde_json::Value;

use crate::error::Error;
use crate::key::Key;
use crate::parsed_coz::{CozHeader, compute_cad, compute_czd, parse_pay, typ, verify_signed};
use crate::principal::{Arrival, Principal, PrincipalState};
use crate::state::{HashAlg, PrincipalRoot, TaggedDigest, hash_alg_from_str};
use crate::transaction_root::TransactionRoot;

/// Why a wire blob or bundle is not a stored one.
///
/// Not `non_exhaustive`: every edge that maps a wire defect to its own
/// error names each variant, so a new defect is a compile error there and
/// never a silent fall-through to a generic answer.
#[derive(Debug, thiserror::Error)]
pub enum WireError {
    /// The blob is not a JSON object.
    #[error("blob is not JSON")]
    NotJson,
    /// The blob has no `pay`.
    #[error("no pay")]
    MissingPay,
    /// The blob has no `sig`, or it is not base64url.
    #[error("sig is missing or not base64url")]
    BadSig,
    /// The pay breaks a core rule checked before verification, with the
    /// kind verification would give it (a missing `alg` is
    /// [`Error::MalformedPayload`], as [`verify_coz`](crate::verify_coz)
    /// rules; an `alg` outside the algorithm table is [`Error::UnknownAlg`]).
    #[error("{0}")]
    Protocol(Error),
    /// The pay fails the core's header parse (`typ`, `tmb`, `now`).
    #[error("pay header: {0}")]
    Header(Error),
    /// An entry of `keys` lacks `alg`, `pub` or `tmb`, or one of them is
    /// not decodable.
    #[error("key entry is malformed")]
    KeyFields,
    /// An entry of `keys` fails the core's key checks (a `tmb` that is not
    /// the thumbprint of `pub`).
    #[error("key entry: {0}")]
    Key(Error),
    /// A data action inside `txs`, or a transaction inside `actions`: SPEC
    /// 4.6.2 `txs` holds transactions only, and 4.8.1 actions are not
    /// transactions.
    #[error(
        "coz is in the wrong part of the bundle (a data action in txs or a transaction in actions)"
    )]
    Misplaced,
    /// A transaction of no coz (SPEC 4.1: one or more).
    #[error("a transaction holds no coz")]
    EmptyTransaction,
    /// The transactions are no commit (SPEC 4.1, 4.3, 4.6.2).
    #[error("not shaped like a commit: {0}")]
    Shape(ShapeError),
    /// A bundle of no coz: neither a commit nor data actions.
    #[error("the bundle holds no coz")]
    EmptyBundle,
    /// Data actions in a commit's bundle (a rider): SPEC 4.6.2 gives a
    /// commit `txs`, `txs_meta` and `keys` and no `actions` member, and
    /// 4.8.1 data actions are not part of a commit. They travel as their
    /// own bundle.
    #[error("a commit bundle carries data actions (a rider)")]
    Rider,
    /// An action-only bundle carries `keys`, which only a commit's
    /// transactions introduce.
    #[error("an action-only bundle carries keys")]
    StrayKeys,
    /// A key-introducing coz names a key the bundle does not carry in
    /// `keys` (SPEC 4.6.2).
    #[error("a key-introducing coz names a key the bundle does not carry")]
    MissingKey,
    /// A stated `czd` is not the digest of the coz's pay and signature.
    #[error("the stated czd is not the coz's")]
    CzdMismatch,
    /// A stated `cad` is not the digest of the coz's pay, or is no string.
    #[error("the stated cad is not the pay's")]
    CadMismatch,
    /// A `keys` entry no coz of the commit introduces: a commit carries
    /// exactly the keys its transactions introduce (SPEC 4.6.2).
    #[error("key {tmb} is introduced by no coz of the commit")]
    StrayKey {
        /// The entry's thumbprint.
        tmb: String,
    },
    /// A key given twice in `keys`.
    #[error("key {tmb} is given twice")]
    DuplicateKeyEntry {
        /// The entry's thumbprint.
        tmb: String,
    },
}

/// One entry of a bundle's `keys` (SPEC 4.6.2, 5.2): the full public key a
/// key-introducing coz names by `tmb` only. Unsigned material, bound to the
/// signed pay by its thumbprint.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct KeyEntry {
    /// Algorithm identifier (e.g., "ES256").
    pub alg: String,
    /// Public key (base64url-encoded).
    #[serde(rename = "pub")]
    pub pub_key: String,
    /// Key thumbprint (base64url-encoded).
    pub tmb: String,
    /// Optional human-readable label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
    /// Optional creation timestamp (maps to [`Key::first_seen`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub now: Option<i64>,
}

impl KeyEntry {
    /// The entry of `key`.
    #[must_use]
    pub fn of(key: &Key) -> Self {
        Self {
            alg: key.alg().to_owned(),
            pub_key: Base64UrlUnpadded::encode_string(key.pub_key()),
            tmb: key.tmb().to_b64(),
            tag: key.tag().map(str::to_owned),
            now: Some(key.first_seen()),
        }
    }

    /// The entry as a [`Key`]: the one place wire key material becomes a
    /// key, so the constructor's check that `tmb` is the thumbprint of
    /// `pub` holds on every path.
    ///
    /// # Errors
    ///
    /// [`WireError::KeyFields`] for undecodable fields, [`WireError::Key`]
    /// when the core refuses the key.
    pub fn to_key(&self) -> Result<Key, WireError> {
        let decode = |v: &str| Base64UrlUnpadded::decode_vec(v).map_err(|_| WireError::KeyFields);
        let tmb = decode(&self.tmb)?;
        let pub_key = decode(&self.pub_key)?;
        Ok(
            Key::new(self.alg.clone(), coz::Thumbprint::from_bytes(tmb), pub_key)
                .map_err(WireError::Key)?
                .with_first_seen(self.now.unwrap_or(0))
                .with_tag(self.tag.clone()),
        )
    }
}

/// One coz of a stored bundle, decoded: the pay in Coz's canonical form (the
/// bytes its `cad` hashes: insignificant whitespace omitted, members in the
/// order received), the signature and its digest.
#[derive(Debug, Clone)]
pub struct StoredCoz {
    pay: Value,
    pay_json: Vec<u8>,
    sig: Vec<u8>,
    alg: coz::Alg,
    hash_alg: HashAlg,
    czd: Czd,
    header: CozHeader,
}

impl StoredCoz {
    /// A coz from its `pay` bytes and signature bytes. The pay is kept in
    /// Coz's canonical form ([`coz::canonical`]): the signature and the
    /// `czd` cover the digest of that form, so a pay that differs only in
    /// whitespace is the same signed coz and has the same bytes here; member
    /// order is the one received, since it is the order that is signed.
    ///
    /// # Errors
    ///
    /// [`WireError::Header`] when the pay is not JSON, repeats a member
    /// name or fails the core's header parse;
    /// [`WireError::Protocol`]: [`Error::MalformedPayload`] for a pay with
    /// no `alg`, [`Error::UnknownAlg`] for one the algorithm table does not
    /// hold.
    pub fn new(pay_json: &[u8], sig: Vec<u8>) -> Result<Self, WireError> {
        let pay = parse_pay(pay_json).map_err(WireError::Header)?;
        let header = CozHeader::parse(&pay).map_err(WireError::Header)?;
        let alg = pay
            .get("alg")
            .and_then(Value::as_str)
            .ok_or(WireError::Protocol(Error::MalformedPayload))?
            .to_string();
        let hash_alg = hash_alg_from_str(&alg).map_err(WireError::Protocol)?;
        // The same table `hash_alg_from_str` read: a name outside it is
        // already refused above.
        let alg = coz::Alg::from_str(&alg).ok_or(WireError::Protocol(Error::UnknownAlg))?;
        // Every algorithm in the table has a coz digest; a `None` here is a
        // table row coz cannot compute, named rather than defaulted.
        let pay_json = coz::canonical(pay_json, None)
            .map_err(|_| WireError::Header(Error::MalformedPayload))?;
        let czd = compute_czd(&pay_json, &sig, alg.name()).ok_or_else(|| {
            WireError::Protocol(Error::UnsupportedAlgorithm(alg.name().to_owned()))
        })?;
        Ok(Self {
            pay,
            pay_json,
            sig,
            alg,
            hash_alg,
            czd,
            header,
        })
    }

    /// A coz from its wire form, the SPEC 4.6.2 object `{"pay": {...},
    /// "sig": "<base64url>"[, "czd": "<base64url>"]}`. The pay is read as
    /// the text received. A stated `czd` is checked against the one
    /// recomputed; an absent one is computed. Key material is never read
    /// from a coz: it travels in the bundle's `keys` (SPEC 4.6.2).
    ///
    /// # Errors
    ///
    /// A [`WireError`] naming what is malformed; [`WireError::CzdMismatch`]
    /// and [`WireError::CadMismatch`] for a stated `czd` or `cad` that is
    /// not the coz's.
    pub fn from_wire(blob: &[u8]) -> Result<Self, WireError> {
        #[derive(serde::Deserialize)]
        struct Members<'a> {
            #[serde(borrow)]
            pay: Option<&'a serde_json::value::RawValue>,
            sig: Option<Value>,
            czd: Option<Value>,
            cad: Option<Value>,
        }
        // Coz refuses a repeated member in `coz` as in `pay` (README, "All JSON
        // fields must be unique"); a derive reads only the known names.
        if let Err(Error::DuplicatePayMember) = parse_pay(blob) {
            return Err(WireError::Header(Error::DuplicatePayMember));
        }
        let members: Members<'_> = serde_json::from_slice(blob).map_err(|_| WireError::NotJson)?;
        let pay = members.pay.ok_or(WireError::MissingPay)?;
        let sig = members
            .sig
            .as_ref()
            .and_then(Value::as_str)
            .and_then(|s| Base64UrlUnpadded::decode_vec(s).ok())
            .ok_or(WireError::BadSig)?;
        let coz = Self::new(pay.get().as_bytes(), sig)?;
        if let Some(stated) = members.czd
            && stated.as_str() != Some(coz.czd.to_b64().as_str())
        {
            return Err(WireError::CzdMismatch);
        }
        // A stated `cad` is the pay's digest or the coz is refused, as a
        // stated `czd` is: both are recomputable, so neither is kept.
        if let Some(stated) = members.cad {
            let cad = compute_cad(pay.get().as_bytes(), coz.alg.name()).ok_or_else(|| {
                WireError::Protocol(Error::UnsupportedAlgorithm(coz.alg.name().to_owned()))
            })?;
            if stated.as_str() != Some(cad.to_b64().as_str()) {
                return Err(WireError::CadMismatch);
            }
        }
        Ok(coz)
    }

    /// The coz's one stored form: `{"pay": <the pay in Coz's canonical
    /// form>, "sig": "<base64url>"}`, and nothing else. The signature's `cad`
    /// covers that form, so it is the bytes that verify; members stay in the
    /// order received. `cad`, `czd` and any other member are dropped, since
    /// any consumer recomputes them, and the signature is written as one
    /// canonical encoding. One signed coz has one blob.
    #[must_use]
    pub fn to_wire(&self) -> Vec<u8> {
        let mut out = open_coz_wire(&self.pay_json, &self.sig);
        out.push(b'}');
        out
    }

    /// The pay, parsed for reading its members.
    #[must_use]
    pub fn pay(&self) -> &Value {
        &self.pay
    }

    /// The pay bytes in Coz's canonical form (whitespace omitted, members in
    /// the order received), which the signature's `cad` covers.
    #[must_use]
    pub fn pay_json(&self) -> &[u8] {
        &self.pay_json
    }

    /// The signature bytes.
    #[must_use]
    pub fn sig(&self) -> &[u8] {
        &self.sig
    }

    /// The pay's `alg`, by name.
    #[must_use]
    pub fn alg(&self) -> &'static str {
        self.alg.name()
    }

    /// The pay's `alg`.
    #[must_use]
    pub fn signing_alg(&self) -> coz::Alg {
        self.alg
    }

    /// The hash algorithm of the pay's `alg`: the algorithm [`Self::czd`]
    /// is in.
    #[must_use]
    pub fn hash_alg(&self) -> HashAlg {
        self.hash_alg
    }

    /// The coz digest, in the pay's algorithm.
    #[must_use]
    pub fn czd(&self) -> &Czd {
        &self.czd
    }

    /// The pay's `typ`, `tmb` and `now`.
    #[must_use]
    pub fn header(&self) -> &CozHeader {
        &self.header
    }

    /// Whether this coz is a transaction (by the core kind table) rather
    /// than a data action.
    #[must_use]
    pub fn is_transaction(&self) -> bool {
        typ::is_transaction(&self.header.typ)
    }

    /// The thumbprint a key-introducing coz names by its `id`; `None` for
    /// any other coz. The `id` is not resolved to a key: a bundle's `keys`
    /// entry for it may be absent or malformed, and the core's own checks
    /// say so.
    #[must_use]
    pub fn introduces(&self) -> Option<&str> {
        typ::is_key_introducing(&self.header.typ)
            .then(|| self.pay.get("id").and_then(Value::as_str))
            .flatten()
    }
}

/// Put `value` in canonical form: every object's keys sorted, at every
/// depth, arrays left in order. The one canonicalization, for every
/// consumer that needs the form a coz is hashed in.
pub fn canonicalize(value: &mut Value) {
    match value {
        Value::Object(map) => {
            map.sort_keys();
            map.values_mut().for_each(canonicalize);
        },
        Value::Array(items) => items.iter_mut().for_each(canonicalize),
        _ => {},
    }
}

/// A bundle in its SPEC 4.6.2 wire form, the cozies still raw JSON bytes:
/// what a push sends, a patch entry serves and the storage engine keeps.
///
/// Serializes as `{"txs": [[coz, ...], ...], "keys": [...], "actions":
/// [coz, ...]}`, each coz the object SPEC 4.6.2 names (`{"pay": {...},
/// "sig": "..."[, "czd": "..."]}`) written as the bytes held, `keys` and
/// `actions` omitted when empty. A coz of any other JSON type is refused on
/// decode: there is one wire form of a coz.
///
/// The wire form is untyped and can state `actions` beside `txs`; decoding
/// ([`decode`](Self::decode), [`CommitWire`]) refuses that, so a bundle
/// that is read is a commit or data actions, never both.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WireBundle {
    /// Data actions: the whole of an action-only bundle, and none of a
    /// commit's.
    pub actions: Vec<Vec<u8>>,
    /// The commit's transactions, each its cozies in signed order, the
    /// commit transaction last.
    pub txs: Vec<Vec<Vec<u8>>>,
    /// The public keys the cozies of `txs` introduce.
    pub keys: Vec<KeyEntry>,
}

/// The one writer of a stored coz: `{"pay":<pay_json>,"sig":"<base64url>"`,
/// the object left open so a caller that appends a member (the naked
/// revoke's `keys`) writes the same bytes [`StoredCoz::to_wire`] does.
pub(crate) fn open_coz_wire(pay_json: &[u8], sig: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(pay_json.len() + sig.len() * 2 + 24);
    out.extend_from_slice(b"{\"pay\":");
    out.extend_from_slice(pay_json);
    out.extend_from_slice(b",\"sig\":\"");
    out.extend_from_slice(Base64UrlUnpadded::encode_string(sig).as_bytes());
    out.push(b'"');
    out
}

/// `coz` as the raw wire value commits and bundles carry.
///
/// # Errors
///
/// [`Error::MalformedPayload`] if the stored form is not JSON text, which a
/// stored coz never is.
pub(crate) fn raw_coz(coz: &StoredCoz) -> Result<RawCoz, Error> {
    let text = String::from_utf8(coz.to_wire()).map_err(|_| Error::MalformedPayload)?;
    serde_json::value::RawValue::from_string(text).map_err(|_| Error::MalformedPayload)
}

/// A coz held as the JSON text received: the signature covers the pay's
/// bytes as written, so a coz is never parsed into a value and written back.
pub type RawCoz = Box<serde_json::value::RawValue>;

/// SPEC 4.6.1 prohibits the label `tx` ("Use `txs`"); a decoder that
/// ignored it would read a bundle meant to carry a transaction as empty.
///
/// For `#[serde(deserialize_with = ...)]` on a field named `tx`, so every
/// bundle decoder refuses the label by the one rule.
///
/// # Errors
///
/// Always: the label is present.
pub fn prohibited_tx<'de, D: serde::Deserializer<'de>>(_: D) -> Result<(), D::Error> {
    Err(serde::de::Error::custom(
        "`tx` is a prohibited label; use `txs`",
    ))
}

/// SPEC 4.6.1 prohibits the label `key` ("Use `keys`"). The `key` twin of
/// [`prohibited_tx`].
///
/// # Errors
///
/// Always: the label is present.
pub fn prohibited_key<'de, D: serde::Deserializer<'de>>(_: D) -> Result<(), D::Error> {
    Err(serde::de::Error::custom(
        "`key` is a prohibited label; use `keys`",
    ))
}

/// The JSON shape of [`WireBundle`]. A coz is kept as the text received,
/// so its pay's member order and spelling survive the decode.
#[derive(serde::Serialize, serde::Deserialize)]
struct WireBundleJson {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    txs: Vec<Vec<RawCoz>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    keys: Vec<KeyEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    actions: Vec<RawCoz>,
    #[expect(dead_code, reason = "present only so decoding refuses the label")]
    #[serde(default, skip_serializing, deserialize_with = "prohibited_tx")]
    tx: (),
    #[expect(dead_code, reason = "present only so decoding refuses the label")]
    #[serde(default, skip_serializing, deserialize_with = "prohibited_key")]
    key: (),
}

/// The wire form of a list of cozies held as bytes: each the SPEC 4.6.2
/// object written as the bytes held. For `#[serde(with = ...)]` on a field
/// that carries cozies outside a [`WireBundle`], so there is one wire form.
pub mod coz_list {
    use super::{RawCoz, coz_bytes, coz_raw};

    /// Write each coz as the object it is.
    ///
    /// # Errors
    ///
    /// A coz that is not JSON.
    pub fn serialize<S: serde::Serializer>(
        cozies: &[Vec<u8>],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        use serde::Serialize;
        cozies
            .iter()
            .map(|b| coz_raw::<S::Error>(b))
            .collect::<Result<Vec<RawCoz>, _>>()?
            .serialize(serializer)
    }

    /// Read each coz as the bytes received; any JSON type but an object is
    /// refused.
    ///
    /// # Errors
    ///
    /// A list holding a value that is not a JSON object.
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<Vec<u8>>, D::Error> {
        use serde::Deserialize;
        Vec::<RawCoz>::deserialize(deserializer)?
            .iter()
            .map(coz_bytes)
            .collect()
    }
}

fn coz_raw<E: serde::ser::Error>(bytes: &[u8]) -> Result<RawCoz, E> {
    serde_json::from_slice(bytes).map_err(|e| E::custom(format!("coz is not JSON: {e}")))
}

fn coz_bytes<E: serde::de::Error>(raw: &RawCoz) -> Result<Vec<u8>, E> {
    let text = raw.get();
    if text.starts_with('{') {
        Ok(text.as_bytes().to_vec())
    } else {
        Err(E::custom("coz is not a JSON object"))
    }
}

impl serde::Serialize for WireBundle {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let encode = |b: &Vec<u8>| coz_raw::<S::Error>(b);
        WireBundleJson {
            txs: self
                .txs
                .iter()
                .map(|tx| tx.iter().map(encode).collect())
                .collect::<Result<_, _>>()?,
            keys: self.keys.clone(),
            actions: self.actions.iter().map(encode).collect::<Result<_, _>>()?,
            tx: (),
            key: (),
        }
        .serialize(serializer)
    }
}

impl<'de> serde::Deserialize<'de> for WireBundle {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let json = WireBundleJson::deserialize(deserializer)?;
        let decode = coz_bytes::<D::Error>;
        Ok(Self {
            txs: json
                .txs
                .iter()
                .map(|tx| tx.iter().map(decode).collect())
                .collect::<Result<_, _>>()?,
            keys: json.keys,
            actions: json.actions.iter().map(decode).collect::<Result<_, _>>()?,
        })
    }
}

impl WireBundle {
    /// An action-only bundle.
    #[must_use]
    pub fn actions(actions: Vec<Vec<u8>>) -> Self {
        Self {
            actions,
            ..Self::default()
        }
    }

    /// The bundle of a finalized commit: its transactions as signed, the
    /// commit transaction last, and the keys they introduce.
    #[must_use]
    pub fn of_commit(commit: &crate::commit::Commit) -> Self {
        Self {
            actions: Vec::new(),
            txs: commit
                .transactions()
                .map(|tx| {
                    tx.0.iter()
                        .map(|c| c.raw().wire().get().as_bytes().to_vec())
                        .collect()
                })
                .collect(),
            keys: commit
                .iter_all_cozies()
                .filter_map(|c| c.new_key())
                .map(KeyEntry::of)
                .collect(),
        }
    }

    /// Whether the bundle carries no coz.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.actions.is_empty() && self.txs.iter().all(Vec::is_empty)
    }

    /// Every coz of the bundle in bundle order: the actions, then each
    /// transaction's cozies. A [`ReplayError::coz`] indexes this order.
    pub fn cozies(&self) -> impl Iterator<Item = &[u8]> {
        self.actions
            .iter()
            .chain(self.txs.iter().flatten())
            .map(Vec::as_slice)
    }

    /// Apply `f` to every coz, keeping the shape (e.g. to canonicalize the
    /// bytes before they are stored).
    ///
    /// # Errors
    ///
    /// The first error `f` returns, with the coz's index in bundle order.
    pub fn try_map<E>(
        &self,
        mut f: impl FnMut(usize, &[u8]) -> Result<Vec<u8>, E>,
    ) -> Result<Self, E> {
        let mut i = 0;
        let mut next = |b: &Vec<u8>| {
            let out = f(i, b);
            i += 1;
            out
        };
        Ok(Self {
            actions: self
                .actions
                .iter()
                .map(&mut next)
                .collect::<Result<_, _>>()?,
            txs: self
                .txs
                .iter()
                .map(|tx| tx.iter().map(&mut next).collect())
                .collect::<Result<_, _>>()?,
            keys: self.keys.clone(),
        })
    }

    /// Decode every coz and key.
    ///
    /// # Errors
    ///
    /// The first malformed coz, with its index in bundle order; a
    /// malformed key entry (`coz: None`); a misplaced coz or an empty
    /// transaction.
    pub fn decode(&self) -> Result<Bundle, BundleWireError> {
        let (actions, txs) = self.decode_cozies()?;
        let whole = |error| BundleWireError { coz: None, error };
        match (actions.is_empty(), txs.is_empty()) {
            (true, true) => Err(whole(WireError::EmptyBundle)),
            (false, false) => Err(BundleWireError {
                coz: Some(0),
                error: WireError::Rider,
            }),
            (false, true) if !self.keys.is_empty() => Err(whole(WireError::StrayKeys)),
            (false, true) => ActionBundle::new(actions).map(Bundle::Actions),
            (true, false) => CommitBundle::from_entries(txs, &self.keys).map(Bundle::Commit),
        }
    }

    /// Decode the bundle as a commit.
    ///
    /// # Errors
    ///
    /// As [`decode`](Self::decode), and [`WireError::Rider`] for a bundle
    /// with actions beside transactions and [`WireError::EmptyBundle`] for
    /// one with no transaction (data actions alone are no commit).
    pub fn decode_commit(&self) -> Result<CommitBundle, BundleWireError> {
        if !self.actions.is_empty() {
            return Err(BundleWireError {
                coz: Some(0),
                error: WireError::Rider,
            });
        }
        let (_, txs) = self.decode_cozies()?;
        CommitBundle::from_entries(txs, &self.keys)
    }

    /// Every coz, decoded, in bundle order.
    fn decode_cozies(&self) -> Result<(Vec<StoredCoz>, Vec<Vec<StoredCoz>>), BundleWireError> {
        let at = |i| {
            move |error| BundleWireError {
                coz: Some(i),
                error,
            }
        };
        let mut i = 0;
        let mut coz = |blob: &Vec<u8>| {
            let out = StoredCoz::from_wire(blob).map_err(at(i));
            i += 1;
            out
        };
        let actions: Vec<StoredCoz> = self
            .actions
            .iter()
            .map(&mut coz)
            .collect::<Result<_, _>>()?;
        let txs: Vec<Vec<StoredCoz>> = self
            .txs
            .iter()
            .map(|tx| tx.iter().map(&mut coz).collect())
            .collect::<Result<_, _>>()?;
        Ok((actions, txs))
    }
}

/// What the shape rules of a commit read of one coz.
pub(crate) struct ShapeCoz<'a> {
    typ: Option<&'a str>,
    arrow: bool,
}

/// Why transactions are no commit (SPEC 4.1, 4.3, 4.6.2): the whole set of
/// shape refusals, each the [`Error`] replay named for it before the shape
/// was typed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ShapeError {
    /// No mutation transaction before the closing one.
    #[error("a commit holds no mutation transaction")]
    EmptyCommit,
    /// No closing `commit/create`.
    #[error("a commit has no closing commit/create")]
    MissingCommit,
    /// A `commit/create` before the last transaction, or not alone in it.
    #[error("the commit/create is not alone in the last transaction")]
    CommitNotLast,
    /// A transaction whose cozies do not share one `typ`.
    #[error("a transaction's cozies do not share one typ")]
    MixedTransactionTyp,
    /// An `arrow` on a coz that is no `commit/create`, or a `commit/create`
    /// without a well-formed one.
    #[error("an arrow belongs to commit/create alone, which carries a well-formed one")]
    MalformedPayload,
}

impl ShapeError {
    /// Every shape refusal.
    pub const ALL: [Self; 5] = [
        Self::EmptyCommit,
        Self::MissingCommit,
        Self::CommitNotLast,
        Self::MixedTransactionTyp,
        Self::MalformedPayload,
    ];

    /// The name of the [`Error`] this is, as the golden corpus pins it.
    #[must_use]
    pub fn name(self) -> &'static str {
        Error::from(self).name()
    }
}

impl From<ShapeError> for Error {
    fn from(e: ShapeError) -> Self {
        match e {
            ShapeError::EmptyCommit => Self::EmptyCommit,
            ShapeError::MissingCommit => Self::MissingCommit,
            ShapeError::CommitNotLast => Self::CommitNotLast,
            ShapeError::MixedTransactionTyp => Self::MixedTransactionTyp,
            ShapeError::MalformedPayload => Self::MalformedPayload,
        }
    }
}

/// The shape rules over transactions of cozies, the one owner of them
/// (SPEC 4.1, 4.3, 4.6.2) for a decoded commit ([`CommitBundle::new`]) and
/// for a commit being built or staged alike. In the order they are checked: one
/// `typ` per transaction; no `arrow` coz before the last transaction, which
/// is one `arrow` coz alone; at least one mutation transaction before it.
pub(crate) fn check_shape(txs: &[Vec<ShapeCoz<'_>>]) -> Result<(), ShapeError> {
    txs.iter().try_for_each(|tx| one_typ(tx))?;
    let (closing, mutations) = txs.split_last().ok_or(ShapeError::EmptyCommit)?;
    if mutations.iter().flatten().any(|c| c.arrow) {
        return Err(ShapeError::CommitNotLast);
    }
    match closing.as_slice() {
        [only] if only.arrow => {},
        _ if closing.iter().any(|c| c.arrow) => return Err(ShapeError::CommitNotLast),
        _ => return Err(ShapeError::MissingCommit),
    }
    if mutations.is_empty() {
        return Err(ShapeError::EmptyCommit);
    }
    Ok(())
}

/// The cozies of one transaction all carry one `typ` (SPEC 4.1).
pub(crate) fn one_typ(tx: &[ShapeCoz<'_>]) -> Result<(), ShapeError> {
    match tx.split_first() {
        Some((first, rest)) if rest.iter().any(|c| c.typ != first.typ) => {
            Err(ShapeError::MixedTransactionTyp)
        },
        _ => Ok(()),
    }
}

impl<'a> ShapeCoz<'a> {
    /// The shape of a stored coz: its closer is the `commit/create` by
    /// `typ`, whatever else it carries (an `arrow` on any other coz is
    /// [`arrow_rules`]' refusal, made before the shape is judged).
    pub(crate) fn of_stored(c: &'a StoredCoz) -> Self {
        Self {
            typ: Some(c.header().typ.as_str()),
            arrow: typ::has_suffix(&c.header().typ, typ::COMMIT_CREATE),
        }
    }

    pub(crate) fn of_verified(vt: &'a crate::parsed_coz::VerifiedCoz) -> Self {
        Self {
            typ: vt.raw().pay().get("typ").and_then(Value::as_str),
            arrow: vt.arrow().is_some(),
        }
    }
}

/// [`check_shape`] over the transactions of a commit being built or staged.
pub(crate) fn check_transactions(
    txs: &[crate::transaction::Transaction],
) -> Result<(), ShapeError> {
    let shapes: Vec<Vec<ShapeCoz<'_>>> = txs
        .iter()
        .map(|tx| tx.0.iter().map(ShapeCoz::of_verified).collect())
        .collect();
    check_shape(&shapes)
}

/// SPEC 4.3: `arrow` belongs to `commit/create` alone, and a `commit/create`
/// carries a well-formed one. The stateless coz rules `ParsedCoz` applies,
/// made before any shape is judged so a coz that is itself malformed is
/// refused as `MalformedPayload`, as its replay refused it: a coz of any
/// other `typ` carrying `arrow` would read as a finalizer without being one.
fn arrow_rules(txs: &[Vec<StoredCoz>]) -> Result<(), ShapeError> {
    for c in txs.iter().flatten() {
        let arrow = c.pay().get("arrow");
        if typ::has_suffix(&c.header().typ, typ::COMMIT_CREATE) {
            let well_formed = arrow
                .and_then(Value::as_str)
                .and_then(|a| a.parse::<crate::state::TaggedDigest>().ok())
                .is_some_and(|t| {
                    crate::multihash::MultihashDigest::from_single(t.alg(), t.as_bytes().to_vec())
                        .is_ok()
                });
            if !well_formed {
                return Err(ShapeError::MalformedPayload);
            }
        } else if arrow.is_some() {
            return Err(ShapeError::MalformedPayload);
        }
    }
    Ok(())
}

/// A [`WireError`] in a bundle, and where.
#[derive(Debug, thiserror::Error)]
#[error("coz {coz:?}: {error}")]
pub struct BundleWireError {
    /// The coz's index in bundle order ([`WireBundle::cozies`]); `None`
    /// for a key entry.
    pub coz: Option<usize>,
    /// What is malformed.
    #[source]
    pub error: WireError,
}

/// A decoded bundle, one of the two kinds the wire form of SPEC 4.6.2 and
/// 4.8.1 distinguishes: the bundle of one commit, or data actions that form
/// none. A bundle of both is not a kind (a commit is `txs`, `txs_meta` and
/// `keys` and has no `actions` member), and neither is a bundle of nothing,
/// so [`Bundle::new`] refuses them and a held `Bundle` is always one of the
/// two.
#[derive(Debug, Clone)]
pub enum Bundle {
    /// The transactions of one commit.
    Commit(CommitBundle),
    /// Data actions, held in DT and chained to nothing.
    Actions(ActionBundle),
}

/// The decoded bundle of one commit: at least one transaction, each of at
/// least one transaction coz, and the keys they introduce. It holds no data
/// action, so every coz it reads is the commit's own.
#[derive(Debug, Clone)]
pub struct CommitBundle {
    txs: Vec<Vec<StoredCoz>>,
    keys: Vec<Key>,
    /// The closing `commit/create`'s signer, read once the shape holds.
    signer: coz::Thumbprint,
}

/// Decoded data actions (SPEC 4.8.1): at least one, none a transaction.
#[derive(Debug, Clone)]
pub struct ActionBundle {
    actions: Vec<StoredCoz>,
}

impl Bundle {
    /// The bundle `actions`, `txs` and `keys` make: the actions alone, or
    /// the commit of `txs` with its `keys`.
    ///
    /// # Errors
    ///
    /// [`WireError::EmptyBundle`] for no coz at all; [`WireError::Rider`]
    /// for actions beside transactions; [`WireError::StrayKeys`] for keys
    /// beside no transaction; otherwise as [`CommitBundle::new`] and
    /// [`ActionBundle::new`].
    pub fn new(
        actions: Vec<StoredCoz>,
        txs: Vec<Vec<StoredCoz>>,
        keys: Vec<Key>,
    ) -> Result<Self, BundleWireError> {
        let whole = |error| BundleWireError { coz: None, error };
        match (actions.is_empty(), txs.is_empty()) {
            (true, true) => Err(whole(WireError::EmptyBundle)),
            (false, false) => Err(BundleWireError {
                coz: Some(0),
                error: WireError::Rider,
            }),
            (false, true) if !keys.is_empty() => Err(whole(WireError::StrayKeys)),
            (false, true) => ActionBundle::new(actions).map(Self::Actions),
            (true, false) => CommitBundle::new(txs, keys).map(Self::Commit),
        }
    }

    /// The commit this bundle is, if it is one.
    #[must_use]
    pub fn as_commit(&self) -> Option<&CommitBundle> {
        match self {
            Self::Commit(c) => Some(c),
            Self::Actions(_) => None,
        }
    }

    /// The data actions this bundle is, if it is that.
    #[must_use]
    pub fn as_actions(&self) -> Option<&ActionBundle> {
        match self {
            Self::Actions(a) => Some(a),
            Self::Commit(_) => None,
        }
    }

    /// The commit id the bundle names in `alg` ([`CommitBundle::commit_id`]);
    /// `None` for data actions, which name no commit.
    #[must_use]
    pub fn commit_id(&self, alg: HashAlg) -> Option<crate::state::TaggedDigest> {
        self.as_commit()?.commit_id(alg)
    }

    /// The data actions, which only an action bundle has.
    #[must_use]
    pub fn action_cozies(&self) -> &[StoredCoz] {
        match self {
            Self::Commit(_) => &[],
            Self::Actions(a) => &a.actions,
        }
    }

    /// The transactions, which only a commit has.
    #[must_use]
    pub fn txs(&self) -> &[Vec<StoredCoz>] {
        match self {
            Self::Commit(c) => &c.txs,
            Self::Actions(_) => &[],
        }
    }

    /// Every coz in bundle order.
    pub fn cozies(&self) -> std::vec::IntoIter<&StoredCoz> {
        match self {
            Self::Commit(c) => c.cozies().collect::<Vec<_>>().into_iter(),
            Self::Actions(a) => a.actions.iter().collect::<Vec<_>>().into_iter(),
        }
    }

    /// As [`CommitBundle::commit_signer`]; `None` for data actions.
    #[must_use]
    pub fn commit_signer(&self) -> Option<&coz::Thumbprint> {
        self.as_commit().map(CommitBundle::commit_signer)
    }

    /// As [`CommitBundle::named_keys`]; for data actions, each signer.
    #[must_use]
    pub fn named_keys(&self) -> Vec<TaggedDigest> {
        match self {
            Self::Commit(c) => c.named_keys(),
            Self::Actions(a) => {
                let mut keys: Vec<TaggedDigest> = Vec::new();
                for coz in &a.actions {
                    if let Ok(tagged) =
                        TaggedDigest::new(coz.hash_alg(), coz.header.tmb.as_bytes().to_vec())
                        && !keys.contains(&tagged)
                    {
                        keys.push(tagged);
                    }
                }
                keys
            },
        }
    }

    /// As [`CommitBundle::genesis`]; `None` for data actions.
    #[must_use]
    pub fn genesis(&self) -> Option<GenesisFacts<'_>> {
        self.as_commit()?.genesis()
    }

    /// As [`CommitBundle::introduced_keys`]; none for data actions.
    pub fn introduced_keys(&self) -> impl Iterator<Item = &Key> {
        self.as_commit()
            .into_iter()
            .flat_map(CommitBundle::introduced_keys)
    }

    /// The key `coz` introduces, among the keys of a commit; `None` for
    /// data actions.
    #[must_use]
    pub fn introduced_key(&self, coz: &StoredCoz) -> Option<&Key> {
        self.as_commit()?.introduced_key(coz)
    }
}

/// A decoded bundle of either kind, by reference: what the replay entry
/// points read.
#[derive(Debug, Clone, Copy)]
pub enum BundleRef<'a> {
    /// The transactions of one commit.
    Commit(&'a CommitBundle),
    /// Data actions.
    Actions(&'a ActionBundle),
}

mod sealed {
    pub trait Sealed {}
}

/// A decoded bundle the replay entry points take: a [`CommitBundle`], an
/// [`ActionBundle`], or a [`Bundle`] that is one of them. Sealed: a bundle
/// has these kinds and no other.
pub trait Decoded: sealed::Sealed + Sync {
    /// The bundle as the kind it is.
    fn kind(&self) -> BundleRef<'_>;
}

impl sealed::Sealed for CommitBundle {}
impl sealed::Sealed for ActionBundle {}
impl sealed::Sealed for Bundle {}

impl Decoded for CommitBundle {
    fn kind(&self) -> BundleRef<'_> {
        BundleRef::Commit(self)
    }
}

impl Decoded for ActionBundle {
    fn kind(&self) -> BundleRef<'_> {
        BundleRef::Actions(self)
    }
}

impl Decoded for Bundle {
    fn kind(&self) -> BundleRef<'_> {
        match self {
            Self::Commit(c) => BundleRef::Commit(c),
            Self::Actions(a) => BundleRef::Actions(a),
        }
    }
}

impl<'a> BundleRef<'a> {
    /// The commit this is, if it is one.
    #[must_use]
    pub fn as_commit(self) -> Option<&'a CommitBundle> {
        match self {
            Self::Commit(c) => Some(c),
            Self::Actions(_) => None,
        }
    }

    /// The data actions this is, if it is that.
    #[must_use]
    pub fn as_actions(self) -> Option<&'a ActionBundle> {
        match self {
            Self::Actions(a) => Some(a),
            Self::Commit(_) => None,
        }
    }

    /// Every coz in bundle order.
    #[must_use]
    pub fn cozies(self) -> Vec<&'a StoredCoz> {
        match self {
            Self::Commit(c) => c.cozies().collect(),
            Self::Actions(a) => a.actions.iter().collect(),
        }
    }

    /// The key `coz` introduces; none for data actions.
    fn introduced_key(self, coz: &StoredCoz) -> Option<&'a Key> {
        match self {
            Self::Commit(c) => c.introduced_key(coz),
            Self::Actions(_) => None,
        }
    }
}

impl ActionBundle {
    /// The bundle of `actions`.
    ///
    /// # Errors
    ///
    /// [`WireError::EmptyBundle`] for none; [`WireError::Misplaced`] for a
    /// transaction coz among them.
    pub fn new(actions: Vec<StoredCoz>) -> Result<Self, BundleWireError> {
        if actions.is_empty() {
            return Err(BundleWireError {
                coz: None,
                error: WireError::EmptyBundle,
            });
        }
        if let Some(i) = actions.iter().position(StoredCoz::is_transaction) {
            return Err(BundleWireError {
                coz: Some(i),
                error: WireError::Misplaced,
            });
        }
        Ok(Self { actions })
    }

    /// The actions.
    #[must_use]
    pub fn actions(&self) -> &[StoredCoz] {
        &self.actions
    }

    /// Every action's signer, once each, each labelled with the hash
    /// algorithm of its coz: what a revoke could bear on, read from the
    /// bundle's own bytes before any signature is checked.
    #[must_use]
    pub fn named_keys(&self) -> Vec<TaggedDigest> {
        let mut keys: Vec<TaggedDigest> = Vec::new();
        for coz in &self.actions {
            if let Ok(tagged) =
                TaggedDigest::new(coz.hash_alg(), coz.header.tmb.as_bytes().to_vec())
                && !keys.contains(&tagged)
            {
                keys.push(tagged);
            }
        }
        keys
    }

    /// The bundle's one stored wire form: each action canonical
    /// ([`StoredCoz::to_wire`]).
    #[must_use]
    pub fn to_wire(&self) -> WireBundle {
        WireBundle::actions(self.actions.iter().map(StoredCoz::to_wire).collect())
    }
}

/// The closing signer of the transactions of a commit, once they are one
/// (SPEC 4.1, 4.3, 4.6.2): at least one, each of transaction cozies only, the
/// stateless coz rules, then the shape. The one place [`CommitBundle::new`]
/// and the wire decode ask, so a shape refusal comes before any refusal of
/// the keys beside it.
fn commit_signer_of(txs: &[Vec<StoredCoz>]) -> Result<coz::Thumbprint, BundleWireError> {
    if txs.is_empty() {
        return Err(BundleWireError {
            coz: None,
            error: WireError::EmptyBundle,
        });
    }
    let mut i = 0;
    for tx in txs {
        if tx.is_empty() {
            return Err(BundleWireError {
                coz: Some(i),
                error: WireError::EmptyTransaction,
            });
        }
        if let Some(j) = tx.iter().position(|c| !c.is_transaction()) {
            return Err(BundleWireError {
                coz: Some(i + j),
                error: WireError::Misplaced,
            });
        }
        i += tx.len();
    }
    let shape = |error| BundleWireError {
        coz: None,
        error: WireError::Shape(error),
    };
    arrow_rules(txs).map_err(shape)?;
    let shapes: Vec<Vec<ShapeCoz<'_>>> = txs
        .iter()
        .map(|tx| tx.iter().map(ShapeCoz::of_stored).collect())
        .collect();
    check_shape(&shapes).map_err(shape)?;
    // `check_shape` holds a closing transaction of exactly one coz, so
    // this is the commit's own `commit/create`.
    let signer = txs
        .last()
        .and_then(|tx| tx.last())
        .map(|c| c.header().tmb.clone())
        .ok_or_else(|| shape(ShapeError::MissingCommit))?;
    Ok(signer)
}

/// A commit carries exactly the keys its transactions introduce, one entry
/// each (SPEC 4.6.2): the one rule, over the thumbprints of the entries.
fn refuse_unnamed_keys(
    txs: &[Vec<StoredCoz>],
    entries: impl Iterator<Item = String>,
) -> Result<(), BundleWireError> {
    let named: std::collections::HashSet<&str> = txs
        .iter()
        .flatten()
        .filter_map(StoredCoz::introduces)
        .collect();
    let mut seen = std::collections::HashSet::new();
    for tmb in entries {
        let refuse = |error| BundleWireError { coz: None, error };
        if !named.contains(tmb.as_str()) {
            return Err(refuse(WireError::StrayKey { tmb }));
        }
        if !seen.insert(tmb.clone()) {
            return Err(refuse(WireError::DuplicateKeyEntry { tmb }));
        }
    }
    Ok(())
}

/// A commit's key is the entry's `alg`, `pub` and `tmb` and nothing else:
/// `tag` and `now` are unsigned labels (a tag is the keystore's data, not
/// the bundle's), and the protocol sets a key's first-seen time from the
/// signed `now` of the coz that introduces it.
fn bare_keys(keys: Vec<Key>) -> Result<Vec<Key>, BundleWireError> {
    keys.into_iter()
        .map(|key| {
            Key::new(
                key.alg().to_owned(),
                key.tmb().clone(),
                key.pub_key().to_vec(),
            )
            .map_err(|e| BundleWireError {
                coz: None,
                error: WireError::Key(e),
            })
        })
        .collect()
}

impl CommitBundle {
    /// The commit of `txs`, whose key-introducing cozies name keys of `keys`.
    ///
    /// # Errors
    ///
    /// [`WireError::EmptyBundle`] for no transaction;
    /// [`WireError::EmptyTransaction`] for a transaction of no coz;
    /// [`WireError::Misplaced`] for a data action in `txs`;
    /// [`WireError::Shape`] for transactions that are no commit (SPEC 4.1,
    /// 4.3, 4.6.2), with the same `Error` the replay of the bundle named
    /// before the shape was typed.
    pub fn new(txs: Vec<Vec<StoredCoz>>, keys: Vec<Key>) -> Result<Self, BundleWireError> {
        let signer = commit_signer_of(&txs)?;
        refuse_unnamed_keys(&txs, keys.iter().map(|k| k.tmb().to_b64()))?;
        Ok(Self {
            txs,
            keys: bare_keys(keys)?,
            signer,
        })
    }

    /// The commit of `txs` with the key `entries` of a wire bundle. The
    /// entries are asked of before any is read as a key, so an entry no coz
    /// introduces is refused as that, not as the malformed key it may also
    /// be.
    ///
    /// # Errors
    ///
    /// As [`new`](Self::new), and the refusal of an entry that is no key.
    fn from_entries(
        txs: Vec<Vec<StoredCoz>>,
        entries: &[KeyEntry],
    ) -> Result<Self, BundleWireError> {
        let signer = commit_signer_of(&txs)?;
        refuse_unnamed_keys(&txs, entries.iter().map(|e| e.tmb.clone()))?;
        let keys = entries
            .iter()
            .map(KeyEntry::to_key)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| BundleWireError { coz: None, error })?;
        Ok(Self {
            txs,
            keys: bare_keys(keys)?,
            signer,
        })
    }

    /// The commit id the bundle's transactions name in `alg`: its
    /// Transaction Root, `TR = MR(TX0?, ..., TXc)` with the commit
    /// transaction last (SPEC 3.7.5). A function of the bundle's own
    /// bytes, with no chain state: it names the commit whether or not the
    /// holder can replay it. `None` when the digest cannot be computed in
    /// `alg`.
    #[must_use]
    pub fn commit_id(&self, alg: HashAlg) -> Option<crate::state::TaggedDigest> {
        let algs = [alg];
        let tx_id = |tx: &[StoredCoz]| {
            let czds: Vec<crate::state::TaggedCzd<'_>> = tx
                .iter()
                .map(|c| crate::state::TaggedCzd::new(c.czd(), c.hash_alg()))
                .collect();
            crate::transaction_root::compute_tx(&czds, &algs)
        };
        let (commit_tx, mutations) = self.txs.split_last()?;
        let mutations: Vec<_> = mutations
            .iter()
            .map(|tx| tx_id(tx))
            .collect::<Option<Vec<_>>>()?;
        let refs: Vec<&crate::multihash::MultihashDigest> = mutations.iter().collect();
        let tcr = crate::transaction_root::TransactionCommitRoot(tx_id(commit_tx)?);
        crate::transaction_root::compute_tr(&refs, &tcr, &algs)?
            .0
            .tagged(alg)
            .ok()
    }

    /// The commit's one stored wire form: each coz canonical
    /// ([`StoredCoz::to_wire`]), grouped as signed, and the keys its
    /// transactions introduce as `alg`, `pub` and `tmb` alone. What a
    /// storage engine keeps and serves, whatever unsigned material the
    /// commit travelled with.
    #[must_use]
    pub fn to_wire(&self) -> WireBundle {
        WireBundle {
            actions: Vec::new(),
            txs: self
                .txs
                .iter()
                .map(|tx| tx.iter().map(StoredCoz::to_wire).collect())
                .collect(),
            keys: self
                .keys
                .iter()
                .map(|k| KeyEntry {
                    tag: None,
                    now: None,
                    ..KeyEntry::of(k)
                })
                .collect(),
        }
    }

    /// The transactions, each its cozies in signed order.
    #[must_use]
    pub fn txs(&self) -> &[Vec<StoredCoz>] {
        &self.txs
    }

    /// Every coz of the commit in signed order: each transaction's cozies.
    pub fn cozies(&self) -> impl DoubleEndedIterator<Item = &StoredCoz> {
        self.txs.iter().flatten()
    }

    /// The signer of the commit: the closing `commit/create`'s, which the
    /// shape rules guarantee the bundle has.
    #[must_use]
    pub fn commit_signer(&self) -> &coz::Thumbprint {
        &self.signer
    }

    /// Every key the bundle names, once each, in order of first mention:
    /// each coz's signer (`tmb`) and, for a key-introducing coz, the key it
    /// introduces (`id`), each labelled with its own hash algorithm: the
    /// signer's from its coz, the introduced key's from the bundle's key
    /// entry. A key-introducing coz whose key the bundle does not carry
    /// names no key. Read from the bundle's own bytes before any signature
    /// is checked, so it says what a revoke could bear on, never who
    /// authenticated.
    #[must_use]
    pub fn named_keys(&self) -> Vec<TaggedDigest> {
        let mut keys: Vec<TaggedDigest> = Vec::new();
        let mut name = |tmb: &[u8], alg: HashAlg| {
            if let Ok(tagged) = TaggedDigest::new(alg, tmb.to_vec())
                && !keys.contains(&tagged)
            {
                keys.push(tagged);
            }
        };
        for coz in self.cozies() {
            name(coz.header.tmb.as_bytes(), coz.hash_alg());
            let introduced = coz
                .introduces()
                .and_then(|id| Base64UrlUnpadded::decode_vec(id).ok())
                .and_then(|id| {
                    self.keys
                        .iter()
                        .find(|k| k.tmb().as_bytes() == id.as_slice())
                });
            if let Some(key) = introduced {
                name(key.tmb().as_bytes(), key.hash_alg());
            }
        }
        keys
    }

    /// What a genesis commit discloses (SPEC 5.1): who opens it and the
    /// keys its `key/create` cozies introduce before the first
    /// `principal/create`. `None` when the bundle has no `principal/create`,
    /// so it is no genesis commit.
    ///
    /// Reading it authenticates nothing: the commit id, checked after
    /// replay, is what binds it to a principal.
    #[must_use]
    pub fn genesis(&self) -> Option<GenesisFacts<'_>> {
        let all: Vec<&StoredCoz> = self.cozies().collect();
        let at = all
            .iter()
            .position(|c| typ::has_suffix(&c.header.typ, typ::PRINCIPAL_CREATE))?;
        Some(GenesisFacts {
            opener: &all.first()?.header.tmb,
            keys: all[..at]
                .iter()
                .filter(|c| typ::has_suffix(&c.header.typ, typ::KEY_CREATE))
                .map(|c| self.introduced_key(c).ok_or(WireError::MissingKey))
                .collect(),
        })
    }

    /// The keys of the bundle a key-introducing coz names: exactly those
    /// whose thumbprint some coz of `txs` names by `id`.
    pub fn introduced_keys(&self) -> impl Iterator<Item = &Key> {
        self.cozies().filter_map(|c| self.introduced_key(c))
    }

    /// The key `coz` introduces: the entry of `keys` its `id` names.
    #[must_use]
    pub fn introduced_key(&self, coz: &StoredCoz) -> Option<&Key> {
        let id = coz.introduces()?;
        self.keys.iter().find(|k| k.tmb().to_b64() == id)
    }

    /// The signers of the commit's cozies, each once, in order of first
    /// signing.
    #[must_use]
    pub fn signers(&self) -> Vec<&coz::Thumbprint> {
        let mut out: Vec<&coz::Thumbprint> = Vec::new();
        for c in self.cozies() {
            if !out.contains(&&c.header.tmb) {
                out.push(&c.header.tmb);
            }
        }
        out
    }
}

/// What a genesis commit discloses of its principal, read from the commit
/// alone ([`CommitBundle::genesis`]).
#[derive(Debug)]
pub struct GenesisFacts<'a> {
    /// The signer of the commit's first coz: the genesis key's own
    /// `key/create` opens a genesis commit (SPEC 5.1 steps 1-2).
    pub opener: &'a coz::Thumbprint,
    /// The keys its `key/create` cozies introduce before the first
    /// `principal/create`, in wire order, the genesis key first. A consumer
    /// maps the error as its own refusal: [`WireError::MissingKey`] when
    /// one of those cozies names a key the bundle does not carry.
    pub keys: Result<Vec<&'a Key>, WireError>,
}

/// A commit's wire bundle together with its proven decode: held only as a
/// commit (no `actions` member, no empty bundle, every coz well formed), so
/// a holder of one reads the commit's cozies without a fallible decode and
/// cannot be handed a rider. Serializes as the wire bundle; deserializing
/// refuses what is not a commit.
#[derive(Debug, Clone)]
pub struct CommitWire {
    wire: WireBundle,
    decoded: CommitBundle,
}

impl CommitWire {
    /// The wire bundle of a finalized commit, with its decode.
    ///
    /// # Errors
    ///
    /// [`BundleWireError`] if the commit's own cozies do not decode (never
    /// for a commit the core finalized).
    pub fn of_commit(commit: &crate::commit::Commit) -> Result<Self, BundleWireError> {
        Self::try_from(WireBundle::of_commit(commit))
    }

    /// The wire bundle.
    #[must_use]
    pub fn wire(&self) -> &WireBundle {
        &self.wire
    }

    /// The wire bundle, by value.
    #[must_use]
    pub fn into_wire(self) -> WireBundle {
        self.wire
    }

    /// The decoded commit.
    #[must_use]
    pub fn decoded(&self) -> &CommitBundle {
        &self.decoded
    }
}

impl TryFrom<WireBundle> for CommitWire {
    type Error = BundleWireError;

    /// # Errors
    ///
    /// As [`WireBundle::decode_commit`].
    fn try_from(wire: WireBundle) -> Result<Self, Self::Error> {
        let decoded = wire.decode_commit()?;
        Ok(Self { wire, decoded })
    }
}

impl PartialEq for CommitWire {
    fn eq(&self, other: &Self) -> bool {
        self.wire == other.wire
    }
}

impl Eq for CommitWire {}

impl serde::Serialize for CommitWire {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.wire.serialize(serializer)
    }
}

impl<'de> serde::Deserialize<'de> for CommitWire {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = WireBundle::deserialize(deserializer)?;
        Self::try_from(wire).map_err(serde::de::Error::custom)
    }
}

/// The signer of the commit whose cozies, in signed order, are `cozies`
/// (each a `typ` and its signer): the last `commit/create`'s, and `None`
/// when there is none. The one rule, whether the cozies are a bundle's or
/// a stored commit's.
pub fn commit_signer<'a, T>(
    mut cozies: impl DoubleEndedIterator<Item = (&'a str, T)>,
) -> Option<T> {
    cozies
        .rfind(|(coz_typ, _)| typ::has_suffix(coz_typ, typ::COMMIT_CREATE))
        .map(|(_, signer)| signer)
}

/// The signers of `bundle`'s cozies, each once, in order of first
/// signing, when every coz authenticates.
///
/// A coz authenticates when [`verify_signed`] accepts it under a key
/// `state` has ever held ([`PrincipalState::key_ever_held`]), a key an
/// embedded principal has held
/// ([`PrincipalState::embedded_key_ever_held`]), a key of `also`, or a key
/// an earlier coz of the bundle introduces ([`Bundle::introduced_key`]).
///
/// This is a necessary condition of [`stage_bundle`], never its verdict:
/// it asks no question of timing, authorization or order, so a bundle it
/// accepts may still be refused. A caller uses it to refuse an
/// unauthenticated bundle before any replay.
///
/// # Errors
///
/// [`ReplayError`] naming the first coz (its index in [`Bundle::cozies`])
/// that does not authenticate: `UnknownKey` when no key is found for its
/// `tmb`, else core's own refusal from [`verify_signed`] (`AlgMismatch`,
/// `InvalidSignature`, ...).
pub fn bundle_signers(
    state: &PrincipalState,
    bundle: &impl Decoded,
    also: &[Key],
) -> Result<Vec<coz::Thumbprint>, ReplayError> {
    let bundle = bundle.kind();
    let mut introduced: Vec<&Key> = Vec::new();
    let mut signers: Vec<coz::Thumbprint> = Vec::new();
    for (i, c) in bundle.cozies().into_iter().enumerate() {
        let at = |source| ReplayError {
            coz: Some(i),
            source,
        };
        let tmb = &c.header.tmb;
        let key = state
            .key_ever_held(tmb)
            .or_else(|| state.embedded_key_ever_held(tmb))
            .or_else(|| also.iter().find(|k| k.tmb() == tmb))
            .or_else(|| introduced.iter().copied().find(|k| k.tmb() == tmb))
            .ok_or_else(|| at(Error::UnknownKey))?;
        let _czd = verify_signed(&c.pay_json, &c.sig, key).map_err(at)?;
        if !signers.contains(tmb) {
            signers.push(tmb.clone());
        }
        introduced.extend(bundle.introduced_key(c));
    }
    Ok(signers)
}

/// Whether a signer of `bundle`'s cozies was authorized through an
/// embedded principal rather than by one of the principal's own keys: some
/// coz's `tmb` is no direct key (`is_direct`), is introduced by no earlier coz of
/// the bundle, yet an embedded principal `state` follows has held it
/// ([`PrincipalState::embedded_key_ever_held`]).
///
/// `is_direct` answers for the state the commit was judged against, its
/// pre-state: a key the principal adds directly in a later commit, or on
/// another branch, is no direct key there. Every holder asks through this
/// one function, each supplying the pre-state's keys from what it has, so
/// the fork rule reads such a commit alike everywhere; which member signed
/// is not read.
#[must_use]
pub fn via_embedded(
    state: &PrincipalState,
    bundle: &impl Decoded,
    is_direct: impl Fn(&coz::Thumbprint) -> bool,
) -> bool {
    let bundle = bundle.kind();
    let cozies: Vec<_> = bundle
        .cozies()
        .into_iter()
        .map(|c| (&c.header.tmb, bundle.introduced_key(c).map(Key::tmb)))
        .collect();
    via_embedded_in(state, &cozies, is_direct)
}

/// [`via_embedded`] for a commit the principal holds, read from its
/// verified cozies rather than from a bundle: what a holder with no bundle
/// (a resumed record) asks.
#[must_use]
pub(crate) fn commit_via_embedded(
    state: &PrincipalState,
    commit: &crate::commit::Commit,
    is_direct: impl Fn(&coz::Thumbprint) -> bool,
) -> bool {
    let cozies: Vec<_> = commit
        .iter_all_cozies()
        .map(|c| (c.signer(), c.new_key().map(Key::tmb)))
        .collect();
    via_embedded_in(state, &cozies, is_direct)
}

/// The one rule of [`via_embedded`] over each coz's signer and the key it
/// introduces, in signed order.
fn via_embedded_in(
    state: &PrincipalState,
    cozies: &[(&coz::Thumbprint, Option<&coz::Thumbprint>)],
    is_direct: impl Fn(&coz::Thumbprint) -> bool,
) -> bool {
    cozies.iter().enumerate().any(|(i, (tmb, _))| {
        // A key an earlier coz introduces is the bundle's own by the time it
        // signs; one introduced only after it signs was authorized through
        // the embedded principal, so it counts.
        !is_direct(tmb)
            && !cozies[..i].iter().any(|(_, k)| *k == Some(*tmb))
            && state.embedded_key_ever_held(tmb).is_some()
    })
}

/// What one replayed bundle was: the digests of its cozies in bundle
/// order, the TR of the commit it formed (none for an action-only bundle),
/// and the PR the principal held after it. Two bundles with equal
/// identities carry the same signed content and lead to the same state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleId {
    /// Every coz digest of the bundle, in bundle order.
    pub czds: Vec<Czd>,
    /// The TR of the commit the bundle formed, if it formed one.
    pub tr: Option<TransactionRoot>,
    /// The principal's PR after the bundle.
    pub pr: PrincipalRoot,
}

/// A bundle the core refused, and where.
#[derive(Debug, thiserror::Error)]
#[error("coz {coz:?}: {source}")]
pub struct ReplayError {
    /// The index in bundle order ([`Bundle::cozies`]) of the coz refused;
    /// `None` when the refusal is the bundle's own (empty, or the commit
    /// fails to finalize) or a whole transaction's (its cozies do not
    /// share one `typ`).
    pub coz: Option<usize>,
    /// The core's refusal.
    #[source]
    pub source: Error,
}

/// A stored bundle verified onto a principal, with nothing written to its
/// commit log: phase one of [`replay_bundle`], for a caller that must make
/// the bundle durable elsewhere before the log (the storage engine records
/// it in the blob store first, its source of truth).
#[must_use = "a staged bundle that forms a commit writes nothing until .commit() is awaited"]
pub enum StagedBundle<'a, S: eml::Storage> {
    /// A bundle with no transaction: its actions are verified and held by
    /// [`StagedBundle::commit`], in memory, and there is nothing to write.
    Actions {
        /// The principal that will hold the actions.
        principal: &'a mut Principal<S>,
        /// The verified actions, not yet held.
        prepared: Vec<crate::action::Action>,
        /// The identity the bundle has.
        id: BundleId,
    },
    /// A bundle that forms a commit, staged: every coz is verified.
    Commit {
        /// The staged commit (boxed: it carries the principal's whole
        /// staged state).
        staged: Box<crate::commit::StagedCommit<'a, S>>,
        /// Every coz digest of the bundle, in bundle order.
        czds: Vec<Czd>,
    },
}

impl<S: eml::Storage> StagedBundle<'_, S> {
    /// The identity the bundle will have once committed.
    ///
    /// # Errors
    ///
    /// `MissingCommit` if a staged commit holds no commit (never, by
    /// construction).
    pub fn id(&self) -> Result<BundleId, ReplayError> {
        match self {
            Self::Actions { id, .. } => Ok(id.clone()),
            Self::Commit { staged, czds } => {
                let state = staged.state();
                let commit = state.commits().last().ok_or(ReplayError {
                    coz: None,
                    source: Error::MissingCommit,
                })?;
                Ok(BundleId {
                    czds: czds.clone(),
                    tr: Some(commit.tr().clone()),
                    pr: state.pr().clone(),
                })
            },
        }
    }

    /// Phase two: write the commit's log append (if the bundle forms one)
    /// and adopt the staged state.
    ///
    /// # Errors
    ///
    /// [`ReplayError`] with [`Error::Storage`] if the log write fails; the
    /// principal is then as it was before the commit.
    pub async fn commit(self) -> Result<BundleId, ReplayError> {
        let id = self.id()?;
        if let Self::Actions {
            principal,
            prepared,
            ..
        } = self
        {
            principal
                .hold_actions(prepared)
                .await
                .map_err(|source| ReplayError { coz: None, source })?;
            return Ok(id);
        }
        if let Self::Commit { staged, .. } = self {
            staged
                .commit()
                .await
                .map_err(|source| ReplayError { coz: None, source })?;
        }
        Ok(id)
    }
}

/// Verify one new submission onto `principal` through the verifying commit
/// scope, by the order rule in the [module docs](self), and stage it: the
/// commit's log append is computed and nothing is written. Every coz is
/// verified before [`StagedBundle::commit`] writes, so a refused bundle
/// leaves no log leaf. Its actions are admitted only if their signers
/// authorize them (SPEC 6.5).
///
/// Nothing is held on `principal` until [`StagedBundle::commit`]: a
/// refused or dropped stage leaves it as it was, whichever refusal comes
/// between the stage and the commit.
///
/// # Errors
///
/// [`ReplayError`] with [`Error::EmptyCommit`] for an empty bundle,
/// [`Error::MixedTransactionTyp`] for a transaction whose cozies do not
/// share one `typ`, or the core's refusal of a coz or of the commit.
pub async fn stage_bundle<'a, S: eml::Storage>(
    principal: &'a mut Principal<S>,
    bundle: &impl Decoded,
) -> Result<StagedBundle<'a, S>, ReplayError> {
    stage(principal, bundle.kind(), Arrival::Submitted).await
}

async fn stage<'a, S: eml::Storage>(
    principal: &'a mut Principal<S>,
    bundle: BundleRef<'_>,
    arrival: Arrival,
) -> Result<StagedBundle<'a, S>, ReplayError> {
    let at = |i: usize| {
        move |source| ReplayError {
            coz: Some(i),
            source,
        }
    };
    let whole = |source| ReplayError { coz: None, source };
    let czds: Vec<Czd> = bundle.cozies().into_iter().map(|c| c.czd.clone()).collect();
    let commit = match bundle {
        BundleRef::Actions(only) => {
            let mut prepared = Vec::with_capacity(only.actions.len());
            for (i, c) in only.actions.iter().enumerate() {
                let action = principal
                    .prepare_action(&c.pay_json, &c.sig, c.czd.clone(), arrival)
                    .map_err(at(i))?;
                prepared.extend(action);
            }
            let id = BundleId {
                czds,
                tr: None,
                pr: principal.pr().clone(),
            };
            return Ok(StagedBundle::Actions {
                principal,
                prepared,
                id,
            });
        },
        BundleRef::Commit(commit) => commit,
    };

    let mut scope = principal.begin_commit();
    if arrival == Arrival::Held {
        scope = scope.held();
    }
    let mut i = 0;
    for tx in &commit.txs {
        // Every coz of a transaction is verified against the state the
        // transaction meets, then the transaction is applied as one TR
        // leaf; `apply_tx` refuses a mix of `typ`s before applying any.
        let verified = tx
            .iter()
            .enumerate()
            .map(|(j, c)| {
                scope
                    .verify(
                        &c.pay_json,
                        &c.sig,
                        c.czd.clone(),
                        commit.introduced_key(c).cloned(),
                    )
                    .map_err(at(i + j))
            })
            .collect::<Result<Vec<_>, _>>()?;
        scope.apply_tx(verified).map_err(|source| ReplayError {
            // A refusal of the whole transaction names no single coz.
            coz: (tx.len() == 1).then_some(i),
            source,
        })?;
        i += tx.len();
    }
    let staged = scope.stage().await.map_err(whole)?;
    Ok(StagedBundle::Commit {
        staged: Box::new(staged),
        czds,
    })
}

/// Replay one new submission onto `principal`: [`stage_bundle`], then
/// [`StagedBundle::commit`]. Held history, already admitted elsewhere,
/// replays through [`replay_held`].
///
/// # Errors
///
/// As [`stage_bundle`] and [`StagedBundle::commit`].
pub async fn replay_bundle<S: eml::Storage>(
    principal: &mut Principal<S>,
    bundle: &impl Decoded,
) -> Result<BundleId, ReplayError> {
    stage_bundle(principal, bundle).await?.commit().await
}

/// [`replay_bundle`] for history already admitted somewhere (a store, a
/// peer, an export), not a new submission: every action is held once its
/// signature verifies under a key the principal has held, and whether it
/// counts is left to DT's read of the key timeline (SPEC 6.2: "actions
/// signed after it has been removed are ignored"), so replaying a history
/// gives the DT the principal that lived it had. An action by a key this
/// principal never held stays a refusal. A bundle that forms a commit
/// replays as [`replay_bundle`] does.
///
/// # Errors
///
/// As [`replay_bundle`], but no action is refused for its signer's inactivity.
pub async fn replay_held<S: eml::Storage>(
    principal: &mut Principal<S>,
    bundle: &impl Decoded,
) -> Result<BundleId, ReplayError> {
    stage(principal, bundle.kind(), Arrival::Held)
        .await?
        .commit()
        .await
}
