//! Replay of stored commit bundles.
//!
//! A bundle is what one push carries, in the JSON wire form of SPEC 4.6.2:
//! `txs`, the commit's transactions, each an ordered array of cozies with
//! the commit transaction last; `keys`, the public keys the cozies of `txs`
//! introduce; and `actions`, data actions (SPEC 4.8.1, not transactions)
//! recorded before the transactions are applied. A bundle arrives one of two
//! ways, as a new submission ([`stage_bundle`], [`replay_bundle`]: the
//! storage engine's ingest) or as history already admitted somewhere
//! ([`replay_held`]: rebuild, load, a client following a peer), and both
//! apply it by the same rule below, so a bundle means one thing on every
//! path.
//!
//! The order rule: the bundle's actions are held first, then every
//! transaction is applied through [`CommitScope::apply_tx`] inside one
//! commit scope and the commit is finalized. Each transaction's cozies are
//! verified against the state the transaction meets and applied one by
//! one, so the transaction is one leaf of TR, `TX = MR(czd0, czd1?, ...)`
//! (SPEC 3.7.5), and all its cozies share one `typ` (4.1). Actions to be
//! recorded after a commit travel in a following action-only bundle. A
//! bundle with no transaction forms no commit: its actions are held in
//! DT (SPEC 4.8.1: actions "are not chained, and are recorded in DT",
//! "Ordered by `now`"; 3.7 step 2), whatever order they travelled in, so a
//! later `ds/create` includes them (4.8.2). Whether a held action counts
//! is read from the key timeline when DT is read, so an action means the
//! same in a bundle that forms a commit and in one that does not.
//!
//! [`CommitScope::apply_tx`]: crate::commit::CommitScope::apply_tx

use coz::Czd;
use coz::base64ct::{Base64UrlUnpadded, Encoding};
use serde_json::Value;

use crate::error::Error;
use crate::key::Key;
use crate::parsed_coz::{CozHeader, compute_czd, parse_pay, typ, verify_signed};
use crate::principal::{Arrival, Principal, PrincipalState};
use crate::state::{HashAlg, PrincipalRoot, TaggedDigest, hash_alg_from_str};
use crate::transaction_root::TransactionRoot;

/// Why a wire blob or bundle is not a stored one.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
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
    /// A key-introducing coz names a key the bundle does not carry in
    /// `keys` (SPEC 4.6.2).
    #[error("a key-introducing coz names a key the bundle does not carry")]
    MissingKey,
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

/// One coz of a stored bundle, decoded: the pay bytes exactly as received
/// (the bytes the signature covers, member order included), the signature
/// and its digest.
#[derive(Debug, Clone)]
pub struct StoredCoz {
    pay: Value,
    pay_json: Vec<u8>,
    sig: Vec<u8>,
    alg: String,
    hash_alg: HashAlg,
    czd: Czd,
    header: CozHeader,
}

impl StoredCoz {
    /// A coz from its `pay` bytes, exactly as received, and signature
    /// bytes. The bytes are neither re-ordered nor re-serialized: the
    /// signature and the `czd` cover them as written (Coz, SPEC 20.2).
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
        // Every algorithm in the table has a coz digest; a `None` here is a
        // table row coz cannot compute, named rather than defaulted.
        let czd = compute_czd(pay_json, &sig, &alg)
            .ok_or_else(|| WireError::Protocol(Error::UnsupportedAlgorithm(alg.clone())))?;
        Ok(Self {
            pay,
            pay_json: pay_json.to_vec(),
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
    /// A [`WireError`] naming what is malformed; [`WireError::Protocol`]:
    /// [`Error::CzdMismatch`] for a stated `czd` that is not the coz's.
    pub fn from_wire(blob: &[u8]) -> Result<Self, WireError> {
        #[derive(serde::Deserialize)]
        struct Members<'a> {
            #[serde(borrow)]
            pay: Option<&'a serde_json::value::RawValue>,
            sig: Option<Value>,
            czd: Option<Value>,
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
            return Err(WireError::Protocol(Error::CzdMismatch));
        }
        Ok(coz)
    }

    /// The pay, parsed for reading its members.
    #[must_use]
    pub fn pay(&self) -> &Value {
        &self.pay
    }

    /// The pay bytes as received, which the signature covers.
    #[must_use]
    pub fn pay_json(&self) -> &[u8] {
        &self.pay_json
    }

    /// The signature bytes.
    #[must_use]
    pub fn sig(&self) -> &[u8] {
        &self.sig
    }

    /// The pay's `alg`.
    #[must_use]
    pub fn alg(&self) -> &str {
        &self.alg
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

/// The bytes a signing pay is hashed and signed in: `pay` put in canonical
/// form (see [`canonicalize`], which it leaves in place for the caller) and
/// serialized compactly. Every signer builds its pay as a JSON object and
/// signs these bytes, so what a verifier re-derives is what was signed.
///
/// # Errors
///
/// - [`Error::MalformedPayload`]: `pay` is not a JSON object
pub fn canonical_pay(pay: &mut Value) -> Result<Vec<u8>, Error> {
    if !pay.is_object() {
        return Err(Error::MalformedPayload);
    }
    canonicalize(pay);
    serde_json::to_vec(pay).map_err(|_| Error::MalformedPayload)
}

/// A bundle in its SPEC 4.6.2 wire form, the cozies still raw JSON bytes:
/// what a push sends, a patch entry serves and the storage engine keeps.
///
/// Serializes as `{"txs": [[coz, ...], ...], "keys": [...], "actions":
/// [coz, ...]}`, each coz the object SPEC 4.6.2 names (`{"pay": {...},
/// "sig": "..."[, "czd": "..."]}`) written as the bytes held, `keys` and
/// `actions` omitted when empty. A coz of any other JSON type is refused on
/// decode: there is one wire form of a coz.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WireBundle {
    /// Data actions recorded before the transactions.
    pub actions: Vec<Vec<u8>>,
    /// The commit's transactions, each its cozies in signed order, the
    /// commit transaction last.
    pub txs: Vec<Vec<Vec<u8>>>,
    /// The public keys the cozies of `txs` introduce.
    pub keys: Vec<KeyEntry>,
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
        let actions = self
            .actions
            .iter()
            .map(&mut coz)
            .collect::<Result<_, _>>()?;
        let txs = self
            .txs
            .iter()
            .map(|tx| tx.iter().map(&mut coz).collect())
            .collect::<Result<_, _>>()?;
        let keys = self
            .keys
            .iter()
            .map(KeyEntry::to_key)
            .collect::<Result<_, _>>()
            .map_err(|error| BundleWireError { coz: None, error })?;
        Bundle::new(actions, txs, keys)
    }
}

/// What the shape rules of a commit read of one coz.
pub(crate) struct ShapeCoz<'a> {
    typ: Option<&'a str>,
    arrow: bool,
}

/// The shape rules over transactions of cozies, the one owner of them
/// (SPEC 4.1, 4.3, 4.6.2) for a wire bundle ([`commit_shape`]) and for a
/// commit being built or staged alike. In the order they are checked: one
/// `typ` per transaction; no `arrow` coz before the last transaction, which
/// is one `arrow` coz alone; at least one mutation transaction before it.
pub(crate) fn check_shape(txs: &[Vec<ShapeCoz<'_>>]) -> Result<(), Error> {
    txs.iter().try_for_each(|tx| one_typ(tx))?;
    let (closing, mutations) = txs.split_last().ok_or(Error::EmptyCommit)?;
    if mutations.iter().flatten().any(|c| c.arrow) {
        return Err(Error::CommitNotLast);
    }
    match closing.as_slice() {
        [only] if only.arrow => {},
        _ if closing.iter().any(|c| c.arrow) => return Err(Error::CommitNotLast),
        _ => return Err(Error::MissingCommit),
    }
    if mutations.is_empty() {
        return Err(Error::EmptyCommit);
    }
    Ok(())
}

/// The cozies of one transaction all carry one `typ` (SPEC 4.1).
pub(crate) fn one_typ(tx: &[ShapeCoz<'_>]) -> Result<(), Error> {
    match tx.split_first() {
        Some((first, rest)) if rest.iter().any(|c| c.typ != first.typ) => {
            Err(Error::MixedTransactionTyp)
        },
        _ => Ok(()),
    }
}

impl<'a> ShapeCoz<'a> {
    pub(crate) fn of_verified(vt: &'a crate::parsed_coz::VerifiedCoz) -> Self {
        Self {
            typ: vt.raw().pay().get("typ").and_then(Value::as_str),
            arrow: vt.arrow().is_some(),
        }
    }
}

/// [`check_shape`] over the transactions of a commit being built or staged.
pub(crate) fn check_transactions(txs: &[crate::transaction::Transaction]) -> Result<(), Error> {
    let shapes: Vec<Vec<ShapeCoz<'_>>> = txs
        .iter()
        .map(|tx| tx.0.iter().map(ShapeCoz::of_verified).collect())
        .collect();
    check_shape(&shapes)
}

/// The bundle is shaped like a commit (SPEC 4.1, 4.3, 4.6.2): at least one
/// mutation transaction; one `typ` per transaction; exactly one coz
/// carrying `arrow`, alone in the last transaction. It reads the raw
/// cozies only, so a verifier holding no chain can apply it.
///
/// # Errors
///
/// `EmptyCommit`, `MixedTransactionTyp`, `CommitNotLast` or `MissingCommit`,
/// by [`check_shape`]; for a coz that does not parse, the core's refusal
/// of it, or `MalformedPayload` when it is not a coz at all.
pub fn commit_shape(bundle: &WireBundle) -> Result<(), Error> {
    let parsed: Vec<Vec<StoredCoz>> = bundle
        .txs
        .iter()
        .map(|tx| {
            tx.iter()
                .map(|blob| {
                    StoredCoz::from_wire(blob).map_err(|e| match e {
                        WireError::Protocol(e) | WireError::Header(e) => e,
                        _ => Error::MalformedPayload,
                    })
                })
                .collect()
        })
        .collect::<Result<_, _>>()?;
    let shapes: Vec<Vec<ShapeCoz<'_>>> = parsed
        .iter()
        .map(|tx| {
            tx.iter()
                .map(|c| ShapeCoz {
                    typ: Some(c.header().typ.as_str()),
                    arrow: c.pay().get("arrow").is_some(),
                })
                .collect()
        })
        .collect();
    check_shape(&shapes)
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

/// A decoded bundle: actions, transactions and keys (see the
/// [module docs](self)).
#[derive(Debug, Clone)]
pub struct Bundle {
    actions: Vec<StoredCoz>,
    txs: Vec<Vec<StoredCoz>>,
    keys: Vec<Key>,
}

impl Bundle {
    /// A bundle of `actions` recorded before the transactions `txs`, whose
    /// key-introducing cozies name keys of `keys`.
    ///
    /// # Errors
    ///
    /// [`WireError::Misplaced`] for a data action in `txs` or a
    /// transaction in `actions`; [`WireError::EmptyTransaction`] for a
    /// transaction of no coz.
    pub fn new(
        actions: Vec<StoredCoz>,
        txs: Vec<Vec<StoredCoz>>,
        keys: Vec<Key>,
    ) -> Result<Self, BundleWireError> {
        let misplaced = |i| BundleWireError {
            coz: Some(i),
            error: WireError::Misplaced,
        };
        if let Some(i) = actions.iter().position(StoredCoz::is_transaction) {
            return Err(misplaced(i));
        }
        let mut i = actions.len();
        for tx in &txs {
            if tx.is_empty() {
                return Err(BundleWireError {
                    coz: Some(i),
                    error: WireError::EmptyTransaction,
                });
            }
            if let Some(j) = tx.iter().position(|c| !c.is_transaction()) {
                return Err(misplaced(i + j));
            }
            i += tx.len();
        }
        Ok(Self { actions, txs, keys })
    }

    /// The commit id the bundle's transactions name in `alg`: its
    /// Transaction Root, `TR = MR(TX0?, ..., TXc)` with the commit
    /// transaction last (SPEC 3.7.5). A function of the bundle's own
    /// bytes, with no chain state: it names the commit whether or not the
    /// holder can replay it. `None` for a bundle of no transaction.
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

    /// The actions recorded before the transactions.
    #[must_use]
    pub fn action_cozies(&self) -> &[StoredCoz] {
        &self.actions
    }

    /// The transactions, each its cozies in signed order.
    #[must_use]
    pub fn txs(&self) -> &[Vec<StoredCoz>] {
        &self.txs
    }

    /// Every coz in bundle order: the actions, then each transaction's.
    pub fn cozies(&self) -> impl DoubleEndedIterator<Item = &StoredCoz> {
        self.actions.iter().chain(self.txs.iter().flatten())
    }

    /// The signer of the commit the bundle forms: the closing
    /// `commit/create`'s ([`commit_signer`]); `None` for a bundle with no
    /// `commit/create`.
    #[must_use]
    pub fn commit_signer(&self) -> Option<&coz::Thumbprint> {
        commit_signer(
            self.cozies()
                .map(|c| (c.header.typ.as_str(), &c.header.tmb)),
        )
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

    /// The keys a genesis commit discloses, in wire order: each key a
    /// `key/create` before the first `principal/create` introduces (SPEC
    /// 5.1 steps 1-2, 5.3). `None` when the bundle has no
    /// `principal/create`, so it is no genesis commit; an empty list when
    /// no `key/create` precedes it.
    ///
    /// # Errors
    ///
    /// [`WireError::MissingKey`] when one of those `key/create` cozies names
    /// a key the bundle does not carry.
    pub fn genesis_keys(&self) -> Option<Result<Vec<&Key>, WireError>> {
        let all: Vec<&StoredCoz> = self.txs.iter().flatten().collect();
        let at = all
            .iter()
            .position(|c| typ::has_suffix(&c.header.typ, typ::PRINCIPAL_CREATE))?;
        Some(
            all[..at]
                .iter()
                .filter(|c| typ::has_suffix(&c.header.typ, typ::KEY_CREATE))
                .map(|c| self.introduced_key(c).ok_or(WireError::MissingKey))
                .collect(),
        )
    }

    /// The keys of the bundle a key-introducing coz names: exactly those
    /// whose thumbprint some coz of `txs` names by `id`.
    pub fn introduced_keys(&self) -> impl Iterator<Item = &Key> {
        self.txs
            .iter()
            .flatten()
            .filter_map(|c| self.introduced_key(c))
    }

    /// The key `coz` introduces: the entry of `keys` its `id` names.
    #[must_use]
    pub fn introduced_key(&self, coz: &StoredCoz) -> Option<&Key> {
        let id = coz.introduces()?;
        self.keys.iter().find(|k| k.tmb().to_b64() == id)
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
    bundle: &Bundle,
    also: &[Key],
) -> Result<Vec<coz::Thumbprint>, ReplayError> {
    let mut introduced: Vec<&Key> = Vec::new();
    let mut signers: Vec<coz::Thumbprint> = Vec::new();
    for (i, c) in bundle.cozies().enumerate() {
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
    bundle: &Bundle,
    is_direct: impl Fn(&coz::Thumbprint) -> bool,
) -> bool {
    bundle.cozies().enumerate().any(|(i, c)| {
        let tmb = &c.header.tmb;
        // A key an earlier coz introduces is the bundle's own by the time it
        // signs; one introduced only after it signs was authorized through
        // the embedded principal, so it counts.
        !is_direct(tmb)
            && !bundle
                .cozies()
                .take(i)
                .filter_map(|e| bundle.introduced_key(e))
                .any(|k| k.tmb() == tmb)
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
    bundle: &Bundle,
) -> Result<StagedBundle<'a, S>, ReplayError> {
    stage(principal, bundle, Arrival::Submitted).await
}

async fn stage<'a, S: eml::Storage>(
    principal: &'a mut Principal<S>,
    bundle: &Bundle,
    arrival: Arrival,
) -> Result<StagedBundle<'a, S>, ReplayError> {
    let at = |i: usize| {
        move |source| ReplayError {
            coz: Some(i),
            source,
        }
    };
    let whole = |source| ReplayError { coz: None, source };
    let czds: Vec<Czd> = bundle.cozies().map(|c| c.czd.clone()).collect();
    if czds.is_empty() {
        return Err(whole(Error::EmptyCommit));
    }

    if bundle.txs.is_empty() {
        let mut prepared = Vec::with_capacity(bundle.actions.len());
        for (i, c) in bundle.actions.iter().enumerate() {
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
    }

    let mut scope = principal.begin_commit();
    if arrival == Arrival::Held {
        scope = scope.held();
    }
    for (i, c) in bundle.actions.iter().enumerate() {
        scope
            .hold_action(&c.pay_json, &c.sig, c.czd.clone(), arrival)
            .map_err(at(i))?;
    }
    let mut i = bundle.actions.len();
    for tx in &bundle.txs {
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
                        bundle.introduced_key(c).cloned(),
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
    bundle: &Bundle,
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
    bundle: &Bundle,
) -> Result<BundleId, ReplayError> {
    stage(principal, bundle, Arrival::Held)
        .await?
        .commit()
        .await
}
