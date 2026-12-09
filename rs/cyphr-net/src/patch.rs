//! Fetching and verifying one `/patch` response.
//!
//! Everything here is pure computation over bytes the [`Connector`]
//! returned: the same body verifies identically whatever carried it.
//!
//! When an [`PeerKey`] is supplied, the response's signed statement
//! must verify against it, canonicalize via [`TipReport::parse`], and
//! attest to the principal actually requested -- see
//! [`verify_authenticated_envelope`]. A genuine, validly-signed report for
//! a *different* principal (an on-path party rewrote only the outbound
//! query) is refused before any entry reaches the caller.
//!
//! Binding the report to the entries is NOT decided here. A signature over
//! `pay` says nothing about the separate plaintext `entries` array, so no
//! comparison of the wire body against itself is sound; the caller
//! compares the report against the state its own verifying store produced
//! after applying the entries.

use std::fmt::Write as _;

use cyphr::PrincipalGenesis;
use cyphr::replay::{CommitWire, WireBundle};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::connector::{
    BindingError, BindingPolicy, ChannelBinding, ConnectError, Connector, Request,
};
use crate::report::{HeldReport, TipReport};
use crate::wire::{ForkPatch, PatchBody};

/// The response envelope wire version this client reads
/// (`docs/specs/http-envelope.md`).
pub(crate) const ENVELOPE_VERSION: u64 = 1;

/// The key of a peer's server principal a signed statement must verify against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerKey {
    /// The key's signature algorithm.
    pub alg: coz::Alg,
    /// The key's public key bytes.
    pub pub_key: Vec<u8>,
}

/// One `/patch` request.
#[derive(Debug, Clone, Copy)]
pub struct PatchRequest<'a> {
    /// The principal to sync.
    pub pg: &'a PrincipalGenesis,
    /// The resync anchor: the caller's current tip PR digest, absent when
    /// it holds nothing yet and wants a full resync from genesis.
    pub anchor: Option<&'a str>,
}

impl PatchRequest<'_> {
    /// The request target (`/patch?pg=...[&from=...]`) carried to the
    /// peer. Both values are percent-encoded so a value containing
    /// `&`/`=`/`#` cannot inject extra query parameters into the outbound
    /// request; the encoding must not depend on any other guard.
    #[must_use]
    pub fn target(&self) -> String {
        let pr = percent_encode_query_value(&self.pg.to_string());
        match self.anchor {
            Some(anchor) => format!("/patch?pg={pr}&from={}", percent_encode_query_value(anchor)),
            None => format!("/patch?pg={pr}"),
        }
    }
}

/// Why one patch entry cannot be applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryDefect {
    /// The entry carries no `txs` array, or an action bundle no `blobs`
    /// array.
    NoBlobsArray,
    /// A coz is not a JSON object, or the entry is not a bundle of the
    /// SPEC 4.6.2 shape.
    BadBlobEncoding,
    /// The entry decodes to no coz.
    EmptyBlobs,
    /// The entry carries data actions. A commit is `txs`, `txs_meta` and
    /// `keys` and has no `actions` member (SPEC 4.6.2); actions travel in
    /// the patch's own `actions`.
    Rider,
    /// The entry's transactions are no commit (SPEC 4.1, 4.3, 4.6.2).
    Shape(cyphr::replay::ShapeError),
    /// The entry states no `sequence`.
    NoSequence,
    /// The entry's `sequence` is not its position in the chain it was
    /// asked for.
    SequenceMismatch,
}

impl EntryDefect {
    /// The defect a commit entry that does not decode as a commit is.
    pub(crate) fn of_wire(e: &cyphr::replay::BundleWireError) -> Self {
        use cyphr::replay::WireError;
        match &e.error {
            WireError::Shape(shape) => Self::Shape(*shape),
            WireError::EmptyBundle => Self::EmptyBlobs,
            WireError::Rider => Self::Rider,
            WireError::NotJson
            | WireError::MissingPay
            | WireError::BadSig
            | WireError::Protocol(_)
            | WireError::Header(_)
            | WireError::KeyFields
            | WireError::Key(_)
            | WireError::Misplaced
            | WireError::EmptyTransaction
            | WireError::StrayKeys
            | WireError::MissingKey
            | WireError::CzdMismatch
            | WireError::CadMismatch
            | WireError::StrayKey { .. }
            | WireError::DuplicateKeyEntry { .. } => Self::BadBlobEncoding,
        }
    }
}

/// One decoded patch entry. A defective entry is reported, not dropped, so
/// the caller can count it as rejected without it blocking later entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchEntry {
    /// The entry's declared sequence, its chain position.
    pub sequence: u64,
    /// The decoded commit, or why it cannot be applied.
    pub bundle: Result<CommitWire, EntryDefect>,
}

/// One decoded action-only bundle (SPEC 4.8.1): data actions, not
/// chained, each authorized by the key active at its own `now` (SPEC 6.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionBundle {
    /// The decoded action blobs, or why they cannot be applied.
    pub blobs: Result<Vec<Vec<u8>>, EntryDefect>,
}

/// One step of replaying a patch.
pub(crate) enum Step<'a> {
    /// An action-only bundle.
    Actions(&'a ActionBundle),
    /// The commit at this absolute chain position.
    Commit(usize, &'a PatchEntry),
}

/// The order to replay `entries` (the commits from position `held`) and
/// `actions` in: every commit, then every action bundle. An action holds no
/// chain position; the core judges it by the key history the commits
/// build, at the action's own `now`, so it is recorded once they are all
/// in.
pub(crate) fn replay_order<'a>(
    held: usize,
    entries: &'a [PatchEntry],
    actions: &'a [ActionBundle],
) -> Vec<Step<'a>> {
    entries
        .iter()
        .enumerate()
        .map(|(offset, entry)| Step::Commit(held + offset, entry))
        .chain(actions.iter().map(Step::Actions))
        .collect()
}

/// A patch response that passed every carrier-independent check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPatch {
    /// The entries, in wire order, still to be applied by the caller: the
    /// chain the peer serves. While the peer is in Error (SPEC 15.5) it
    /// serves the common chain and then each branch; this is the
    /// common chain followed by the branch the peer marks canonical, so a
    /// consumer reads one chain exactly as it would an Active peer's, and
    /// [`fork`](Self::fork) holds every branch.
    pub entries: Vec<PatchEntry>,
    /// The fork point and each branch, present exactly when the peer
    /// reports Error.
    pub fork: Option<ForkPatch<PatchEntry>>,
    /// The action-only bundles, in wire order; empty from a peer that
    /// serves none.
    pub actions: Vec<ActionBundle>,
    /// The authenticated tip report; `Some` exactly when an
    /// [`PeerKey`] was supplied.
    pub report: Option<TipReport>,
    /// The authenticated held statement; `Some` exactly when an
    /// [`PeerKey`] was supplied and the peer is in Error, where it
    /// attests the heads instead of a tip.
    pub held: Option<HeldReport>,
    /// The carrier's channel binding, passed through for the caller.
    pub binding: Option<ChannelBinding>,
}

impl VerifiedPatch {
    /// The entries before the branch the peer marks canonical: the chain
    /// every branch shares. [`verify_patch_body`] builds `entries` as exactly these
    /// followed by the canonical branch's, so the canonical branch is never
    /// longer than `entries`; a patch of this crate's making cannot make
    /// the subtraction wrap.
    #[must_use]
    pub fn common(&self) -> &[PatchEntry] {
        let canonical = self
            .fork
            .as_ref()
            .map_or(0, |fork| fork.canonical().entries.len());
        &self.entries[..self.entries.len() - canonical]
    }
}

/// Why a patch response was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PatchFailure {
    /// The carrier fell short of the required channel binding; nothing
    /// was sent.
    #[error(transparent)]
    Binding(#[from] BindingError),
    /// The peer could not be reached.
    #[error("upstream unreachable: {0}")]
    Unreachable(String),
    /// The peer answered with a non-success status.
    #[error("upstream answered with status {0}")]
    NonSuccess(u16),
    /// The body did not decode as the expected patch JSON shape.
    #[error("malformed response: {0}")]
    MalformedResponse(String),
    /// An authority key was supplied, but the response carried no signed
    /// statement or its signature does not verify against that key.
    #[error("statement unsigned or not signed by the expected authority")]
    EnvelopeUnsignedOrMisSigned,
    /// The statement is validly signed but does not canonicalize via
    /// [`TipReport::parse`]. A malformed report must never become a
    /// retained attestation (it would read as "no claim" in a typed
    /// comparison, opening an equivocation-evasion path).
    #[error("signed report does not canonicalize")]
    MalformedReport,
    /// The signed report attests a different principal than requested.
    #[error("signed report attests a different principal")]
    PrincipalMismatch,
    /// The response envelope states a wire version this client does not
    /// read; nothing was decoded or applied.
    #[error("response envelope version {found} is not the supported {supported}")]
    UnsupportedVersion {
        /// The version the peer stated.
        found: u64,
        /// The one version this client reads.
        supported: u64,
    },
}

impl From<ConnectError> for PatchFailure {
    fn from(err: ConnectError) -> Self {
        match err {
            ConnectError::NonSuccess(s) | ConnectError::Refused { status: s, .. } => {
                Self::NonSuccess(s)
            },
            // A cap or scheme refusal means no answer was taken from the
            // peer: reads as unreachable, with the carrier's reason kept.
            ConnectError::Unreachable(m) => Self::Unreachable(m),
            other @ (ConnectError::TooLarge { .. } | ConnectError::CleartextRefused { .. }) => {
                Self::Unreachable(other.to_string())
            },
        }
    }
}

/// Fetch one patch over `connector` and verify it.
///
/// `policy` is enforced before the request leaves the client, so a carrier
/// that cannot supply the required binding never sees the request.
///
/// # Errors
///
/// A [`PatchFailure`] for a binding shortfall, a carrier failure, or any
/// failure of [`verify_patch_body`].
pub async fn fetch_patch<C: Connector>(
    connector: &C,
    request: &PatchRequest<'_>,
    policy: BindingPolicy,
    expected: Option<&PeerKey>,
) -> Result<VerifiedPatch, PatchFailure> {
    check_binding(connector, policy)?;
    let body = connector.exchange(&Request::get(request.target())).await?;
    let mut verified = verify_patch_body(&body, request.pg, expected)?;
    verified.binding = connector.channel_binding().cloned();
    Ok(verified)
}

/// [`fetch_patch`] for a peer whose signing key is not known up front but
/// is held in a chain: the statement's signer is read first and `keys`
/// resolves it (a key active in the peer's server principal). A signer
/// `keys` does not know is [`PatchFailure::EnvelopeUnsignedOrMisSigned`],
/// as an unsigned envelope is, and nothing is decoded.
///
/// # Errors
///
/// As [`fetch_patch`].
pub async fn fetch_patch_keyed<C: Connector>(
    connector: &C,
    request: &PatchRequest<'_>,
    policy: BindingPolicy,
    keys: impl Fn(&coz::Thumbprint) -> Option<PeerKey>,
) -> Result<VerifiedPatch, PatchFailure> {
    check_binding(connector, policy)?;
    let body = connector.exchange(&Request::get(request.target())).await?;
    let key = statement_signer(&body)
        .and_then(|tmb| keys(&tmb))
        .ok_or(PatchFailure::EnvelopeUnsignedOrMisSigned)?;
    let mut verified = verify_patch_body(&body, request.pg, Some(&key))?;
    verified.binding = connector.channel_binding().cloned();
    Ok(verified)
}

/// A peer's `GET /tip` answer for `pg`, as its raw body bytes: the
/// signed tip report a verifier checks with [`verify_authenticated_envelope`]
/// once it holds the signer's key ([`statement_signer`] names it).
///
/// # Errors
///
/// [`PatchFailure::NonSuccess`] with 404 for a principal the peer does not
/// hold; any other carrier failure.
pub async fn fetch_tip_body<C: Connector>(
    connector: &C,
    pg: &PrincipalGenesis,
) -> Result<Vec<u8>, PatchFailure> {
    let target = format!("/tip?pg={}", percent_encode_query_value(&pg.to_string()));
    Ok(connector.exchange(&Request::get(target)).await?)
}

/// The thumbprint a response's signed statement names as its signer: read
/// before any signature is checked, only to choose the key to check it
/// against.
#[must_use]
pub fn statement_signer(body: &[u8]) -> Option<coz::Thumbprint> {
    let body: Value = serde_json::from_slice(body).ok()?;
    let Some(Statement::Signed(coz)) = body
        .get("statement")
        .and_then(|s| Statement::deserialize(s).ok())
    else {
        return None;
    };
    cyphr::parsed_coz::CozHeader::parse(&coz.pay)
        .ok()
        .map(|header| header.tmb)
}

/// Refuse before the request leaves when the carrier cannot supply the
/// binding `policy` requires.
fn check_binding<C: Connector>(connector: &C, policy: BindingPolicy) -> Result<(), PatchFailure> {
    if let BindingPolicy::Required(required) = policy {
        match connector.channel_binding() {
            None => return Err(BindingError::Missing { required }.into()),
            Some(found) if found.kind() != required => {
                return Err(BindingError::WrongKind {
                    required,
                    found: found.kind(),
                }
                .into());
            },
            Some(_) => {},
        }
    }
    Ok(())
}

/// Decode and authenticate one patch response body. Pure: no I/O, and the
/// public untrusted-input entry point the fuzz target drives.
///
/// # Errors
///
/// [`PatchFailure::MalformedResponse`] when the body is not a patch;
/// otherwise the failures of [`verify_authenticated_envelope`] when
/// `expected` is supplied. The envelope is checked strictly before any
/// entry is decoded, so a refusal hands the caller nothing to apply.
pub fn verify_patch_body(
    body: &[u8],
    pg: &PrincipalGenesis,
    expected: Option<&PeerKey>,
) -> Result<VerifiedPatch, PatchFailure> {
    let pay = received_statement_pay(body);
    let pay = pay.as_deref();
    let mut body: Value = serde_json::from_slice(body)
        .map_err(|err| PatchFailure::MalformedResponse(err.to_string()))?;

    // Version first, before any payload is interpreted: a future envelope
    // may reshape everything below.
    let found = body.get("v").and_then(Value::as_u64).ok_or_else(|| {
        PatchFailure::MalformedResponse("v missing or not an integer".to_string())
    })?;
    if found != ENVELOPE_VERSION {
        return Err(PatchFailure::UnsupportedVersion {
            found,
            supported: ENVELOPE_VERSION,
        });
    }

    let payload = body.get("payload");
    if !payload
        .and_then(|p| p.get("entries"))
        .is_some_and(Value::is_array)
    {
        return Err(PatchFailure::MalformedResponse(
            "payload.entries missing or not an array".to_string(),
        ));
    }

    // An Error peer names its branches.
    let in_error = payload.is_some_and(|p| p.get("branches").is_some());
    let (report, held) = match expected {
        None => (None, None),
        Some(key) if in_error => (None, Some(held_over(&body, pay, key, pg)?)),
        Some(key) => (Some(authenticated_over(&body, pay, key, pg)?), None),
    };

    // The envelope is settled; the payload is read by value, once.
    let payload = PatchBody::<Value, Value>::deserialize(body["payload"].take())
        .map_err(|err| PatchFailure::MalformedResponse(err.to_string()))?;
    let fork = payload.fork.map(|fork| fork.map(|e| decode_entry(&e)));
    let mut entries: Vec<PatchEntry> = payload.entries.iter().map(decode_entry).collect();
    if let Some(fork) = &fork {
        entries.extend(fork.canonical().entries.iter().cloned());
    }

    Ok(VerifiedPatch {
        entries,
        fork,
        actions: payload
            .actions
            .iter()
            .map(|a| ActionBundle {
                blobs: decode_blobs(a),
            })
            .collect(),
        report,
        held,
        binding: None,
    })
}

/// One entry: its `sequence` (required; its position is judged where the
/// position is known, against the chain held), then its bundle.
fn decode_entry(entry: &Value) -> PatchEntry {
    match entry.get("sequence").and_then(Value::as_u64) {
        None => PatchEntry {
            sequence: 0,
            bundle: Err(EntryDefect::NoSequence),
        },
        Some(sequence) => PatchEntry {
            sequence,
            bundle: decode_bundle(entry),
        },
    }
}

/// An entry's bundle: `txs` (SPEC 4.6.2), `keys` and `actions`.
fn decode_bundle(entry: &Value) -> Result<CommitWire, EntryDefect> {
    if !entry.get("txs").is_some_and(Value::is_array) {
        return Err(EntryDefect::NoBlobsArray);
    }
    let bundle = WireBundle::deserialize(entry).map_err(|_| EntryDefect::BadBlobEncoding)?;
    if !bundle.actions.is_empty() {
        return Err(EntryDefect::Rider);
    }
    if bundle.is_empty() {
        return Err(EntryDefect::EmptyBlobs);
    }
    CommitWire::try_from(bundle).map_err(|e| EntryDefect::of_wire(&e))
}

fn decode_blobs(entry: &Value) -> Result<Vec<Vec<u8>>, EntryDefect> {
    let blobs = entry
        .get("blobs")
        .filter(|b| b.is_array())
        .ok_or(EntryDefect::NoBlobsArray)?;
    let decoded = cyphr::replay::coz_list::deserialize(blobs)
        .map_err(|_: serde_json::Error| EntryDefect::BadBlobEncoding)?;
    if decoded.is_empty() {
        return Err(EntryDefect::EmptyBlobs);
    }
    Ok(decoded)
}

/// The server statement slot, discriminated by `kind` so trust is decided
/// by the tag, never by probing for a signature. The signed form nests a
/// pristine coz (`{pay, sig}`) under `coz`, byte identical to a standalone
/// coz so a verifier can lift it out unchanged.
///
/// This is the one definition of the slot: the server serializes it and
/// every client reads it (`docs/specs/http-envelope.md`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", content = "coz", rename_all = "lowercase")]
pub enum Statement {
    /// No server attestation -- an affirmative marker, not an absence.
    Unsigned,
    /// A server-signed coz (`{pay, sig}`) over the response.
    Signed(coz::CozJson),
}

/// Verify the signed statement of one patch response: it must be a
/// signature by `expected`, it must canonicalize via [`TipReport::parse`],
/// and it must attest to `pg` -- the principal actually being
/// synced, not merely SOME principal the authority happens to hold.
///
/// The principal check is load-bearing, not defense in depth: a storage
/// engine derives a new principal's genesis from whatever blobs are
/// submitted under `pg` and never compares it against the
/// identifier itself, so an on-path party who rewrites only the outbound
/// query's `pr` gets back a fully genuine, genuinely-signed response for a
/// *different* principal. This is the only place that can stop it.
///
/// # Errors
///
/// [`PatchFailure::EnvelopeUnsignedOrMisSigned`],
/// [`PatchFailure::MalformedReport`] or [`PatchFailure::PrincipalMismatch`].
pub fn verify_authenticated_envelope(
    body: &Value,
    expected: &PeerKey,
    pg: &PrincipalGenesis,
) -> Result<TipReport, PatchFailure> {
    authenticated_over(body, None, expected, pg)
}

/// [`verify_authenticated_envelope`] with the statement's pay as received
/// (`pay`, from [`received_statement_pay`]) when the body was read from
/// bytes; `None` for a body built as a [`Value`], whose only spelling is
/// its serialization.
fn authenticated_over(
    body: &Value,
    pay: Option<&[u8]>,
    expected: &PeerKey,
    pg: &PrincipalGenesis,
) -> Result<TipReport, PatchFailure> {
    let coz = signed_by(body, pay, expected)?;
    let report = TipReport::parse(&coz).map_err(|_| PatchFailure::MalformedReport)?;

    // `report.pg` is the labelled id the statement attests: it must be
    // the principal asked about.
    if report.pg != *pg {
        return Err(PatchFailure::PrincipalMismatch);
    }

    Ok(report)
}

/// Verify the signed `held` statement of a `/tip` answer given while the
/// principal is in Error: a signature by `expected`, a canonical parse
/// ([`HeldReport::parse`]) and the principal actually asked about. The
/// statement names heads the server held and since when; it names no tip.
///
/// # Errors
///
/// As [`verify_authenticated_envelope`]; [`PatchFailure::MalformedReport`]
/// also for a statement that is not a held report.
pub fn verify_held_envelope(
    body: &Value,
    expected: &PeerKey,
    pg: &PrincipalGenesis,
) -> Result<HeldReport, PatchFailure> {
    held_over(body, None, expected, pg)
}

/// [`verify_held_envelope`] over the pay as received, as
/// [`authenticated_over`] is.
fn held_over(
    body: &Value,
    pay: Option<&[u8]>,
    expected: &PeerKey,
    pg: &PrincipalGenesis,
) -> Result<HeldReport, PatchFailure> {
    let coz = signed_by(body, pay, expected)?;
    let report = HeldReport::parse(&coz).map_err(|_| PatchFailure::MalformedReport)?;
    if report.pg != *pg {
        return Err(PatchFailure::PrincipalMismatch);
    }
    Ok(report)
}

/// The pay of the signed statement of an envelope read from `body`, as the
/// signer wrote it: the bytes its signature is checked over, never a
/// re-serialization of the parsed pay (a `\u` escape or a number spelled
/// another way would no longer be what was signed). `None` when the body
/// carries no signed statement.
#[must_use]
pub(crate) fn received_statement_pay(body: &[u8]) -> Option<Vec<u8>> {
    #[derive(Deserialize)]
    struct Coz {
        pay: Box<serde_json::value::RawValue>,
    }
    #[derive(Deserialize)]
    struct Slot {
        coz: Option<Coz>,
    }
    #[derive(Deserialize)]
    struct Envelope {
        statement: Option<Slot>,
    }
    let envelope: Envelope = serde_json::from_slice(body).ok()?;
    let coz = envelope.statement?.coz?;
    Some(coz.pay.get().as_bytes().to_vec())
}

/// The envelope's signed statement, once it verifies under `expected` by
/// the core's one signature rule: the statement must name that key (`alg`
/// and `tmb`) and be signed by it.
fn signed_by(
    body: &Value,
    pay: Option<&[u8]>,
    expected: &PeerKey,
) -> Result<coz::CozJson, PatchFailure> {
    let statement: Option<Statement> = body
        .get("statement")
        .and_then(|s| Statement::deserialize(s).ok());
    let Some(Statement::Signed(coz)) = statement else {
        return Err(PatchFailure::EnvelopeUnsignedOrMisSigned);
    };
    let verified = cyphr::Key::from_pub_key(expected.alg.name(), expected.pub_key.clone())
        .ok()
        .zip(match pay {
            Some(received) => Some(received.to_vec()),
            None => serde_json::to_vec(&coz.pay).ok(),
        })
        .is_some_and(|(key, pay)| cyphr::parsed_coz::verify_signed(&pay, &coz.sig, &key).is_ok());
    if !verified {
        return Err(PatchFailure::EnvelopeUnsignedOrMisSigned);
    }
    Ok(coz)
}

/// Percent-encode `value` for use as one query-string component, escaping
/// every byte outside RFC 3986's `unreserved` set (`ALPHA` / `DIGIT` / `-` /
/// `.` / `_` / `~`) as `%XX`.
pub(crate) fn percent_encode_query_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(byte as char);
            },
            _ => {
                // Writing to a `String` is infallible; the `Result` is
                // `fmt::Write`'s signature, not a reachable error.
                let _ = write!(out, "%{byte:02X}");
            },
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Backs: a patch query value cannot inject an extra parameter or fragment
    /// (`&`, `=`, `#` are escaped; unreserved bytes pass through).
    /// Unit: a pure encoder whose byte table no scenario reaches more cheaply.
    #[test]
    fn percent_encode_query_value_escapes_injection_and_keeps_unreserved() {
        assert_eq!(percent_encode_query_value("abcXYZ019-_.~"), "abcXYZ019-_.~");
        assert_eq!(percent_encode_query_value(""), "");
        assert_eq!(percent_encode_query_value("a&b=c#d"), "a%26b%3Dc%23d");
    }

    fn patch_body(v: u64) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "v": v,
            "payload": {"entries": []},
            "statement": {"kind": "unsigned"},
        }))
        .unwrap()
    }

    fn pid() -> PrincipalGenesis {
        PrincipalGenesis::from_digest(cyphr::HashAlg::Sha256, vec![1; 32]).expect("valid id")
    }

    /// Claim: a client fails closed on a response envelope version it does
    /// not know: the typed `UnsupportedVersion`, with nothing handed back to apply, even
    /// when no authority key is supplied. A known version still decodes.
    /// Turns red on a reader that ignores `v` (the S10 hostile peer). A unit
    /// test: the pure entry point the fuzz target drives; the networked form
    /// is `s10_hostile`, gated on transport.
    #[test]
    fn version_patch_envelope_unknown_is_refused() {
        verify_patch_body(&patch_body(1), &pid(), None).expect("v1 decodes");
        for unknown in [0u64, 99] {
            let refused = verify_patch_body(&patch_body(unknown), &pid(), None).err();
            assert!(
                matches!(
                    refused,
                    Some(PatchFailure::UnsupportedVersion { found, .. }) if found == unknown
                ),
                "envelope v={unknown} must be refused as UnsupportedVersion: {refused:?}"
            );
        }
    }
}
