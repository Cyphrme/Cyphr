//! Pinning a peer on first use: who a peer is, and the one way a node comes to trust it.

use coz::Thumbprint;
use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::principal::{Clock, DEFAULT_MAX_CLOCK_SKEW};
use cyphr::resync::VerifiedResync;
use cyphr::revoke::Cutoff;
use cyphr::{Key, PrincipalGenesis, PrincipalRoot};
use serde::Deserialize as _;
use serde_json::Value;

use crate::connector::{ConnectError, Connector, Request};
use crate::patch::{ENVELOPE_VERSION, PatchFailure, Statement};
use crate::peer::{PeerChain, PeerFailure};
use crate::report::ServerReport;

/// What configuration yields for a peer: its URL, nothing more.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerAddr(pub String);

/// A peer whose principal is pinned.
///
/// Its fields can be read anywhere and it can be built only by [`pin`]
/// inside this crate. Built outside it, a literal does not compile:
///
/// ```compile_fail
/// use cyphr_net::gossip::Peer;
/// fn forge(pg: cyphr::PrincipalGenesis) -> Peer {
///     Peer { url: "https://peer.example".to_owned(), pg }
/// }
/// ```
#[non_exhaustive]
pub struct Peer {
    /// The peer's URL, as configured.
    pub url: String,
    /// The principal the peer is: the recorded pin.
    pub pg: PrincipalGenesis,
    /// The peer principal's chain as followed at the pin, replayed from the
    /// genesis key its `/server` disclosed (trusted only because the
    /// principal re-derived from it is the signed `pg`). Every later use of
    /// the peer reads it; none fetches the chain again.
    chain: PeerChain,
}

impl std::fmt::Debug for Peer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Peer")
            .field("url", &self.url)
            .field("pg", &self.pg)
            .finish_non_exhaustive()
    }
}

/// What a pin holds about a peer: the principal it is, how far that
/// principal's chain was verified, and the newest statement date accepted.
///
/// The position belongs to the principal, not the URL: two URLs pinned to
/// one `pg` read and write one `height`, `tip` and `latest_now`. A pinned
/// peer's chain never goes back, and its statements never go back in time.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Pinned {
    /// The principal the peer is.
    pub pg: PrincipalGenesis,
    /// The commits verified in the peer's chain.
    pub height: u64,
    /// The Principal Root after commit `height - 1`.
    pub tip: PrincipalRoot,
    /// The newest statement `now` accepted for the principal.
    pub latest_now: i64,
}

impl Pinned {
    /// A position, as a store reads it back.
    #[must_use]
    pub fn new(pg: PrincipalGenesis, height: u64, tip: PrincipalRoot, latest_now: i64) -> Self {
        Self {
            pg,
            height,
            tip,
            latest_now,
        }
    }
}

/// The state a verdict depends on, kept in the node's own store and read
/// from, and written to, it before it is used: pinned positions, key
/// cutoffs and accepted resync proofs. Memory is fine for a read cache; it
/// is not production storage, so a restart changes no verdict.
///
/// Durable, asynchronous and fallible, because on a server the store is the
/// engine. A fault is an error, never "no pin", "no position", "no cutoff"
/// or "no proof".
///
/// The contract every store meets:
///
/// - `position(pg)` is the last position advanced to for `pg` through any URL;
/// - `pinned(url)` is the principal bound to that URL, with that same position;
/// - `advance(url, from, to, evidence)` is a compare-and-set on the whole position: it succeeds
///   exactly when the position held for `to.pg` equals `from` in every field (`None`: none held),
///   then holds `to` and binds `url` to `to.pg` as one atomic, durable step; any other state is
///   [`PinError::Moved`] and changes nothing. `from == to` confirms the position and binds the URL.
///   Of any set of concurrent calls with one `from`, at most one succeeds. The store holds no chain
///   and does not compare heights or tips; the library proves a position extends the one it read.
///   `evidence` is the verified signed statement the move rests on, as received, kept with what the
///   move writes; it is empty when no statement stands behind the move, the peer's replayed chain
///   alone doing;
/// - `forget(url)` removes the URL's pin and leaves the position;
/// - `cutoff(tmb)` is the earliest cutoff noted for the key; `note_death` is handed the verified
///   naked revoke as received, to keep it;
/// - `accepted(pg)` is the `(root, signer)` of each resync proof accepted for the principal;
///   `accept` is handed the verified proof, to keep its evidence and the key that signed it;
/// - `forks(pg)` is the fork evidence items kept for the principal, in byte order, each exactly as
///   `note_fork` was handed it; noting the same bytes again keeps one. The store does not read an
///   item: the caller checks each against the chain it replays, so a store holds evidence and never
///   a verdict;
/// - `fork_overflowed(pg)` is whether `note_fork_overflow` was ever called for the principal: the
///   caller could not keep every commit it was shown, so a fork may stand that it cannot see.
///
/// Every one of these is a fault ([`PinError::Store`]) when the store cannot be read or written,
/// never an empty answer.
pub trait VerifierStore {
    /// The pin at `url`, with its principal's position, if any.
    fn pinned(&self, url: &str) -> impl Future<Output = Result<Option<Pinned>, PinError>> + Send;

    /// The position held for the principal `pg`, advanced through any URL.
    /// It is what a URL the store has never seen is held to on first contact.
    fn position(
        &self,
        pg: &PrincipalGenesis,
    ) -> impl Future<Output = Result<Option<Pinned>, PinError>> + Send;

    /// Move the position of `to.pg` from `from` to `to` and bind `url` to
    /// it, if and only if the store still holds `from`; otherwise
    /// [`PinError::Moved`], with nothing changed.
    fn advance(
        &self,
        url: &str,
        from: Option<&Pinned>,
        to: &Pinned,
        evidence: &[u8],
    ) -> impl Future<Output = Result<(), PinError>> + Send;

    /// Forget the pin at `url`: the one explicit way to re-pin a peer.
    fn forget(&self, url: &str) -> impl Future<Output = Result<(), PinError>> + Send;

    /// The cutoff of the key `tmb`: the verifier's clock when it noted a
    /// verified naked revoke of it, the earliest if several.
    fn cutoff(
        &self,
        tmb: &Thumbprint,
    ) -> impl Future<Output = Result<Option<Cutoff>, PinError>> + Send;

    /// Note a verified naked revoke of `tmb`, cutting it off at `cutoff`.
    /// The earliest cutoff is kept. `envelope` is the revoke as received.
    fn note_death(
        &self,
        tmb: &Thumbprint,
        cutoff: Cutoff,
        envelope: &[u8],
    ) -> impl Future<Output = Result<(), PinError>> + Send;

    /// The resync proofs accepted for the principal `pg`.
    fn accepted(
        &self,
        pg: &PrincipalGenesis,
    ) -> impl Future<Output = Result<Vec<cyphr::fork::Asserted>, PinError>> + Send;

    /// Keep `proof` as accepted for `pg`: a proof accepted stands. The
    /// proof's [`evidence`](VerifiedResync::evidence) and
    /// [`key`](VerifiedResync::key) are what is kept, so a rebuild verifies
    /// it again.
    fn accept(
        &self,
        pg: &PrincipalGenesis,
        proof: &VerifiedResync,
    ) -> impl Future<Output = Result<(), PinError>> + Send;

    /// The fork evidence items kept for the principal `pg`, in byte order.
    fn forks(
        &self,
        pg: &PrincipalGenesis,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, PinError>> + Send;

    /// Keep `item`, a fork evidence item of `pg`, exactly as handed.
    fn note_fork(
        &self,
        pg: &PrincipalGenesis,
        item: &[u8],
    ) -> impl Future<Output = Result<(), PinError>> + Send;

    /// Whether the caller noted that it could not keep every commit it was
    /// shown for `pg`.
    fn fork_overflowed(
        &self,
        pg: &PrincipalGenesis,
    ) -> impl Future<Output = Result<bool, PinError>> + Send;

    /// Keep that the caller could not keep every commit it was shown for
    /// `pg`.
    fn note_fork_overflow(
        &self,
        pg: &PrincipalGenesis,
    ) -> impl Future<Output = Result<(), PinError>> + Send;

}

/// Where a relying party keeps the login challenges it spent, apart from
/// the verifier state a pull keeps ([`VerifierStore`]): a pull never spends
/// a challenge, and a store that only verifies need not keep one.
///
/// `spend_challenge(nonce, until)` spends a login challenge once: `true`
/// when this call spent it, `false` when it was already spent, durably and
/// atomically (of any set of concurrent calls with one nonce, one gets
/// `true`). `until` is the challenge's own expiry: the record must outlive
/// it, and the store may drop it after. A store that cannot say is a fault
/// ([`PinError::Store`]), never `false`.
pub trait ChallengeStore {
    /// Spend the login challenge with `nonce` (expiring at `until`) once:
    /// `true` when this call spent it, `false` when it was already spent.
    fn spend_challenge(
        &self,
        nonce: &str,
        until: i64,
    ) -> impl Future<Output = Result<bool, PinError>> + Send;
}

/// Why a peer could not be pinned, or its pin was refused. Each variant
/// names one fault; `NotSignedByIt` is only a signer that fails to verify
/// against the principal's replayed chain.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PinError {
    /// The URL answers as a different principal than the one pinned. The
    /// pin is unchanged.
    #[error("peer {url} is not the principal pinned for it: pinned {pinned}, offered {offered}")]
    IdentityChanged {
        /// The peer's URL.
        url: String,
        /// The principal recorded for the URL.
        pinned: PrincipalGenesis,
        /// The principal the URL now answers as.
        offered: PrincipalGenesis,
    },
    /// The peer's `/server` carries no signed statement: a keyless server
    /// has no principal to pin.
    #[error("peer {url} answered /server without a signed statement")]
    Unsigned {
        /// The peer's URL.
        url: String,
    },
    /// The statement does not verify against a key of the principal it
    /// names.
    #[error("peer {url}: the /server statement is not signed by a key of {pg}")]
    NotSignedByIt {
        /// The peer's URL.
        url: String,
        /// The principal the statement names.
        pg: PrincipalGenesis,
    },
    /// The peer could not be reached.
    #[error("peer {url} is unreachable: {source}")]
    Unreachable {
        /// The peer's URL.
        url: String,
        /// The carrier's failure.
        source: ConnectError,
    },
    /// The pin store failed.
    #[error("pin store: {0}")]
    Store(String),
    /// The peer's `/server` answer is not the shape a server statement
    /// has.
    #[error("peer {url} answered /server with something unreadable: {what}")]
    Malformed {
        /// The peer's URL.
        url: String,
        /// What is wrong with it.
        what: String,
    },
    /// The peer's envelope states a wire version this client does not read.
    #[error("peer {url} speaks envelope version {found}, not the supported {supported}")]
    UnsupportedVersion {
        /// The peer's URL.
        url: String,
        /// The version the peer stated.
        found: u64,
        /// The version this client reads.
        supported: u64,
    },
    /// The genesis key the peer's `/server` hints at does not derive the
    /// principal the statement names, so it does not root that principal's
    /// chain.
    #[error("peer {url}: the genesis key it offers does not derive {pg}")]
    GenesisMismatch {
        /// The peer's URL.
        url: String,
        /// The principal the statement names.
        pg: PrincipalGenesis,
    },
    /// The chain of the principal the statement names, served by the same
    /// peer, was refused: it does not replay, forks, or is over the cap.
    /// `source` says which.
    #[error("peer {url}: the principal's chain was refused: {source}")]
    ChainRefused {
        /// The peer's URL.
        url: String,
        /// The refusal, as the chain's own follow reported it.
        source: Box<PeerFailure>,
    },
    /// The peer serves fewer commits than the position pinned for its
    /// principal: its chain went back. The pin is unchanged.
    #[error("peer {url}: its chain has {offered} commits, fewer than the {held} pinned")]
    RolledBack {
        /// The peer's URL.
        url: String,
        /// The height pinned.
        held: u64,
        /// The height the peer serves.
        offered: u64,
    },
    /// The peer's chain differs from the pinned one at position `at`, the
    /// last pinned: the same principal's history, but not the one verified.
    #[error("peer {url}: its chain differs from the pinned one at position {at}")]
    Diverged {
        /// The peer's URL.
        url: String,
        /// The position whose Principal Root differs.
        at: u64,
    },
    /// The position the store holds is not the one this call read: another
    /// call moved it. The peer is refused for the round and nothing is
    /// changed.
    #[error("peer {url}: the pinned position moved while it was being checked")]
    Moved {
        /// The peer's URL.
        url: String,
    },
    /// A statement is dated outside the clock-skew tolerance of the
    /// verifier's clock, either way.
    #[error("peer {url}: statement dated {now} is outside the tolerance of the clock {clock}")]
    Skewed {
        /// The peer's URL.
        url: String,
        /// The statement's `now`.
        now: i64,
        /// The verifier's clock.
        clock: i64,
    },
    /// A statement is older than the newest accepted for the principal.
    #[error("peer {url}: statement dated {offered} is older than the {latest} already accepted")]
    Stale {
        /// The peer's URL.
        url: String,
        /// The newest `now` accepted.
        latest: i64,
        /// The statement's `now`.
        offered: i64,
    },
    /// A statement states no `now`.
    #[error("peer {url}: statement states no date")]
    Undated {
        /// The peer's URL.
        url: String,
    },
}

/// The genesis key a `/server` payload discloses as a hint, outside the
/// signed statement.
#[derive(serde::Deserialize)]
struct GenesisHint {
    alg: String,
    #[serde(rename = "pub")]
    pub_key: String,
    tmb: String,
}

impl GenesisHint {
    fn key(&self) -> Result<Key, String> {
        let public = Base64UrlUnpadded::decode_vec(&self.pub_key)
            .map_err(|_| "the genesis pub is not base64url".to_owned())?;
        let key = Key::from_pub_key(self.alg.as_str(), public)
            .map_err(|e| format!("the genesis key is unusable: {e}"))?;
        if key.tmb().to_b64() != self.tmb {
            return Err("the genesis tmb is not its key's thumbprint".to_owned());
        }
        Ok(key)
    }
}

/// Pin the peer at `addr` on first use, or confirm the pin.
///
/// In order: the statement slot of the peer's `/server` must be signed
/// (else [`PinError::Unsigned`]); it must parse as a server report; the
/// chain of the principal it names is fetched from the same peer and
/// replayed from the genesis key the payload hints at, which is trusted
/// only because the principal re-derived from it is the signed `pg`; a key
/// that chain lets sign must have signed the statement, dated within the
/// clock-skew tolerance of `clock`; then the store: the position recorded
/// for the principal is held to ([`PinError::RolledBack`],
/// [`PinError::Diverged`]), a different principal at the URL is
/// [`PinError::IdentityChanged`] and a statement older than the last is
/// [`PinError::Stale`]. A refusal leaves the store as it was.
///
/// # Errors
///
/// A [`PinError`] naming the first step that failed.
pub async fn pin<C: Connector>(
    addr: &PeerAddr,
    connector: &C,
    pins: &impl VerifierStore,
    clock: Clock,
) -> Result<Peer, PinError> {
    let url = addr.0.as_str();
    let malformed = |what: &str| PinError::Malformed {
        url: url.to_owned(),
        what: what.to_owned(),
    };
    let body = connector
        .exchange(&Request::get("/server"))
        .await
        .map_err(|source| PinError::Unreachable {
            url: url.to_owned(),
            source,
        })?;
    let body: Value = serde_json::from_slice(&body).map_err(|e| malformed(&e.to_string()))?;
    match body.get("v").and_then(Value::as_u64) {
        Some(ENVELOPE_VERSION) => {},
        Some(found) => {
            return Err(PinError::UnsupportedVersion {
                url: url.to_owned(),
                found,
                supported: ENVELOPE_VERSION,
            });
        },
        None => return Err(malformed("the envelope version is missing")),
    }
    let Some(Statement::Signed(statement)) = body
        .get("statement")
        .and_then(|s| Statement::deserialize(s).ok())
    else {
        return Err(PinError::Unsigned {
            url: url.to_owned(),
        });
    };
    let report = ServerReport::parse(&statement).map_err(|e| malformed(&e.to_string()))?;
    let not_signed_by_it = || PinError::NotSignedByIt {
        url: url.to_owned(),
        pg: report.pg.clone(),
    };

    let hint: GenesisHint = body
        .get("payload")
        .and_then(|p| p.get("genesis"))
        .cloned()
        .ok_or_else(|| malformed("the payload carries no genesis key"))
        .and_then(|g| serde_json::from_value(g).map_err(|e| malformed(&e.to_string())))?;
    let genesis = hint.key().map_err(|what| malformed(&what))?;

    let chain = follow(&report.pg, genesis, connector, clock)
        .await
        .map_err(|failure| match failure {
            PeerFailure::Patch(PatchFailure::Unreachable(why)) => PinError::Unreachable {
                url: url.to_owned(),
                source: ConnectError::Unreachable(why),
            },
            PeerFailure::Patch(PatchFailure::NonSuccess(status)) => PinError::Unreachable {
                url: url.to_owned(),
                source: ConnectError::NonSuccess(status),
            },
            PeerFailure::Patch(PatchFailure::MalformedResponse(what)) => malformed(&what),
            PeerFailure::Patch(PatchFailure::UnsupportedVersion { found, supported }) => {
                PinError::UnsupportedVersion {
                    url: url.to_owned(),
                    found,
                    supported,
                }
            },
            PeerFailure::PinMismatch { .. } => PinError::GenesisMismatch {
                url: url.to_owned(),
                pg: report.pg.clone(),
            },
            source => PinError::ChainRefused {
                url: url.to_owned(),
                source: Box::new(source),
            },
        })?;
    let (_, now) = check_statement(url, &chain, &statement, pins, clock)
        .await
        .map_err(|failure| match failure {
            PeerFailure::Pin(fault) => fault,
            _ => not_signed_by_it(),
        })?;
    let evidence = serde_json::to_vec(&statement).map_err(|e| malformed(&e.to_string()))?;
    let position = settle(url, &report.pg, &chain, pins, &evidence).await?;
    date(url, now, &position, pins, &evidence).await?;
    Ok(Peer {
        url: url.to_owned(),
        pg: report.pg,
        chain,
    })
}

/// One pinned peer to pull from, with its carrier.
pub struct PinnedPeer<'a, C> {
    /// The peer, as [`pin`] returned it.
    pub peer: &'a Peer,
    /// How to reach it.
    pub connector: &'a C,
}

/// The statement of a pinned principal, up to the position: it is signed by
/// a key `chain` lets sign and the store holds no cutoff for, it states a
/// `now`, and the `now` is within [`DEFAULT_MAX_CLOCK_SKEW`] of `clock`,
/// either way. A key with a noted revoke signs nothing, whatever date the
/// statement states: it is [`PeerFailure::KeyRevoked`]. Returns the signer
/// and the date.
pub(crate) async fn check_statement(
    url: &str,
    chain: &PeerChain,
    coz: &coz::CozJson,
    pins: &impl VerifierStore,
    clock: Clock,
) -> Result<(Thumbprint, i64), PeerFailure> {
    let (by, now) = chain.verify_statement(coz)?;
    let at = clock();
    if pins
        .cutoff(&by)
        .await?
        .is_some_and(|cutoff| cutoff.stops(Some(at)))
    {
        return Err(PeerFailure::KeyRevoked { tmb: by.to_b64() });
    }
    let now = now.ok_or_else(|| {
        PeerFailure::Pin(PinError::Undated {
            url: url.to_owned(),
        })
    })?;
    if now.abs_diff(at) > DEFAULT_MAX_CLOCK_SKEW {
        return Err(PeerFailure::Pin(PinError::Skewed {
            url: url.to_owned(),
            now,
            clock: at,
        }));
    }
    Ok((by, now))
}

/// Take `now` as the newest date accepted for the principal whose position
/// this call last wrote, `current`: refused when older than the last, and
/// written, as a compare-and-set from `current`, before it is used.
/// `evidence` is the statement that carried `now`. Returns the position
/// written.
pub(crate) async fn date(
    url: &str,
    now: i64,
    current: &Pinned,
    pins: &impl VerifierStore,
    evidence: &[u8],
) -> Result<Pinned, PinError> {
    if current.latest_now > now {
        return Err(PinError::Stale {
            url: url.to_owned(),
            latest: current.latest_now,
            offered: now,
        });
    }
    let next = Pinned {
        latest_now: now,
        ..current.clone()
    };
    pins.advance(url, Some(current), &next, evidence).await?;
    Ok(next)
}

/// Hold `chain`, the peer's followed principal, to the position held for
/// that principal, and advance it: it has at least the held `height`
/// commits ([`PinError::RolledBack`]) and its Principal Root at the last
/// held position is the held `tip` ([`PinError::Diverged`]). A URL pinned to
/// another principal is [`PinError::IdentityChanged`]. The write is a
/// compare-and-set from the position read, always, including at an
/// unchanged height, so a position that moved since is [`PinError::Moved`]
/// and nothing is written on any refusal. `evidence` is the verified statement
/// the move rests on, empty when only the replayed chain does. Returns the
/// position written.
pub(crate) async fn settle(
    url: &str,
    pg: &PrincipalGenesis,
    chain: &PeerChain,
    pins: &impl VerifierStore,
    evidence: &[u8],
) -> Result<Pinned, PinError> {
    if let Some(bound) = pins.pinned(url).await?.filter(|bound| bound.pg != *pg) {
        return Err(PinError::IdentityChanged {
            url: url.to_owned(),
            pinned: bound.pg,
            offered: pg.clone(),
        });
    }
    // The position is the principal's, whatever URL it was advanced
    // through: a URL the store has never seen is held to it as well.
    let held = pins.position(pg).await?;
    let height = chain.height();
    let Some(tip) = chain.pr_at(height.saturating_sub(1)) else {
        return Err(PinError::Malformed {
            url: url.to_owned(),
            what: "the peer's chain holds no commit".to_owned(),
        });
    };
    if let Some(held) = &held {
        if height < held.height {
            return Err(PinError::RolledBack {
                url: url.to_owned(),
                held: held.height,
                offered: height,
            });
        }
        let last = held.height.saturating_sub(1);
        if chain.pr_at(last).as_ref() != Some(&held.tip) {
            return Err(PinError::Diverged {
                url: url.to_owned(),
                at: last,
            });
        }
    }
    let latest_now = held.as_ref().map_or(0, |h| h.latest_now);
    let next = Pinned::new(pg.clone(), height, tip, latest_now);
    pins.advance(url, held.as_ref(), &next, evidence).await?;
    Ok(next)
}

/// A peer principal's chain, replayed from the genesis key a pin was made
/// with and followed over `connector`, before any store.
async fn follow<C: Connector>(
    pg: &PrincipalGenesis,
    genesis: Key,
    connector: &C,
    clock: Clock,
) -> Result<PeerChain, PeerFailure> {
    let mut chain = PeerChain::pin(pg, genesis).await.with_clock(clock);
    chain.follow(connector).await?;
    Ok(chain)
}

impl Peer {
    /// The one use of a peer's chain: read the pin, refuse a chain that
    /// went back or differs, record the new position, and only then hand
    /// over the chain a signer is looked up in. The keys it lets sign are
    /// the only keys the peer's statements may carry.
    pub(crate) async fn authority(
        &self,
        pins: &impl VerifierStore,
    ) -> Result<(&PeerChain, Pinned), PeerFailure> {
        let position = settle(&self.url, &self.pg, &self.chain, pins, &[]).await?;
        Ok((&self.chain, position))
    }
}
