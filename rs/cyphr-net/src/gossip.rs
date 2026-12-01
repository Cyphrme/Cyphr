//! Signed gossip: who a peer is, and the one way a node comes to trust it.
//!
//! A peer is named by its URL ([`PeerAddr`]) and pinned on first use
//! ([`pin`]): the node asks the peer's `/server` for the principal it is,
//! checks the answer is a statement signed by a key of that principal's own
//! chain, and records the principal's genesis. From then on the same URL
//! must answer as the same principal; another one is a loud error
//! ([`PinError::IdentityChanged`]) and is never re-pinned. The pin is the
//! genesis, not a key, so a rotation of the signing key changes nothing.
//!
//! A [`Peer`] exists only as the result of [`pin`], and an [`Attested`]
//! claim only as the result of a statement the pinned principal signed, so
//! no verdict can rest on a peer's unsigned word.

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::{Key, PrincipalGenesis};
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
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Peer {
    /// The peer's URL, as configured.
    pub url: String,
    /// The principal the peer is: the recorded pin.
    pub pg: PrincipalGenesis,
    /// The genesis key the peer's `/server` disclosed. Trusted only
    /// because the principal re-derived from it is the signed `pg`.
    genesis: Key,
}

/// A claim a peer's pinned principal signed: who signed it, the `now` the
/// signer stated, and the value.
///
/// It can be built only by a verified fetch inside this crate. Built
/// outside it, a literal does not compile:
///
/// ```compile_fail
/// use cyphr_net::gossip::Attested;
/// fn forge(by: coz::Thumbprint) -> Attested<u8> {
///     Attested { by, now: None, value: 7 }
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Attested<T> {
    /// The thumbprint of the key that signed the statement.
    pub by: coz::Thumbprint,
    /// The statement's signed `now`, when it states one.
    pub now: Option<i64>,
    /// The claim.
    pub value: T,
}

impl<T> Attested<T> {
    pub(crate) fn new(by: coz::Thumbprint, now: Option<i64>, value: T) -> Self {
        Self { by, now, value }
    }
}

/// Where pins are kept: durable, asynchronous and fallible, because on a
/// server the store is the engine. A fault is an error, never "no pin".
pub trait PinStore {
    /// The principal pinned at `url`, if any.
    fn pinned(
        &self,
        url: &str,
    ) -> impl Future<Output = Result<Option<PrincipalGenesis>, PinError>> + Send;

    /// Record `pg` as the principal at `url`.
    fn record(
        &self,
        url: &str,
        pg: &PrincipalGenesis,
    ) -> impl Future<Output = Result<(), PinError>> + Send;

    /// Forget the pin at `url`: the one explicit way to re-pin a peer.
    fn forget(&self, url: &str) -> impl Future<Output = Result<(), PinError>> + Send;
}

/// Why a peer could not be pinned, or its pin was refused.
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
/// that chain lets sign must have signed the statement; then the store: no
/// pin records `pg`, the same pin returns the peer, a different pin is
/// [`PinError::IdentityChanged`] and the store is left as it was.
///
/// # Errors
///
/// A [`PinError`] naming the first step that failed.
pub async fn pin<C: Connector>(
    addr: &PeerAddr,
    connector: &C,
    pins: &impl PinStore,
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
    if body.get("v").and_then(Value::as_u64) != Some(ENVELOPE_VERSION) {
        return Err(malformed(
            "the envelope version is not one this client reads",
        ));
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

    let mut chain = PeerChain::pin(&report.pg, genesis.clone()).await;
    chain
        .follow(connector)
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
            _ => not_signed_by_it(),
        })?;
    chain
        .verify_statement(&statement)
        .map(drop)
        .map_err(|_| not_signed_by_it())?;

    match pins.pinned(url).await? {
        None => pins.record(url, &report.pg).await?,
        Some(pinned) if pinned == report.pg => {},
        Some(pinned) => {
            return Err(PinError::IdentityChanged {
                url: url.to_owned(),
                pinned,
                offered: report.pg,
            });
        },
    }
    Ok(Peer {
        url: url.to_owned(),
        pg: report.pg,
        genesis,
    })
}

/// One pinned peer to pull from, with its carrier.
pub struct PinnedPeer<'a, C> {
    /// The peer, as [`pin`] returned it.
    pub peer: &'a Peer,
    /// How to reach it.
    pub connector: &'a C,
}

impl Peer {
    /// A chain of the peer's own principal, replayed from the genesis key
    /// the pin was made with and followed over `connector`: the keys it
    /// lets sign are the only keys the peer's statements may carry.
    pub(crate) async fn authority<C: Connector>(
        &self,
        connector: &C,
        clock: cyphr::principal::Clock,
    ) -> Result<PeerChain, PeerFailure> {
        let mut chain = PeerChain::pin(&self.pg, self.genesis.clone())
            .await
            .with_clock(clock);
        chain.follow(connector).await?;
        Ok(chain)
    }
}
