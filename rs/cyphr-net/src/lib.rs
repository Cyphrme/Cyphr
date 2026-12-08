//! Carrier-independent Cyphr sync client.
//!
//! The crate has two layers. The **verify core** (everything but the
//! `http` and `transport` modules) performs no I/O and names no async runtime: it decodes
//! and authenticates a `/patch` response body and hands back entries a
//! caller can apply. The **transports** (feature-gated) carry request and
//! response bytes behind the [`Connector`] trait, so sync does not depend
//! on the carrier; the Noise [`transport`] (feature `noise`) is one more
//! `Connector`.

mod connector;
mod embedded;
pub mod evidence;
mod exchange;
mod extension;
pub mod gossip;
pub mod login;
mod patch;
mod peer;
mod relying_party;
mod report;

pub use cyphr::revoke::{ParsedRevoke, RevokeFailure, VerifiedRevoke, parse_naked_revoke};
pub use embedded::{DEFAULT_MAX_LOCATED, FollowReport, GossipTips, PeerPull};
pub use exchange::{BundleActions, BundleChain, BundleError, ExchangeBundle};
pub use extension::{
    ExtensionFailure, ExtensionOffer, confirm_extension, verify_extension, verify_extension_at,
};
pub use gossip::{
    Anchor, Asserted, Attested, BUNDLE_PEER, BranchLine, ChainSource, DEFAULT_PATCH_CAP,
    ForkFinding, Peer, PeerAddr, PeerHeads, PeerOutcome, PeerStanding, PinError, Pinned,
    PinnedPeer, PullReport, Record, RecordTip, RevokedKey, VerifierStore, branch_bundles,
    branch_lines, fetch_resyncs, fetch_revoked, import_bundle, opener_of, peer_heads, peer_patch,
    pin, pull, pull_with, verified_revokes,
};
pub use relying_party::{
    Refusal, RelyingParty, RpConfig, Session, SessionBinding, Trust, UnmetCurrency,
};

#[cfg(feature = "http")]
mod http;
#[cfg(feature = "noise")]
pub mod transport;

pub use connector::{
    BindingError, BindingKind, BindingPolicy, ChannelBinding, ConnectError, Connector, Method,
    Request,
};
#[cfg(feature = "http")]
pub use http::{HttpConnector, HttpOptions, MAX_RESPONSE_BYTES};
pub use patch::{
    ActionBundle, BranchPatch, EntryDefect, ForkPatch, PatchEntry, PatchFailure, PatchRequest,
    PeerKey, Statement, VerifiedPatch, fetch_patch, fetch_patch_keyed, fetch_tip_body,
    statement_signer, verify_authenticated_envelope, verify_held_envelope, verify_patch_body,
};
pub use peer::{HeldTip, PeerChain, PeerFailure, PeerLimits};
pub use report::{
    COMMIT_RECEIPT_TYP, HELD_REPORT_TYP, HeldReport, HeldReportParseError, ReportedForkPoint,
    ReportedHead, SERVER_REPORT_TYP, ServerReport, ServerReportParseError, TIP_REPORT_TYP,
    TipAnswer, TipReport, TipReportParseError, TipReportRoots,
};
