//! Embedded-principal tips over gossip: a [`TipSource`] backed by the pull
//! step (SPEC be0663f §10.3, §10.7): peers are mirrors of principal-signed
//! objects, never a source of truth.
//!
//! For each embedded principal it follows, [`GossipTips`] keeps the
//! verifier's own [`Record`] and pulls it from each chosen peer in turn.
//! The tip it hands the core is the record after those pulls, stamped
//! with the verifier's clock at the last pull a peer answered, with the
//! keys the pulls saw naked-revoked, and in `Error` if any pull found a
//! fork. What the pulls saw is kept as a [`FollowReport`]: when each peer
//! was pulled, which peers answered, and B's newest `now`. A followed tip
//! is never reported as current: it is as old as its pull.

use std::collections::BTreeMap;

use cyphr::principal::Clock;
use cyphr::{Tip, TipSource};

use crate::connector::Connector;
use crate::gossip::{PeerStanding, PinnedPeer, Record, VerifierStore, pull};

/// One peer's part in a follow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerPull {
    /// The peer's name.
    pub peer: String,
    /// The verifier's clock when the pull from this peer ended.
    pub pulled_at: i64,
    /// Whether the peer answered (served something the record could be
    /// compared with), rather than failing.
    pub answered: bool,
}

/// What one retrieval of an embedded principal's tip saw.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FollowReport {
    /// The embedded digest followed, tagged.
    pub member: String,
    /// Each peer, in the order pulled.
    pub peers: Vec<PeerPull>,
    /// The newest `now` in the record after the pulls; `None` if no chain
    /// is held.
    pub newest_now: Option<i64>,
    /// Whether a pull found a fork (B in `Error`).
    pub forked: bool,
    /// The store fault that left no tip, if one did: the node's cutoffs
    /// could not be read, so nothing was judged on them.
    pub store_fault: Option<String>,
}

impl FollowReport {
    /// How old each answering peer's pull is at `now`, by peer name.
    #[must_use]
    pub fn pull_ages(&self, now: i64) -> Vec<(&str, i64)> {
        self.peers
            .iter()
            .filter(|p| p.answered)
            .map(|p| (p.peer.as_str(), now - p.pulled_at))
            .collect()
    }

    /// How old B's newest `now` is at `now`.
    #[must_use]
    pub fn newest_age(&self, now: i64) -> Option<i64> {
        self.newest_now.map(|n| now - n)
    }
}

/// A [`TipSource`] that pulls each followed principal from `peers`.
pub struct GossipTips<'a, C, S> {
    peers: &'a [PinnedPeer<'a, C>],
    pins: &'a S,
    clock: Clock,
    records: BTreeMap<String, Record>,
    reports: Vec<FollowReport>,
}

impl<'a, C: Connector, S: VerifierStore> GossipTips<'a, C, S> {
    /// A source pulling from `peers`, which `pins` holds, stamping pulls
    /// with `clock`.
    #[must_use]
    pub fn new(peers: &'a [PinnedPeer<'a, C>], pins: &'a S, clock: Clock) -> Self {
        Self {
            peers,
            pins,
            clock,
            records: BTreeMap::new(),
            reports: Vec::new(),
        }
    }

    /// Follow the embedded digest `member` (tagged, as A's KT holds it)
    /// through `record`, the verifier's record of that principal.
    #[must_use]
    pub fn follow(mut self, member: &str, record: Record) -> Self {
        self.records.insert(member.to_owned(), record);
        self
    }

    /// What each retrieval saw, oldest first.
    #[must_use]
    pub fn reports(&self) -> &[FollowReport] {
        &self.reports
    }
}

impl<C: Connector, S: VerifierStore> TipSource for GossipTips<'_, C, S> {
    async fn tip(&mut self, member: &str) -> Option<Tip> {
        let record = self.records.get_mut(member)?;
        let mut report = FollowReport {
            member: member.to_owned(),
            peers: Vec::with_capacity(self.peers.len()),
            newest_now: None,
            forked: false,
            store_fault: None,
        };
        for peer in self.peers {
            let pulled = pull(record, std::slice::from_ref(peer), self.pins).await;
            report.forked |= !pulled.forks.is_empty();
            report.peers.push(PeerPull {
                peer: peer.peer.url.clone(),
                pulled_at: (self.clock)(),
                answered: pulled
                    .peers
                    .iter()
                    .all(|o| !matches!(o.standing, PeerStanding::Failed(_))),
            });
        }
        if let Err(fault) = record.load_cutoffs(self.pins).await {
            report.store_fault = Some(fault.to_string());
            self.reports.push(report);
            return None;
        }
        let pulled_at = report
            .peers
            .iter()
            .rev()
            .find(|p| p.answered)
            .map(|p| p.pulled_at);
        let tip = record.principal().zip(pulled_at).map(|(b, at)| {
            let tip = Tip::new(b, at).with_revoked(record.dead_keys().map(|(tmb, _)| tmb));
            if report.forked { tip.in_error() } else { tip }
        });
        report.newest_now = tip.as_ref().map(Tip::newest_now);
        self.reports.push(report);
        tip
    }
}
