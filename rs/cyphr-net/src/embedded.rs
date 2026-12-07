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
//!
//! A member the verifier holds no record for is located and pulled by
//! [`GossipTips`] itself: each peer is asked where the member (a PR the
//! embedder's Key Tree commits) is, and the principal it names is pulled
//! under [`Anchor::HeldPr`], so the chain counts only if it held that PR.
//! What a peer answers decides what to fetch, never what to believe.

use std::collections::BTreeMap;

use cyphr::eml::MemoryStorage;
use cyphr::principal::Clock;
use cyphr::{NoTips, Principal, PrincipalGenesis, Tip, TipSource};

use crate::connector::Connector;
use crate::gossip::{
    Anchor, PeerStanding, PinnedPeer, Record, VerifierStore, peer_locates, pull_with,
};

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

/// What a [`GossipTips`] may spend, a service's policy: the Key Tree of the
/// principal followed is its own word, so each digest it holds that names no
/// principal would otherwise cost every peer a request, and each that does
/// a chain held in memory until the round ends.
#[derive(Debug, Clone, Copy)]
pub struct FollowLimits {
    /// Most members located and pulled; a digest past it has no tip, which
    /// authorizes nothing.
    pub max_located: usize,
    /// Visits one follow may spend ([`cyphr::DEFAULT_BUDGET`] by default).
    pub budget: usize,
}

impl Default for FollowLimits {
    fn default() -> Self {
        Self {
            max_located: 16,
            budget: cyphr::DEFAULT_BUDGET,
        }
    }
}

/// A member this source located: the tip its pulls came to, and the
/// record they filled.
struct Located {
    tip: Option<Tip>,
    record: Option<Record>,
}

/// A [`TipSource`] that pulls each followed principal from `peers`.
pub struct GossipTips<'a, C, S> {
    peers: &'a [PinnedPeer<'a, C>],
    pins: &'a S,
    clock: Clock,
    /// The records the verifier supplied, pulled again at every retrieval.
    records: BTreeMap<String, Record>,
    /// The members located by this source, each located and pulled once.
    located: BTreeMap<String, Located>,
    limits: FollowLimits,
    reports: Vec<FollowReport>,
}

impl<'a, C: Connector, S: VerifierStore> GossipTips<'a, C, S> {
    /// A source pulling from `peers`, which `pins` holds, stamping pulls
    /// with `clock`, within `limits`.
    #[must_use]
    pub fn new(
        peers: &'a [PinnedPeer<'a, C>],
        pins: &'a S,
        clock: Clock,
        limits: FollowLimits,
    ) -> Self {
        Self {
            peers,
            pins,
            clock,
            records: BTreeMap::new(),
            located: BTreeMap::new(),
            limits,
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

    /// The records of the members this source located and pulled: what a
    /// holder that keeps chains stores beside the embedder's.
    #[must_use]
    pub fn into_located(self) -> Vec<Record> {
        self.located
            .into_values()
            .filter_map(|l| l.record)
            .collect()
    }

    /// What each retrieval saw, oldest first.
    #[must_use]
    pub fn reports(&self) -> &[FollowReport] {
        &self.reports
    }
}

impl<C: Connector, S: VerifierStore> GossipTips<'_, C, S> {
    /// The principal a peer, asked in order, places `member` at: the first
    /// signed answer that is not the member itself (a PG, which names no
    /// one chain, so nothing is requested for it).
    async fn locate(&self, member: &str) -> Option<PrincipalGenesis> {
        // The answer names the member itself when the member, taken as a
        // PG, is one variant of the located genesis by label and digest
        // (`has_variant`): a PG prints one variant only, so the printed one
        // need not be the member's. No such answer says where a PR is.
        let claimed = member.parse::<PrincipalGenesis>().ok();
        for peer in self.peers {
            if let Ok(Some(pg)) = peer_locates(peer, member, self.pins, self.clock).await
                && !claimed.as_ref().is_some_and(|c| pg.has_variant(c))
            {
                return Some(pg);
            }
        }
        None
    }

    /// `record` pulled from every peer in turn, as the tip it comes to.
    async fn follow_record(&mut self, member: &str, record: &mut Record) -> Option<Tip> {
        let mut report = FollowReport {
            member: member.to_owned(),
            peers: Vec::with_capacity(self.peers.len()),
            newest_now: None,
            forked: false,
            store_fault: None,
        };
        for peer in self.peers {
            // The member's own chain replays by its own keys: a commit of
            // the member signed through a member of its own is not judged
            // here, so such a chain is held only up to it.
            let pulled =
                pull_with(record, std::slice::from_ref(peer), self.pins, &mut NoTips).await;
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
            // Its own members are followed at their tips too (SPEC 10.7):
            // the core retrieves them through this source.
            let tip = Tip::new(b, at)
                .with_revoked(record.dead_keys().map(|(tmb, _)| tmb))
                .following_kt();
            if report.forked { tip.in_error() } else { tip }
        });
        report.newest_now = tip.as_ref().map(Tip::newest_now);
        self.reports.push(report);
        tip
    }
}

impl<C: Connector, S: VerifierStore> TipSource for GossipTips<'_, C, S> {
    fn budget(&self) -> usize {
        self.limits.budget
    }

    async fn tip(&mut self, member: &str) -> Option<Tip> {
        if let Some(mut record) = self.records.remove(member) {
            let tip = self.follow_record(member, &mut record).await;
            self.records.insert(member.to_owned(), record);
            return tip;
        }
        if let Some(settled) = self.located.get(member) {
            return settled.tip.clone();
        }
        if self.located.len() >= self.limits.max_located {
            return None;
        }
        let mut located = Located {
            tip: None,
            record: None,
        };
        if let Some(pg) = self.locate(member).await {
            let mut record =
                Record::new(&pg, Anchor::HeldPr(member.to_owned())).with_clock(self.clock);
            located.tip = self.follow_record(member, &mut record).await;
            located.record = Some(record);
        }
        let tip = located.tip.clone();
        self.located.insert(member.to_owned(), located);
        tip
    }
}

/// Reveal every Key Tree digest of `principal` as an embedded principal to
/// follow, and follow each through `tips` (SPEC 10.7). Only a revealed
/// digest is followed, so all are: one that names no principal is a nonce
/// the source has no tip for, which authorizes nothing.
pub(crate) async fn follow_kt<T: TipSource>(
    principal: &mut Principal<MemoryStorage>,
    tips: &mut T,
) {
    if !principal.has_kt_digests() {
        return;
    }
    principal.follow_every_kt_digest();
    principal.follow_embedded(tips, tips.budget()).await;
}
