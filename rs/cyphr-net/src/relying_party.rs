//! A separated relying party (SPEC 17.2, 17.5): a service that signs a
//! principal in only on what it replayed itself.
//!
//! It holds a [`Record`] of one principal anchored at the genesis key or
//! genesis commit id ([`Anchor`]), never the PG alone, since one key set
//! under different openers derives one PG. [`RelyingParty::refresh`] keeps
//! the record current (the pull step over peers it chose) and a login is
//! decided only from the key set that replay produced; a peer's statement is
//! read only if the principal it was pinned as signed it, and only to decide
//! what to fetch.
//!
//! Currency is the relying party's own: the pull age, how long ago its
//! newest successful pull finished, on its own clock. Beyond
//! [`RpConfig::pull_age_bound`] it refuses to sign anyone in and ends held
//! sessions ([`Refusal::Stale`]); the principal's newest signed `now` is
//! reported ([`Trust::principal_now_age`]) but never decides. A removed key
//! leaves the key set once a pull replays the removal, so a session ends
//! within the pull age bound plus one refresh interval of the removal
//! reaching a peer it pulls from.

use std::collections::BTreeMap;
use std::time::Duration;

use coz::Thumbprint;
use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::PrincipalGenesis;
use cyphr::principal::Clock;
use rand::RngCore;

use crate::connector::{ChannelBinding, Connector};
use crate::gossip::{
    Anchor, ChallengeStore, PeerStanding, PinnedPeer, PullReport, Record, RecordTip, VerifierStore,
    pull,
};
use crate::login::{self, Issuer, LoginRequest, SignError, VerifyError};

/// How many commits off the record's chain a relying party keeps (rivals
/// and the commits past them). This is the relying party's own bound, in
/// commits. The storage engine's `BRANCH_LIMIT` is a different quantity,
/// retained rival lines per principal, each of up to `BRANCH_DEPTH` commits;
/// the two are not restatements of one number and this crate does not
/// depend on storage. A holder of one key can sign any number of rivals, so
/// without a bound that key grows a relying party's memory without limit.
///
/// The engine refuses a rival it has no slot for and tells the sender.
/// A relying party has no sender to tell, so its bound fails closed: when
/// a verified commit does not fit even after the commits the kept line
/// has passed are evicted, it refuses sign-in ([`Refusal::Forked`]) until
/// it is rebuilt from a fresh view. A fork it could not record is never
/// read as no fork.
pub const BRANCH_COMMIT_LIMIT: usize = 16;

/// How many of those commits one signing key may hold. A key that forked
/// once is already proven to equivocate, so a small quota loses no
/// evidence. A key that floods rivals can fill its own quota, so the quota
/// bounds what is kept as junk; a commit that changes the standing is still
/// kept, and here it fails closed ([`Refusal::Forked`]). The engine's
/// `BRANCH_PER_KEY` counts lines a signer opens, not commits.
pub const BRANCH_COMMITS_PER_KEY: usize = 2;

/// How many proofs a relying party keeps in its store beside the fork
/// evidence: one per asserted root that bears on a fork. Chain commits above
/// the lowest kept rival are not bounded by the branch budget, so this is.
const PROOFS_KEPT: usize = 4 * BRANCH_COMMIT_LIMIT;

/// A relying party's own settings.
#[derive(Debug, Clone)]
pub struct RpConfig {
    /// The service's name, the authority segment of the login `typ`. A
    /// login signed for another audience is refused.
    pub audience: String,
    /// The key this service signs its challenges with. The integrating
    /// site supplies it, as a server's operator supplies the server's
    /// signing key: the library neither generates, stores nor manages it.
    pub issuer: std::sync::Arc<dyn Issuer>,
    /// The longest the pull age may grow before the relying party refuses
    /// to sign anyone in and ends its sessions. Always stated: a relying
    /// party with no bound would trust a view of any age.
    pub pull_age_bound: Duration,
    /// How often the host is to call [`RelyingParty::refresh`]. The relying
    /// party does not run the timer; the host does, and the sign-on window
    /// is [`pull_age_bound`](Self::pull_age_bound) plus this.
    pub refresh_interval: Duration,
    /// How long a session lasts after sign-in. Never extended: a session
    /// that has reached it ends ([`Refusal::Expired`]) and the holder signs
    /// in again. The same meaning as a server's `session_ttl_secs`
    /// ([`login::DEFAULT_SESSION_TTL_SECS`] is its default).
    pub session_ttl: Duration,
}

impl RpConfig {
    /// The longest a removed key can still hold a session: the pull age
    /// bound plus one refresh interval.
    #[must_use]
    pub fn window(&self) -> Duration {
        self.pull_age_bound + self.refresh_interval
    }
}

/// The currency a verdict needed and did not have.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnmetCurrency {
    /// No pull has succeeded: the relying party holds no view at all.
    NoPull,
    /// The newest successful pull is older than the bound.
    PullAge {
        /// How old it is, on the relying party's clock.
        age: Duration,
        /// The bound it exceeds.
        bound: Duration,
    },
}

/// Why a sign-in or a session was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Refusal {
    /// The view is not current enough to trust ([`UnmetCurrency`]).
    #[error("the relying party's view is not current: {0:?}")]
    Stale(UnmetCurrency),
    /// The replayed chain shows two commits over one `pre`: the principal
    /// is in `Error` (SPEC 15.8) and nobody signs in.
    #[error("the principal forked; its lifecycle state is not Active")]
    Forked,
    /// A fork was resolved against the branch the relying party's own chain
    /// is on (SPEC 15.8): that branch's transactions are permanently
    /// invalid and its keys are not the principal's. Moving the record
    /// onto the kept branch is not done here, so nobody signs in until a
    /// fresh view follows it.
    #[error("the relying party's chain is a branch the principal's fork abandoned")]
    LostBranch,
    /// The login is not a login for this service and principal, or is not
    /// the shape a login has.
    #[error("malformed login: {0}")]
    Malformed(&'static str),
    /// The login's audience is not this relying party's.
    #[error("login audience does not name this service")]
    AudienceMismatch,
    /// The login's challenge was not issued by this relying party, was
    /// already redeemed, or expired.
    #[error("login challenge is unknown, used, or expired")]
    ChallengeInvalid,
    /// A login that names no challenge is dated outside the window around
    /// this relying party's clock (SPEC 17.2 Option B).
    #[error("login is dated outside the window around this service's clock")]
    OutsideWindow,
    /// The store could not be read or written: nothing is judged on a view
    /// the relying party could not keep.
    #[error("the relying party's store failed")]
    StoreFault,
    /// The login's signature does not verify under the key set the
    /// relying party replayed (or names a key it does not hold).
    #[error("login signature does not verify under the replayed key set")]
    InvalidSignature,
    /// The signing key is not active in the replayed chain, or has a
    /// verified naked revoke.
    #[error("the signing key is not active in the replayed chain")]
    KeyNotActive,
    /// The session reached its lifetime ([`RpConfig::session_ttl`]) and
    /// ended. It is dropped, never revived.
    #[error("the session reached its lifetime")]
    Expired,
    /// No session holds this token (never issued, or it already ended).
    #[error("no live session holds this token")]
    NoSession,
    /// The session is bound to the channel it was opened on, and the token
    /// arrived on another or on none. The session is not ended: the
    /// legitimate holder's channel still works.
    #[error("the token was presented off the channel its session is bound to")]
    ChannelMismatch,
}

/// What a session is tied to, so a token alone is not enough to use it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionBinding {
    /// A native client signed in over an authenticated channel; the token
    /// works only on that channel (its [`ChannelBinding`], the Noise
    /// handshake hash for the principal-authenticated transport).
    Channel(ChannelBinding),
    /// A browser edge has no channel to bind to: the session is tied to the
    /// key that signed the login and ends when that key leaves the replayed
    /// chain.
    Key,
}

/// What a relying party trusted, and on what currency.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trust {
    /// The principal, as the relying party was pinned to it.
    pub principal: PrincipalGenesis,
    /// The key, active in the chain the relying party replayed from its
    /// own anchor.
    pub key: Thumbprint,
    /// The tip the determination was made at.
    pub tip: RecordTip,
    /// Age of the newest successful pull, on the relying party's clock.
    pub pull_age: Duration,
    /// Age of the principal's newest signed `now`, on the same clock;
    /// reported, never decisive.
    pub principal_now_age: Option<Duration>,
    /// The peers that answered the pull this determination rests on (a peer
    /// that failed is not listed), each once, as pinned.
    pub peers: Vec<String>,
    /// The anchor the chain was replayed from, labelled `ALG:<b64ut>`: the
    /// genesis key's thumbprint or the genesis commit id.
    pub anchor: String,
    /// Set when the answering peers are one distinct peer
    /// ([`Trust::single_peer_warning`]). Absent for two or more.
    pub warning: Option<&'static str>,
}

impl Trust {
    /// The warning a verdict carries when `urls` name one distinct peer
    /// (compared without a trailing slash): one peer is allowed, but it
    /// cannot show a fork it does not hold. The one rule for the relying
    /// party and the command line.
    #[must_use]
    pub fn single_peer_warning<S: AsRef<str>>(urls: &[S]) -> Option<&'static str> {
        let distinct: std::collections::BTreeSet<&str> = urls
            .iter()
            .map(|u| u.as_ref().trim_end_matches('/'))
            .collect();
        (distinct.len() == 1).then_some(
            "only one peer; a verdict from a single peer cannot show a fork that peer does not \
             hold. Name more peers with --peer, or `peers` in the choices file",
        )
    }
}

/// A signed-in session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    /// The opaque session token. A fresh 256-bit value, not derived from
    /// anything the principal signed.
    pub token: String,
    /// The principal: the PG the relying party is pinned to.
    pub principal: PrincipalGenesis,
    /// The key that signed in.
    pub key: Thumbprint,
    /// What the session is tied to.
    pub binding: SessionBinding,
    /// What was trusted when the session opened.
    pub trust: Trust,
    /// The relying party's clock reading at which the session ends.
    pub expires_at: i64,
}

/// What a relying party holds for one live session.
#[derive(Debug, Clone)]
struct Held {
    key: Thumbprint,
    binding: SessionBinding,
    expires_at: i64,
}

/// A relying party for one principal, over the store that keeps what must
/// outlive its process: the fork evidence it proved, and the login
/// challenges it spent.
pub struct RelyingParty<S: VerifierStore + ChallengeStore> {
    pins: S,
    record: Record,
    config: RpConfig,
    clock: Clock,
    /// Clock reading at the newest successful pull.
    last_pull: Option<i64>,
    /// The peers that answered that pull, each once.
    answered: Vec<String>,
    /// The commits pulls verified off the record's chain, by commit id: the
    /// rivals of every fork shown and the commits past them. Kept across
    /// pulls, so a pull the rival peer misses forgets nothing; whether
    /// they leave the principal in `Error` is the protocol's rule over
    /// them and the record's chain.
    branches: BTreeMap<String, cyphr::fork::Held>,
    /// The resync proofs that speak (SPEC 15.8 item 2), each by the root it
    /// asserts and its signer, kept across pulls like the branches they
    /// decide between: a proof judged is not judged again.
    asserted: std::collections::BTreeSet<cyphr::fork::Asserted>,
    /// The rival branches pulls verified, each with its extensions, kept
    /// for the same: what a proof's signer is read from on a branch.
    lines: Vec<crate::BranchLine>,
    /// Proofs that name a kept branch commit this relying party could not
    /// check the signer of, judged again at every refresh. Any of them
    /// refuses sign-in: it may be the proof that makes the fork Error for
    /// good, which the servers read.
    unplaced: Vec<Box<serde_json::value::RawValue>>,
    /// A verified commit could not be kept ([`BRANCH_COMMIT_LIMIT`]): a
    /// fork may stand that the relying party cannot see, so it refuses
    /// sign-in. The fact is kept in the store, read back at every refresh
    /// and never cleared, so a restart does not forget it; it is also
    /// re-derived on reload, when the kept evidence fills the budget and a
    /// verified commit still has no place.
    ///
    /// Operator action: none clears it. Recurring overflow means the
    /// principal is under attack or the limits are too low for its
    /// legitimate forks; the principal's fork records are the store's, and
    /// only the store's owner can discard them.
    overflowed: bool,
    /// Evidence the store holds that did not verify against the replayed
    /// chain. Whoever can write the store must not be able to erase a fork
    /// by corrupting its record, so any such evidence refuses sign-in.
    unproved: bool,
    /// The evidence of kept commits the store has not yet been given, by
    /// commit id: a write that failed is tried again, never dropped.
    pending: BTreeMap<String, Vec<u8>>,
    sessions: BTreeMap<String, Held>,
}

impl<S: VerifierStore + ChallengeStore> RelyingParty<S> {
    /// A relying party for the principal `pg` (its PG) pinned at
    /// `anchor`, keeping its state in `pins`. It holds no view until
    /// [`refresh`](Self::refresh) succeeds.
    #[must_use]
    pub fn new(
        pg: &PrincipalGenesis,
        anchor: Anchor,
        config: RpConfig,
        clock: Clock,
        pins: S,
    ) -> Self {
        Self {
            pins,
            record: Record::new(pg, anchor).with_clock(clock),
            config,
            clock,
            last_pull: None,
            answered: Vec::new(),
            branches: BTreeMap::new(),
            asserted: std::collections::BTreeSet::new(),
            lines: Vec::new(),
            unplaced: Vec::new(),
            overflowed: false,
            unproved: false,
            pending: BTreeMap::new(),
            sessions: BTreeMap::new(),
        }
    }

    /// The store the relying party keeps its state in, for a host that pins
    /// its peers through the same one ([`pin`](crate::gossip::pin)).
    #[must_use]
    pub fn store(&self) -> &S {
        &self.pins
    }

    /// The relying party's settings, for a host or a scenario that reads
    /// the bound rather than assuming one.
    #[must_use]
    pub fn config(&self) -> &RpConfig {
        &self.config
    }

    /// The anchor the relying party was enrolled with: what it replays the
    /// principal from, and the only root a verdict rests on.
    #[must_use]
    pub fn anchor(&self) -> &Anchor {
        self.record.anchor()
    }

    /// The record the relying party decides from.
    #[must_use]
    pub fn record(&self) -> &Record {
        &self.record
    }

    /// Pull the principal's chain from `peers` into the record. The pull
    /// age restarts only when some peer answered with a chain that replayed
    /// from the pin: peers that all fail (offline, or serving another
    /// opener's chain) leave the view as old as it was.
    ///
    /// What a pull proved of a fork is kept in the store before the pull is
    /// reported, and what the store holds is read, and checked against the
    /// chain just replayed, before any login is judged: the relying party's
    /// own fields are a cache of it. A store that cannot be read or written
    /// leaves the view as old as it was.
    pub async fn refresh<C: Connector + Sync>(&mut self, peers: &[PinnedPeer<'_, C>]) -> PullReport
    where
        S: Sync,
    {
        let report = pull(&mut self.record, peers, &self.pins).await;
        let answered = report
            .peers
            .iter()
            .any(|p| !matches!(p.standing, PeerStanding::Failed(_)));
        if answered && self.record.tip().is_some() {
            let pulled_at = (self.clock)();
            // A proved fork is the witness's proof of error (SPEC 15.7.1)
            // and stays kept: a pull the rival peer misses must not clear
            // it. Only a commit that extends one branch and not the other
            // resolves it (SPEC 15.8), which `fork_refusal` reads from what
            // is kept. The proofs the peers hold, checked against the chain
            // just pulled: a peer that serves none or a bad one changes
            // nothing.
            let pg = self.record.pg().clone();
            let Ok(stored) = self.pins.forks(&pg).await else {
                return report;
            };
            let Ok(marked) = self.pins.fork_overflowed(&pg).await else {
                return report;
            };
            // Every proof on offer is judged once below: the store's, the
            // ones still unplaced, and the served. None is counted or kept
            // before it is judged, so junk cannot crowd out a proof that
            // decides.
            let (stored, mut offered) = split_stored(stored);
            let in_store: Vec<Vec<u8>> = offered.iter().filter_map(|p| canonical_of(p)).collect();
            offered.extend(self.unplaced.iter().cloned());
            for peer in peers {
                if let Ok(found) = crate::fetch_resyncs(peer.connector, self.record.pg()).await {
                    offered.extend(found);
                }
            }
            // The cache only grows until the store has what it holds: a
            // write that failed must not lose a fork the next pull no longer
            // serves.
            self.overflowed |= marked;
            let kept = crate::gossip::reload(&self.record, &stored).await;
            self.unproved = kept.refused > 0;
            for line in kept.lines.into_iter().chain(crate::branch_lines(&report)) {
                self.keep_line(line);
            }
            let reloaded: std::collections::BTreeSet<String> =
                kept.branches.iter().map(|h| h.id().to_string()).collect();
            let found: Vec<cyphr::fork::Held> = kept
                .branches
                .into_iter()
                .chain(report.branches.iter().cloned())
                .collect();
            let chain = self.chain_window(&found);
            self.keep_branches(&found, &chain);
            // The commits a forked peer's chain holds past its rival carry
            // no bytes in the report; only when the pull showed some are
            // they fetched again to be kept.
            let mut items = crate::gossip::fork_items(&self.record, &report, &[]);
            if report
                .branches
                .iter()
                .any(|h| !items.iter().any(|(id, _)| *id == h.id().to_string()))
            {
                let later =
                    crate::gossip::branch_bundles(&self.record, &report, peers, &self.pins).await;
                items = crate::gossip::fork_items(&self.record, &report, &later);
            }
            for (id, bytes) in items {
                if self.branches.contains_key(&id) {
                    self.pending.insert(id, bytes);
                }
            }
            if self.keep_in_store(&pg, &reloaded, marked).await.is_err() {
                return report;
            }
            let mut known = chain;
            known.extend(self.branches.values().cloned());
            // A store that cannot be read or written leaves the proofs
            // unjudged, so the view is not made current: sign-in is refused
            // as stale until a refresh succeeds.
            let Ok(judged) = self
                .record
                .asserted(&offered, &self.lines, &known, &self.pins)
                .await
            else {
                return report;
            };
            // Only a proof judged now holds its `(root, signer)`: a stored
            // one that is refuted, or no longer offered, must not keep the
            // slot of the proof that decides.
            let kept_pairs: std::collections::BTreeSet<cyphr::fork::Asserted> = judged
                .proofs
                .iter()
                .filter(|proof| in_store.contains(&proof.evidence()))
                .map(cyphr::resync::VerifiedResync::asserted)
                .chain(
                    judged
                        .unplaced
                        .iter()
                        .filter(|pop| canonical_of(pop).is_some_and(|c| in_store.contains(&c)))
                        .filter_map(|pop| identity_of(pop)),
                )
                .collect();
            let Ok((speaking, unplaced)) = self
                .keep_proofs_in_store(&pg, judged, kept_pairs, marked)
                .await
            else {
                return report;
            };
            // Every revoke the node has noted, from any process, is loaded
            // into the record's read cache before a login is judged by it.
            if self.record.load_cutoffs(&self.pins).await.is_err() {
                return report;
            }
            self.last_pull = Some(pulled_at);
            self.answered = answered_urls(&report);
            self.asserted.extend(speaking);
            self.unplaced = undecided(unplaced, &self.asserted, &known);
        }
        report
    }

    /// Hold `line` as a retained rival branch: the same branch when a line
    /// already held starts with its bundles, one that line extends when it
    /// goes further (a rival first seen alone, later with its extension,
    /// would otherwise leave the extension on no line a proof could be
    /// checked on), else another branch, within [`BRANCH_COMMIT_LIMIT`].
    fn keep_line(&mut self, line: crate::BranchLine) {
        let same_branch = |held: &crate::BranchLine| {
            held.height == line.height
                && (held.bundles.starts_with(&line.bundles)
                    || line.bundles.starts_with(&held.bundles))
        };
        if let Some(held) = self.lines.iter_mut().find(|held| same_branch(held)) {
            if line.bundles.len() > held.bundles.len() {
                *held = line;
            }
        } else if self.lines.len() < BRANCH_COMMIT_LIMIT {
            self.lines.push(line);
        } else {
            // A line this relying party cannot keep may be the one a proof
            // is signed on.
            self.overflowed = true;
        }
    }

    /// Keep the proofs that bear on a fork, each by its `(root, signer)`:
    /// one that speaks and names a kept branch commit or a chain commit at
    /// or above the lowest kept rival, or one that names a kept commit this
    /// relying party could not check yet. A genuine proof on an older root
    /// decides nothing, so the proofs any peer can relay cannot use up what
    /// is kept. At most [`PROOFS_KEPT`] are kept; a proof that bears on a
    /// fork and does not fit sets [`overflowed`](Self::overflowed), which
    /// refuses, as a kept commit with no evidence does. A kept proof is
    /// judged again at every refresh like a served one.
    ///
    /// Returns the pairs that speak and the proofs still unplaced, as kept.
    async fn keep_proofs_in_store(
        &mut self,
        pg: &PrincipalGenesis,
        judged: crate::gossip::Asserted,
        mut kept: std::collections::BTreeSet<cyphr::fork::Asserted>,
        marked: bool,
    ) -> Result<
        (
            Vec<cyphr::fork::Asserted>,
            Vec<Box<serde_json::value::RawValue>>,
        ),
        crate::gossip::PinError,
    > {
        let Some(lowest) = self.branches.values().map(|h| h.position()).min() else {
            return Ok((Vec::new(), Vec::new()));
        };
        let from = usize::try_from(lowest).unwrap_or(usize::MAX);
        let bearing: std::collections::BTreeSet<cyphr::state::TaggedDigest> = self
            .branches
            .values()
            .map(|h| h.pr().clone())
            .chain(
                self.record
                    .commits_from(from)
                    .into_iter()
                    .map(|c| c.pr().clone()),
            )
            .collect();
        let mut dropped = false;
        let mut speaking = Vec::new();
        for proof in judged.proofs {
            let pair = proof.asserted();
            if !bearing.contains(&pair.pr) {
                continue;
            }
            if self
                .keep_proof(pg, &pair, &proof.evidence(), &mut kept)
                .await?
            {
                speaking.push(pair);
            } else {
                dropped = true;
            }
        }
        // One unplaced proof per pair is all a holder can act on: it is
        // judged again once its line is at hand, and a second one for the
        // same pair would only be judged again with it.
        let mut unplaced: Vec<Box<serde_json::value::RawValue>> = Vec::new();
        let mut seen: std::collections::BTreeSet<cyphr::fork::Asserted> =
            std::collections::BTreeSet::new();
        for pop in judged.unplaced {
            let Some(pair) = identity_of(&pop) else {
                continue;
            };
            if !seen.insert(pair.clone()) {
                continue;
            }
            if unplaced.len() >= PROOFS_KEPT {
                dropped = true;
                continue;
            }
            let Some(canonical) = canonical_of(&pop) else {
                continue;
            };
            if self.keep_proof(pg, &pair, &canonical, &mut kept).await? {
                unplaced.push(pop);
            } else {
                dropped = true;
            }
        }
        if dropped {
            self.overflowed = true;
            if !marked {
                self.pins.note_fork_overflow(pg).await?;
            }
        }
        Ok((speaking, unplaced))
    }

    /// Write `pop` to the store unless it is kept already. `false` when it
    /// does not fit within [`PROOFS_KEPT`] or cannot be written down: the
    /// caller refuses.
    async fn keep_proof(
        &self,
        pg: &PrincipalGenesis,
        pair: &cyphr::fork::Asserted,
        bytes: &[u8],
        kept: &mut std::collections::BTreeSet<cyphr::fork::Asserted>,
    ) -> Result<bool, crate::gossip::PinError> {
        if kept.contains(pair) {
            return Ok(true);
        }
        if kept.len() >= PROOFS_KEPT {
            return Ok(false);
        }
        self.pins.note_fork(pg, bytes).await?;
        kept.insert(pair.clone());
        Ok(true)
    }

    /// Write to the store what the cache holds and the store does not: the
    /// evidence for each kept commit the store did not give back, and the
    /// overflow fact. A kept commit with no evidence to write is a fork the
    /// store would forget, so it sets [`overflowed`](Self::overflowed),
    /// which is written too. Evidence stays in [`pending`](Self::pending)
    /// until the store has it.
    async fn keep_in_store(
        &mut self,
        pg: &PrincipalGenesis,
        reloaded: &std::collections::BTreeSet<String>,
        marked: bool,
    ) -> Result<(), crate::gossip::PinError> {
        // Only writes still outstanding stay: a commit the store gave back,
        // or the cache let go, has nothing left to write.
        self.pending
            .retain(|id, _| self.branches.contains_key(id) && !reloaded.contains(id));
        // Parent first: a write that stops partway then leaves a prefix of
        // each line, never an extension whose parent the store lacks (which
        // a reload refuses).
        let mut ids: Vec<(u64, String)> = self
            .branches
            .iter()
            .map(|(id, held)| (held.position(), id.clone()))
            .collect();
        ids.sort();
        for (_, id) in ids {
            if reloaded.contains(&id) {
                continue;
            }
            match self.pending.get(&id) {
                Some(bytes) => {
                    self.pins.note_fork(pg, bytes).await?;
                    self.pending.remove(&id);
                },
                None => self.overflowed = true,
            }
        }
        if self.overflowed && !marked {
            self.pins.note_fork_overflow(pg).await?;
        }
        Ok(())
    }

    /// The record's commits from one position below the lowest rival, kept
    /// or `found`: all the fork rule needs to read.
    fn chain_window(&self, found: &[cyphr::fork::Held]) -> Vec<cyphr::fork::Held> {
        let lowest = self
            .branches
            .values()
            .chain(found)
            .map(cyphr::fork::Held::position)
            .min();
        let Some(last) = self
            .record
            .tip()
            .map(|t| (t.commits as u64).saturating_sub(1))
        else {
            return Vec::new();
        };
        let from = usize::try_from(cyphr::fork::assessed_from(lowest, last)).unwrap_or(usize::MAX);
        self.record.commits_from(from)
    }

    /// Keep the commits a pull verified off the record's chain, within the
    /// budget ([`BRANCH_COMMIT_LIMIT`], [`BRANCH_COMMITS_PER_KEY`]). A
    /// commit that does not fit is first made room for by evicting those
    /// the kept line has passed; one still without room is dropped only if
    /// it is itself passed, else [`overflowed`](Self::overflowed) is set.
    /// `chain` is the record's commits from the window's start.
    fn keep_branches(&mut self, found: &[cyphr::fork::Held], chain: &[cyphr::fork::Held]) {
        for held in found {
            if self.branches.contains_key(&held.id().to_string()) {
                continue;
            }
            if !self.has_slot(held) {
                let passed = self.passed(chain, Some(held));
                self.branches.retain(|id, _| !passed.contains(id));
                if !self.has_slot(held) {
                    if !passed.contains(&held.id().to_string()) {
                        self.overflowed = true;
                    }
                    continue;
                }
            }
            self.branches.insert(held.id().to_string(), held.clone());
        }
    }

    fn has_slot(&self, held: &cyphr::fork::Held) -> bool {
        let signer = held.authorship().signers().last();
        self.branches.len() < BRANCH_COMMIT_LIMIT
            && self
                .branches
                .values()
                .filter(|h| h.authorship().signers().last() == signer)
                .count()
                < BRANCH_COMMITS_PER_KEY
    }

    /// The ids of the kept commits (and `extra`) the fork rule has chosen
    /// against: rivals at a contest the walk passes ([`assessment`]), so
    /// the fork stands resolved and they are only evidence. A commit at a
    /// contest still in Error is never passed.
    ///
    /// [`assessment`]: cyphr::fork::assessment
    fn passed(
        &self,
        chain: &[cyphr::fork::Held],
        extra: Option<&cyphr::fork::Held>,
    ) -> std::collections::BTreeSet<String> {
        let mut all: Vec<cyphr::fork::Held> = chain.to_vec();
        all.extend(self.branches.values().chain(extra).cloned());
        let asserted: Vec<cyphr::fork::Asserted> = self.asserted.iter().cloned().collect();
        let assessed = cyphr::fork::assessment(&all, &asserted);
        let abandoned: std::collections::BTreeSet<&cyphr::state::TaggedDigest> = assessed
            .forks
            .iter()
            .filter_map(|c| Some((c, c.kept.as_ref()?)))
            .flat_map(|(c, kept)| c.commits.iter().filter(move |id| *id != kept))
            .collect();
        self.branches
            .values()
            .chain(extra)
            .filter(|h| abandoned.contains(h.id()))
            .map(|h| h.id().to_string())
            .collect()
    }

    /// Issue a login challenge: a Coz this relying party signs over a fresh
    /// 256-bit nonce, valid for [`login::CHALLENGE_TTL_SECS`] and redeemable
    /// once. The signer returns it inside the login it signs.
    ///
    /// # Errors
    ///
    /// [`SignError`] if the configured key cannot sign.
    pub fn challenge(&self) -> Result<coz::CozJson, SignError> {
        login::issue_challenge(
            self.config.issuer.as_ref(),
            &self.config.audience,
            (self.clock)(),
        )
    }

    /// Sign the principal in on `login`, a request ([`login::sign_request`])
    /// answering a challenge this relying party issued.
    ///
    /// The decision reads only the replayed key set and this relying
    /// party's own challenge, and only while the view is current.
    ///
    /// # Errors
    ///
    /// The [`Refusal`] naming the first condition not met. A challenge is
    /// spent last, by a login whose signature already verified
    /// ([`login::challenge_to_spend`]): a misdirected or forged login burns
    /// nothing.
    pub async fn sign_in(&mut self, login: &LoginRequest) -> Result<Session, Refusal> {
        self.sign_in_bound(login, SessionBinding::Key).await
    }

    /// [`sign_in`](Self::sign_in) for a native client on `carrier`, binding
    /// the session to the channel the carrier reports. The login must have
    /// signed that channel's handshake hash as its `h` claim, so a login
    /// cannot be carried to another channel: a stolen token is useless off
    /// the channel it was issued on.
    ///
    /// # Errors
    ///
    /// [`Refusal::ChannelMismatch`] when the carrier has no channel binding
    /// or the login's `h` is absent or names another channel; otherwise as
    /// [`sign_in`](Self::sign_in).
    pub async fn sign_in_on<C: Connector>(
        &mut self,
        login: &LoginRequest,
        carrier: &C,
    ) -> Result<Session, Refusal> {
        let channel = carrier.channel_binding().ok_or(Refusal::ChannelMismatch)?;
        self.sign_in_bound(login, SessionBinding::Channel(channel.clone()))
            .await
    }

    async fn sign_in_bound(
        &mut self,
        login: &LoginRequest,
        binding: SessionBinding,
    ) -> Result<Session, Refusal> {
        let now = (self.clock)();
        // A session nobody presents again would otherwise stay for ever.
        self.sessions.retain(|_, held| now < held.expires_at);
        let parsed = login::parse_request(login).map_err(|e| match e {
            VerifyError::MissingField(name) => Refusal::Malformed(name),
            VerifyError::NotALogin | VerifyError::AudienceMissing => {
                Refusal::Malformed("typ is not a login")
            },
            VerifyError::PgMalformed(_) => Refusal::Malformed("pg is not a labelled principal id"),
            VerifyError::ChannelMalformed => Refusal::Malformed("h is not base64url"),
            VerifyError::ChallengeInvalid => Refusal::ChallengeInvalid,
            VerifyError::InvalidSignature => Refusal::InvalidSignature,
        })?;
        if parsed.audience() != self.config.audience {
            return Err(Refusal::AudienceMismatch);
        }
        if *parsed.pg() != *self.record.pg() {
            return Err(Refusal::Malformed("pg does not name the pinned principal"));
        }
        // The login names the channel it is for: the claim a native client
        // signs, absent from a browser edge's. Checked before the challenge
        // is spent, so a login carried to the wrong channel burns nothing.
        let expected = match &binding {
            SessionBinding::Channel(channel) => Some(channel.as_bytes().to_vec()),
            SessionBinding::Key => None,
        };
        if parsed.channel() != expected.as_deref() {
            return Err(Refusal::ChannelMismatch);
        }
        // The two flows part only here (SPEC 17.2): a login that names a
        // challenge answers it; one that names none is held to the window
        // around this relying party's own clock, and to a single use.
        let challenged = parsed.nonce().is_some() || parsed.challenge().is_some();
        if !challenged && !parsed.in_window(now) {
            return Err(Refusal::OutsideWindow);
        }

        self.require_current(now)?;
        let tmb = parsed.tmb().clone();
        let trust = self.trust(&tmb, now)?;
        let key = self
            .record
            .authorized_key(&tmb, now)
            .ok_or(Refusal::InvalidSignature)?;
        // The contract's one order: the signature first, then the spend, so
        // a junk signature cannot burn a live challenge.
        let verified = parsed.verify(key).map_err(|_| Refusal::InvalidSignature)?;
        // A login that names no challenge is protected by its window alone
        // (SPEC 17.3): neither this relying party nor a server keeps a
        // record of it.
        if challenged {
            let Ok(login::Freshness::Challenge {
                nonce,
                challenge,
                pay,
            }) = verified.freshness()
            else {
                return Err(Refusal::ChallengeInvalid);
            };
            let (nonce, expires) = login::challenge_to_spend(
                self.config.issuer.as_ref(),
                verified.audience(),
                nonce,
                challenge,
                pay,
                now,
            )
            .map_err(|_| Refusal::ChallengeInvalid)?;
            // The spend is durable before the session exists, and a store
            // that cannot say refuses the login.
            match self.pins.spend_challenge(&nonce, expires).await {
                Ok(true) => {},
                Ok(false) => return Err(Refusal::ChallengeInvalid),
                Err(_) => return Err(Refusal::StoreFault),
            }
        }

        let mut raw = [0u8; login::CHALLENGE_BYTES];
        rand::thread_rng().fill_bytes(&mut raw);
        let token = Base64UrlUnpadded::encode_string(&raw);
        let principal = trust.principal.clone();
        let ttl = i64::try_from(self.config.session_ttl.as_secs()).unwrap_or(i64::MAX);
        let expires_at = now.saturating_add(ttl);
        self.sessions.insert(
            token.clone(),
            Held {
                key: tmb.clone(),
                binding: binding.clone(),
                expires_at,
            },
        );
        Ok(Session {
            token,
            principal,
            key: tmb,
            binding,
            trust,
            expires_at,
        })
    }

    /// Whether the session `token` still stands, re-decided from the
    /// current view: its key must still be active in the replayed chain and
    /// the view must still be current.
    ///
    /// # Errors
    ///
    /// The [`Refusal`] that ended it. A session ended by a removed key or a
    /// stale view stays ended: it is dropped, never revived by a later pull.
    pub fn check_session(&mut self, token: &str) -> Result<Trust, Refusal> {
        self.check_session_on(token, None)
    }

    /// [`check_session`](Self::check_session) for a token arriving on
    /// `channel` (`None`: no authenticated channel, as at a browser edge).
    ///
    /// # Errors
    ///
    /// [`Refusal::ChannelMismatch`] for a channel-bound session presented
    /// off its channel (the session stays live); otherwise as
    /// [`check_session`](Self::check_session).
    pub fn check_session_on(
        &mut self,
        token: &str,
        channel: Option<&ChannelBinding>,
    ) -> Result<Trust, Refusal> {
        let Held {
            key,
            binding,
            expires_at,
        } = self.sessions.get(token).ok_or(Refusal::NoSession)?.clone();
        let now = (self.clock)();
        if now >= expires_at {
            self.sessions.remove(token);
            return Err(Refusal::Expired);
        }
        if let SessionBinding::Channel(bound) = &binding
            && channel != Some(bound)
        {
            return Err(Refusal::ChannelMismatch);
        }
        match self.trust(&key, now) {
            Ok(trust) => Ok(trust),
            Err(refusal) => {
                self.sessions.remove(token);
                Err(refusal)
            },
        }
    }

    fn require_current(&self, now: i64) -> Result<Duration, Refusal> {
        let at = self
            .last_pull
            .ok_or(Refusal::Stale(UnmetCurrency::NoPull))?;
        let age = Duration::from_secs(u64::try_from(now - at).unwrap_or(0));
        if age > self.config.pull_age_bound {
            return Err(Refusal::Stale(UnmetCurrency::PullAge {
                age,
                bound: self.config.pull_age_bound,
            }));
        }
        Ok(age)
    }

    /// What the protocol's fork rule (SPEC 15.5-15.8) says against signing
    /// in, over the record's chain and the branches the pulls verified:
    /// [`Refusal::Forked`] while the fork rule cannot choose a branch, [`Refusal::LostBranch`]
    /// when the kept line passes through a commit the record's chain does
    /// not hold, so its keys are those of an abandoned branch. It reads
    /// the chain from one position below the lowest rival, which holds the
    /// same fork state as the whole chain.
    fn fork_refusal(&self) -> Option<Refusal> {
        let Some(lowest) = self.branches.values().map(|h| h.position()).min() else {
            return (self.overflowed || self.unproved).then_some(Refusal::Forked);
        };
        let last = (self.record.tip()?.commits as u64).saturating_sub(1);
        let from =
            usize::try_from(cyphr::fork::assessed_from(Some(lowest), last)).unwrap_or(usize::MAX);
        self.refusal_over(self.record.commits_from(from))
    }

    /// [`fork_refusal`](Self::fork_refusal) over `chain`, the record's
    /// commits from the window's start.
    fn refusal_over(&self, chain: Vec<cyphr::fork::Held>) -> Option<Refusal> {
        if self.overflowed || self.unproved || !self.unplaced.is_empty() {
            return Some(Refusal::Forked);
        }
        let mut held = chain.clone();
        held.extend(self.branches.values().cloned());
        let asserted: Vec<cyphr::fork::Asserted> = self.asserted.iter().cloned().collect();
        let assessed = cyphr::fork::assessment(&held, &asserted);
        if assessed.consensus == cyphr::fork::Consensus::Error {
            return Some(Refusal::Forked);
        }
        assessed
            .forks
            .iter()
            .filter_map(|c| Some((c.sequence, c.kept.as_ref()?)))
            .any(|(at, kept)| {
                chain
                    .iter()
                    .find(|c| c.position() == at)
                    .map(cyphr::fork::Held::id)
                    != Some(kept)
            })
            .then_some(Refusal::LostBranch)
    }

    /// Whether the relying party trusts `key` for the principal now.
    fn trust(&self, key: &Thumbprint, now: i64) -> Result<Trust, Refusal> {
        let pull_age = self.require_current(now)?;
        if let Some(refusal) = self.fork_refusal() {
            return Err(refusal);
        }
        if !self.record.is_principal_active() {
            return Err(Refusal::Forked);
        }
        if !self.record.authorizes(key, now) {
            return Err(Refusal::KeyNotActive);
        }
        let tip = self
            .record
            .tip()
            .ok_or(Refusal::Stale(UnmetCurrency::NoPull))?;
        let anchor = match self.record.anchor() {
            Anchor::GenesisKey(key) => key
                .tmb_tagged()
                .map_err(|_| Refusal::Malformed("the anchor key has no labelled thumbprint"))?
                .to_string(),
            Anchor::GenesisCommit(id) | Anchor::HeldPr(id) => id.clone(),
        };
        Ok(Trust {
            principal: self.record.pg().clone(),
            key: key.clone(),
            tip,
            pull_age,
            principal_now_age: self
                .record
                .latest_now()
                .map(|t| Duration::from_secs(u64::try_from(now - t).unwrap_or(0))),
            warning: Trust::single_peer_warning(&self.answered),
            peers: self.answered.clone(),
            anchor,
        })
    }
}

/// What the store gave back, split into fork evidence (items that name a
/// `kind`) and the resync proofs kept beside it. An item that is not JSON
/// stays with the evidence, where reading it fails closed.
fn split_stored(stored: Vec<Vec<u8>>) -> (Vec<Vec<u8>>, Vec<Box<serde_json::value::RawValue>>) {
    let mut evidence = Vec::new();
    let mut proofs = Vec::new();
    for bytes in stored {
        let item = serde_json::from_slice::<serde_json::Value>(&bytes).ok();
        match (
            item,
            serde_json::from_slice::<Box<serde_json::value::RawValue>>(&bytes),
        ) {
            (Some(item), Ok(raw)) if item.get("kind").is_none() => proofs.push(raw),
            _ => evidence.push(bytes),
        }
    }
    (evidence, proofs)
}

/// A proof in its one stored form, or `None` when it does not parse: what
/// the store keeps and what every membership comparison reads.
fn canonical_of(pop: &serde_json::value::RawValue) -> Option<Vec<u8>> {
    cyphr::resync::parse_resync(pop.get().as_bytes())
        .ok()
        .map(|p| p.to_wire())
}

/// The `(root, signer)` a served proof is identified by.
fn identity_of(pop: &serde_json::value::RawValue) -> Option<cyphr::fork::Asserted> {
    let proof = cyphr::resync::parse_resync(pop.get().as_bytes()).ok()?;
    Some(cyphr::fork::Asserted {
        pr: proof.id().clone(),
        signer: proof.tmb().clone(),
    })
}

/// The unplaced proofs that still decide something: one is settled once a
/// proof that speaks over `held` stands on its root, since both would
/// select the same line. A pair kept as speaking that has since gone silent
/// settles nothing.
fn undecided(
    unplaced: Vec<Box<serde_json::value::RawValue>>,
    asserted: &std::collections::BTreeSet<cyphr::fork::Asserted>,
    held: &[cyphr::fork::Held],
) -> Vec<Box<serde_json::value::RawValue>> {
    unplaced
        .into_iter()
        .filter(|pop| {
            identity_of(pop).is_none_or(|identity| {
                !asserted
                    .iter()
                    .any(|a| a.pr == identity.pr && cyphr::fork::pop_speaks(held, a))
            })
        })
        .collect()
}

/// The URLs of the peers that did not fail, each once, spelt as pinned.
fn answered_urls(report: &PullReport) -> Vec<String> {
    let mut urls: Vec<String> = Vec::new();
    for outcome in &report.peers {
        let normal = outcome.peer.trim_end_matches('/');
        if !matches!(outcome.standing, PeerStanding::Failed(_))
            && !urls.iter().any(|u| u.trim_end_matches('/') == normal)
        {
            urls.push(outcome.peer.clone());
        }
    }
    urls
}

#[cfg(test)]
mod tests {
    use cyphr::fork::Via;
    use test_fixtures::fork::{self, digest, tmb};

    use super::*;
    use crate::gossip::PinError;

    /// A store for the tests of the budget, which never reach it: every call
    /// is a fault.
    struct NoStore;

    fn no_store<T>() -> Result<T, PinError> {
        Err(PinError::Store("these tests keep nothing".to_owned()))
    }

    impl VerifierStore for NoStore {
        async fn pinned(&self, _: &str) -> Result<Option<crate::gossip::Pinned>, PinError> {
            no_store()
        }

        async fn position(
            &self,
            _: &PrincipalGenesis,
        ) -> Result<Option<crate::gossip::Pinned>, PinError> {
            no_store()
        }

        async fn advance(
            &self,
            _: &str,
            _: Option<&crate::gossip::Pinned>,
            _: &crate::gossip::Pinned,
            _: &[u8],
        ) -> Result<(), PinError> {
            no_store()
        }

        async fn forget(&self, _: &str) -> Result<(), PinError> {
            no_store()
        }

        async fn cutoff(&self, _: &Thumbprint) -> Result<Option<cyphr::revoke::Cutoff>, PinError> {
            no_store()
        }

        async fn note_death(
            &self,
            _: &Thumbprint,
            _: cyphr::revoke::Cutoff,
            _: &[u8],
        ) -> Result<(), PinError> {
            no_store()
        }

        async fn accepted(
            &self,
            _: &PrincipalGenesis,
        ) -> Result<Vec<cyphr::fork::Asserted>, PinError> {
            no_store()
        }

        async fn accept(
            &self,
            _: &PrincipalGenesis,
            _: &cyphr::resync::VerifiedResync,
        ) -> Result<(), PinError> {
            no_store()
        }

        async fn forks(&self, _: &PrincipalGenesis) -> Result<Vec<Vec<u8>>, PinError> {
            no_store()
        }

        async fn note_fork(&self, _: &PrincipalGenesis, _: &[u8]) -> Result<(), PinError> {
            no_store()
        }

        async fn fork_overflowed(&self, _: &PrincipalGenesis) -> Result<bool, PinError> {
            no_store()
        }

        async fn note_fork_overflow(&self, _: &PrincipalGenesis) -> Result<(), PinError> {
            no_store()
        }
    }

    impl ChallengeStore for NoStore {
        async fn spend_challenge(&self, _: &str, _: i64) -> Result<bool, PinError> {
            no_store()
        }
    }

    fn relying_party() -> RelyingParty<NoStore> {
        RelyingParty::new(
            &"SHA-256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                .parse()
                .expect("labelled id"),
            Anchor::GenesisCommit("SHA-256:genesis".to_owned()),
            RpConfig {
                audience: "rp.example".to_owned(),
                issuer: {
                    let site = coz::Alg::Ed25519.generate_keypair();
                    std::sync::Arc::new(cyphr::signer::SoftwareSigner::new(
                        site.alg.name(),
                        &site.prv_bytes,
                        &site.pub_bytes,
                        &site.thumbprint,
                    ))
                },
                pull_age_bound: Duration::from_secs(30),
                refresh_interval: Duration::from_secs(10),
                session_ttl: Duration::from_secs(900),
            },
            || 0,
            NoStore,
        )
    }

    fn held(n: usize, signer: &str) -> cyphr::fork::Held {
        fork::held(
            2,
            &format!("commit-{n}"),
            Some("pre"),
            &format!("pr-{n}"),
            vec![tmb(signer)],
            vec![],
            Via::Direct,
        )
    }

    /// The key a kept commit is stored under.
    fn kept_id(label: &str) -> String {
        digest(label).to_string()
    }

    /// A key holder can sign endless rivals at one position. The relying
    /// party keeps a bounded number, none it holds is dropped, and what it
    /// cannot keep is not read as no fork: it refuses sign-in.
    ///
    /// Turns red if the kept set grows with what peers serve, a kept
    /// commit is dropped, or a refused commit leaves sign-in open.
    #[test]
    fn kept_branch_commits_are_bounded_and_overflow_refuses() {
        let mut rp = relying_party();
        let flood: Vec<_> = (0..BRANCH_COMMIT_LIMIT + 50)
            .map(|n| held(n, &format!("key-{n}")))
            .collect();
        rp.keep_branches(&flood, &[]);
        assert_eq!(rp.branches.len(), BRANCH_COMMIT_LIMIT);
        assert!(
            rp.branches.contains_key(&kept_id("commit-0")),
            "the first is kept"
        );
        assert_eq!(rp.refusal_over(Vec::new()), Some(Refusal::Forked));
        rp.keep_branches(&flood[..1], &[]);
        assert_eq!(
            rp.branches.len(),
            BRANCH_COMMIT_LIMIT,
            "a known one is a no-op"
        );
    }

    /// One key holds at most `BRANCH_COMMITS_PER_KEY`, so it cannot starve
    /// another key's rivals of slots.
    ///
    /// Turns red if the per-key quota is not applied.
    #[test]
    fn one_key_cannot_fill_the_budget() {
        let mut rp = relying_party();
        let flood: Vec<_> = (0..BRANCH_COMMIT_LIMIT).map(|n| held(n, "thief")).collect();
        rp.keep_branches(&flood, &[]);
        assert_eq!(rp.branches.len(), BRANCH_COMMITS_PER_KEY);
        rp.keep_branches(&[held(99, "owner")], &[]);
        assert!(rp.branches.contains_key(&kept_id("commit-99")));
    }

    /// A tie at the tip is a live fork whatever else is kept. One key's
    /// rivals at old positions, resolved long ago, fill the relying party's
    /// budget; a second key then forks at the tip, and the relying party
    /// must still refuse (SPEC 15.5): a rival it cannot keep is a fork it
    /// cannot see, and the principal is in Error.
    ///
    /// Turns red if a full budget lets a live fork go unrecorded.
    #[test]
    fn a_full_budget_does_not_hide_a_live_fork() {
        let top = BRANCH_COMMIT_LIMIT as u64 + 2;
        let at = |i: u64| {
            fork::held(
                i,
                &format!("c{i}"),
                i.checked_sub(1).map(|j| format!("p{j}")).as_deref(),
                &format!("p{i}"),
                vec![tmb("owner")],
                vec![],
                Via::Direct,
            )
        };
        let chain: Vec<_> = (0..=top).map(at).collect();
        let old_rival = |i: u64| {
            fork::held(
                i,
                &format!("a{i}"),
                i.checked_sub(1).map(|j| format!("p{j}")).as_deref(),
                &format!("q{i}"),
                vec![tmb(&format!("thief-{i}"))],
                vec![],
                Via::Direct,
            )
        };
        let mut rp = relying_party();
        let old: Vec<_> = (1..=BRANCH_COMMIT_LIMIT as u64).map(old_rival).collect();
        rp.keep_branches(&old, &chain);
        assert_eq!(rp.refusal_over(chain.clone()), None, "resolved long ago");

        rp.keep_branches(
            &[fork::held(
                top,
                "b",
                Some(&format!("p{}", top - 1)),
                "qb",
                vec![tmb("second")],
                vec![],
                Via::Direct,
            )],
            &chain,
        );
        assert!(!rp.overflowed, "the resolved rivals made room");
        assert_eq!(rp.refusal_over(chain), Some(Refusal::Forked));
    }

    /// The relying party stored and compared unplaced proofs as the sender's
    /// raw bytes, so members a sender added were persisted and a proof that
    /// later verified no longer matched its own evidence. An unplaced proof
    /// is kept in its canonical form, whatever extra
    /// members the sender added, so once it can be verified it is the very
    /// bytes its verification writes ([`VerifiedResync::evidence`]) and
    /// keeps its slot.
    #[test]
    fn an_unplaced_proof_is_stored_canonical_and_keeps_its_slot_once_verified() {
        let signer = test_fixtures::kit::Kp::generate();
        let mut sent = test_fixtures::kit::pop_over(&signer, &digest("p1").to_string(), 1);
        sent["extra"] = serde_json::json!(1);
        let sent = serde_json::value::to_raw_value(&sent).expect("raw");
        let stored = canonical_of(&sent).expect("it parses");
        assert!(!String::from_utf8_lossy(&stored).contains("extra"));
        let verified = cyphr::resync::parse_resync(sent.get().as_bytes())
            .expect("parses")
            .verify(&signer.key())
            .expect("verifies");
        assert_eq!(stored, verified.evidence());
    }

    /// An unplaced proof on a rival root stays open while the only proof
    /// kept for that root is by a signer the fork rule has gone silent on,
    /// and is settled once a signer that speaks stands there. Turns red if
    /// any kept proof on the root settles it, as `unverified` once did.
    #[test]
    fn a_silent_signer_does_not_settle_an_unplaced_proof() {
        let root = |i: u8| digest(&format!("p{i}")).to_string();
        let commit = |i: u8, sequence, pre: Option<u8>, introduced: &[&str]| {
            fork::held(
                sequence,
                &format!("c{i}"),
                pre.map(|p| format!("p{p}")).as_deref(),
                &format!("p{i}"),
                vec![tmb(&format!("k{i}"))],
                introduced.iter().map(|k| tmb(k)).collect(),
                Via::Direct,
            )
        };
        // Two rivals over p0; the first introduced `late`, a key the
        // fork point does not hold.
        let held = [
            commit(0, 0, None, &[]),
            commit(1, 1, Some(0), &["late"]),
            commit(2, 1, Some(0), &[]),
        ];
        let unplaced = vec![
            serde_json::value::to_raw_value(&serde_json::json!({
                "pay": {
                    "alg": "ES256", "id": root(1), "now": 1, "tmb": "AAAA",
                    "typ": "cyphr.me/cyphr/resync/create",
                },
                "sig": "AA",
            }))
            .expect("a raw proof"),
        ];
        let asserted = |signer: &str| -> std::collections::BTreeSet<_> {
            [cyphr::fork::Asserted {
                pr: digest("p1"),
                signer: tmb(signer),
            }]
            .into()
        };
        let silent = asserted("late");
        let open = undecided(unplaced.clone(), &silent, &held);
        assert_eq!(open.len(), 1);
        assert_eq!(open[0].get(), unplaced[0].get());
        let speaks = asserted("genesis");
        assert!(undecided(unplaced, &speaks, &held).is_empty());
    }
}
