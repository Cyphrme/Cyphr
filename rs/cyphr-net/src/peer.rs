//! A peer as a principal: pinned by its PG and genesis key, followed over
//! `/patch`, and the authority for the statements the peer signs.
//!
//! A client that pins a bare signing key cannot follow a rotation; one that
//! pins the peer's chain can. [`PeerChain`] holds the peer's own principal,
//! replayed by the core from the pinned genesis, and judges every signed tip
//! against the keys ACTIVE in that chain: never key bytes alone, and a
//! retired key is refused (the pinned-origin, verified-log shape of C2SP
//! `tlog-checkpoint`). A followed patch is compared with the held chain and
//! only the commits past it replay, onto a copy of the held tip, so a failed
//! or hostile follow leaves the held chain as it was (I2).
//!
//! Keys are judged against the held SNAPSHOT: a key the peer retires after
//! the last [`follow`](PeerChain::follow) stays accepted until the caller
//! follows again, and the caller owns that policy.
//! [`PeerChain::verify_tip_following`] re-follows only to admit a key the
//! snapshot lacks, never to retire one. [`PeerChain::verify_tip`] is pure, so
//! a carrier that already holds a statement can verify it without HTTP.

use cyphr::eml::MemoryStorage;
use cyphr::parsed_coz::CozHeader;
use cyphr::principal::{Clock, system_clock};
use cyphr::replay::{
    ActionBundle, Bundle, BundleId, CommitBundle, CommitWire, Refusal, WireBundle, WireError, replay_held,
};
use cyphr::revoke::{
    Cutoff, DeadKeys, ParsedRevoke, RevokeFailure, VerifiedRevoke, parse_naked_revoke,
};
use cyphr::state::TaggedDigest;
use cyphr::{Key, Principal, PrincipalGenesis};
use serde::Deserialize as _;
use serde_json::Value;

use crate::connector::{BindingPolicy, Connector};
use crate::evidence::tagged_pr;
use crate::patch::{
    EntryDefect, PatchFailure, PatchRequest, PeerKey, Statement, Step, fetch_patch, replay_order,
    verify_authenticated_envelope,
};
use crate::report::TipReport;

/// The wire version of the response envelope a tip arrives in.
const ENVELOPE_VERSION: u64 = 1;

/// Why a peer chain was not followed, or a peer statement not accepted.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PeerFailure {
    /// The pinned PG does not derive from the pinned genesis key, so the
    /// key does not root the chain the PG names; nothing is adopted.
    #[error("pinned pg {pg} does not derive from the pinned genesis key (derives {derived})")]
    PinMismatch {
        /// The PG the caller pinned.
        pg: PrincipalGenesis,
        /// The PG the pinned genesis key actually derives.
        derived: String,
    },
    /// The peer's chain does not extend the held one: it diverges at
    /// `index`, the first patch entry (a commit, or an action-only bundle)
    /// whose replayed identity differs.
    #[error("the peer's chain diverges from the held chain at entry {index}")]
    Fork {
        /// The zero-based position of the first differing entry.
        index: usize,
    },
    /// The peer offered fewer entries than are already held, every one of
    /// them agreeing with the held chain: a stale or rolled-back peer.
    #[error("the peer offered {offered} entries but {held} are held")]
    Behind {
        /// Entries held.
        held: usize,
        /// Entries offered.
        offered: usize,
    },
    /// The statement's signing key is not active in the held chain: never
    /// in it, or retired since.
    #[error("signing key {tmb} is not active in the held peer chain")]
    KeyNotActive {
        /// The signing key the statement names, as claimed (unverified).
        tmb: String,
    },
    /// The `/patch` fetch failed or its envelope was refused.
    #[error("patch: {0}")]
    Patch(#[from] PatchFailure),
    /// The log the peer stated was contradicted by the commits it covered
    /// replaying to another log than it stated.
    #[error("extension proof: {0}")]
    Extension(#[from] crate::extension::ExtensionFailure),
    /// A patch entry could not be decoded.
    #[error("patch entry {index} is undecodable: {defect:?}")]
    Entry {
        /// The entry's position in the patch.
        index: usize,
        /// Why it could not be decoded.
        defect: EntryDefect,
    },
    /// A commit in the patch is not the shape a coz commit has.
    #[error("commit {commit} is malformed: {what}")]
    Malformed {
        /// The commit's position in the patch.
        commit: usize,
        /// What is wrong with it.
        what: &'static str,
    },
    /// An embedded principal a commit's signer may belong to was not
    /// reached within the follow's budget. Not a refusal of the peer's chain:
    /// nothing is judged, and the pull is tried again.
    #[error("commit {commit} needs an embedded principal the follow did not reach")]
    Unresolved {
        /// The commit's position in the patch.
        commit: usize,
    },
    /// The core refused a commit on replay from the pinned genesis.
    #[error("commit {commit} fails replay from the pinned genesis: {source}")]
    Replay {
        /// The commit's position in the patch.
        commit: usize,
        /// The core's refusal.
        source: cyphr::Error,
    },
    /// The verifier's anchor is a genesis commit id, and the chain the peer
    /// served opens with a different commit.
    #[error("the served genesis commit is not the anchored one")]
    AnchorMismatch,
    /// The chain the peer served, replayed from the anchor, is not the
    /// principal asked about.
    #[error("the served chain does not derive the requested principal {id}")]
    PrincipalMismatch {
        /// The principal the verifier asked for.
        id: PrincipalGenesis,
    },
    /// A statement-triggered follow came inside the configured interval of
    /// the previous fetch from this peer, so nothing was fetched.
    #[error("the peer was fetched recently; a statement may follow again in {retry_after_secs}s")]
    FetchTooSoon {
        /// Seconds until the next statement-triggered follow is allowed.
        retry_after_secs: u64,
    },
    /// The peer's patch is longer than the configured cap; nothing was
    /// replayed.
    #[error("the peer offered {offered} entries, over the cap of {cap}")]
    PatchTooLarge {
        /// Entries offered.
        offered: usize,
        /// The cap.
        cap: usize,
    },
    /// The statement's signing key has a verified naked revoke (SPEC 6.4)
    /// and the statement is not before it.
    #[error("signing key {tmb} carries a verified naked revoke")]
    KeyRevoked {
        /// The revoked signing key.
        tmb: String,
    },
    /// A served naked revoke did not verify.
    #[error("naked revoke: {0}")]
    Revoke(#[from] RevokeFailure),
    /// The tip's envelope or signature was refused.
    #[error("tip: {0}")]
    Tip(PatchFailure),
    /// Two URLs of one principal were offered in a pull: the second is not
    /// a second witness.
    #[error("peer {dropped} is {pg}, already in this pull as {kept}")]
    SamePrincipal {
        /// The principal both URLs are pinned to.
        pg: PrincipalGenesis,
        /// The URL that stands.
        kept: String,
        /// The URL refused.
        dropped: String,
    },
    /// The pin refused the peer: its position, its identity, a statement's
    /// date, or the store.
    #[error("pin: {0}")]
    Pin(#[from] crate::gossip::PinError),
    /// The peer signed a tip naming a commit that its own served chain
    /// does not hold at that position.
    #[error("the peer's signed tip names {commit_id} at {sequence}, which its chain does not hold")]
    TipNotInChain {
        /// The position the signed tip names.
        sequence: u64,
        /// The commit id the signed tip names there.
        commit_id: String,
    },
}

/// How much a peer may make the client fetch and replay.
///
/// The defaults bound a hostile or merely chatty peer: an unverified
/// statement naming an unknown key can cost one full `/patch` fetch per
/// minute (a legitimate rotation is learned within that minute), and a
/// patch is refused past 10 000 entries (replay is the cost, and a chain of
/// that length is far beyond any principal's expected history).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerLimits {
    /// Seconds that must pass between statement-triggered follows
    /// ([`PeerChain::verify_tip_following`]) of one peer.
    pub min_follow_interval_secs: u64,
    /// Most patch entries one follow replays.
    pub max_patch_entries: usize,
}

impl Default for PeerLimits {
    fn default() -> Self {
        Self {
            min_follow_interval_secs: 60,
            max_patch_entries: 10_000,
        }
    }
}

/// The extent of a held peer chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldTip {
    /// Commits held; zero for a chain not yet followed.
    pub commits: usize,
    /// The tip Principal Root.
    pub pr: TaggedDigest,
}

/// The state a pin is in: a verified root to follow from, or a refusal
/// that every later call repeats.
enum Pin {
    Held(Box<Principal<MemoryStorage>>),
    Mismatch {
        pg: PrincipalGenesis,
        derived: String,
    },
}

/// A peer principal the client holds: the chain replayed so far, from a
/// pinned PG and genesis key.
pub struct PeerChain {
    pg: PrincipalGenesis,
    pin: Pin,
    /// The identity of every bundle the held chain replayed, in order,
    /// action-only bundles included, so a follow can compare them all.
    bundles: Vec<BundleId>,
    /// Whether a follow has ever completed. A bare pin holds only the
    /// genesis key, which is key bytes and not yet a chain.
    followed: bool,
    /// The verifier's time source: replays the chain and times the
    /// follow interval, so a wasm host can inject one (the default clock
    /// reads 0 there).
    clock: Clock,
    limits: PeerLimits,
    /// The clock reading at the latest fetch, for the follow interval.
    last_fetch: Option<i64>,
    /// Keys with a verified naked revoke, by thumbprint, and each key's
    /// cutoff: this verifier's clock when it accepted the first revoke of
    /// the key. A naked revoke mutates no chain (SPEC 6.4), so it is held
    /// beside the chain and outlives every follow.
    dead: DeadKeys,
}

impl PeerChain {
    /// Pin a peer by its PG and its genesis key.
    ///
    /// Infallible: a pin whose PG the key does not derive is held as a
    /// refusal, so [`follow`](Self::follow) and every verification report
    /// [`PeerFailure::PinMismatch`] and trust nothing.
    ///
    /// The pin is a single genesis key. A peer whose genesis commit
    /// creates further keys derives its PG from the whole key set, so the
    /// genesis key alone cannot match it: such a peer can never be pinned
    /// and fails closed with `PinMismatch`.
    #[must_use]
    pub async fn pin(pg: &PrincipalGenesis, genesis: Key) -> Self {
        let pin = match Principal::implicit(genesis.clone()).await {
            Ok(principal) => match principal.implicit_pg() {
                Ok(derived) if derived == *pg => Pin::Held(Box::new(principal)),
                Ok(derived) => Pin::Mismatch {
                    pg: pg.clone(),
                    derived: derived.to_string(),
                },
                Err(err) => Pin::Mismatch {
                    pg: pg.clone(),
                    derived: format!("underivable: {err}"),
                },
            },
            Err(err) => Pin::Mismatch {
                pg: pg.clone(),
                derived: format!("underivable: {err}"),
            },
        };
        Self {
            pg: pg.clone(),
            pin,
            bundles: Vec::new(),
            followed: false,
            clock: system_clock,
            limits: PeerLimits::default(),
            last_fetch: None,
            dead: DeadKeys::default(),
        }
    }

    /// Use `clock` for every replay and for the follow interval, instead of
    /// the system clock.
    #[must_use]
    pub fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        if let Pin::Held(chain) = &mut self.pin {
            chain.set_clock(clock);
        }
        self
    }

    /// Replace the default [`PeerLimits`].
    #[must_use]
    pub fn with_limits(mut self, limits: PeerLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Record a naked revoke served by anyone, after verifying that the key
    /// it names signed it. Every Coz-valid revoke is accepted, whatever its
    /// `now` or `rvk`: the key's cutoff is this verifier's own clock at the
    /// first revoke of it accepted (SPEC 14.12: a statement is judged by
    /// the current `now`, not `rvk`; the key stops at the witness's receipt
    /// time), and a later revoke of the key
    /// changes nothing. From then on a statement by that key dated at or
    /// after the cutoff is refused ([`PeerFailure::KeyRevoked`]), as is the
    /// key for [`active_key`](Self::active_key), which carries no statement
    /// time. A statement dated before the cutoff is history and stands.
    ///
    /// # Errors
    ///
    /// [`PeerFailure::Revoke`] when the envelope does not verify.
    pub fn observe_naked_revoke(&mut self, envelope: &[u8]) -> Result<VerifiedRevoke, PeerFailure> {
        let revoke = parse_naked_revoke(envelope).and_then(ParsedRevoke::verify)?;
        self.dead.note(revoke.tmb(), Cutoff((self.clock)()));
        Ok(revoke)
    }

    /// Refuse `tmb` when it has a verified naked revoke and the statement
    /// (`now`, or unknown) is not before the key's cutoff.
    fn refuse_dead(&self, tmb: &coz::Thumbprint, now: Option<i64>) -> Result<(), PeerFailure> {
        if self.dead.stops(tmb, now) {
            return Err(PeerFailure::KeyRevoked { tmb: tmb.to_b64() });
        }
        Ok(())
    }

    fn chain(&self) -> Result<&Principal<MemoryStorage>, PeerFailure> {
        match &self.pin {
            Pin::Held(chain) => Ok(chain),
            Pin::Mismatch { pg, derived } => Err(PeerFailure::PinMismatch {
                pg: pg.clone(),
                derived: derived.clone(),
            }),
        }
    }

    /// The pinned PG.
    #[must_use]
    pub fn pg(&self) -> &PrincipalGenesis {
        &self.pg
    }

    /// The key of the held chain that may sign for the peer principal now:
    /// the core's own answer ([`Principal::authorize`]) at this chain's
    /// clock, and no verified naked revoke whose cutoff stops the verifier's
    /// clock ([`Cutoff::stops`]). A peer's statement is live, asked for and
    /// judged now, so the date it states never decides (SPEC 6.4, 15.9).
    pub(crate) fn signing_key(&self, tmb: &coz::Thumbprint) -> Result<&Key, PeerFailure> {
        self.refuse_dead(tmb, Some((self.clock)()))?;
        let chain = self.chain()?;
        // A bare pin holds only the genesis key and no genesis commit, so
        // the core has no history to authorize from yet.
        let key = if self.followed {
            chain.authorize(tmb, (self.clock)()).ok()
        } else {
            chain.active_keys().find(|k| k.tmb() == tmb)
        };
        key.ok_or_else(|| PeerFailure::KeyNotActive { tmb: tmb.to_b64() })
    }

    /// Verify a signed statement of the peer: its signer must be a key the
    /// held chain lets sign ([`signing_key`](Self::signing_key)) and the
    /// statement must name that key and verify under it, by the core's one
    /// signature rule. Returns the signer and the date it states, if any.
    ///
    /// `received` is the statement's pay as received when the caller read it
    /// from bytes ([`received_statement_pay`](crate::patch::received_statement_pay)),
    /// the bytes the signature covers; `None` checks the pay as parsed.
    pub(crate) fn verify_statement(
        &self,
        coz: &coz::CozJson,
        received: Option<&[u8]>,
    ) -> Result<(coz::Thumbprint, Option<i64>), PeerFailure> {
        let refused = || PeerFailure::Tip(PatchFailure::EnvelopeUnsignedOrMisSigned);
        let pay: coz::Pay = serde_json::from_value(coz.pay.clone()).map_err(|_| refused())?;
        let tmb = pay.tmb.ok_or_else(refused)?;
        let key = self.signing_key(&tmb)?;
        let bytes = match received {
            Some(received) => received.to_vec(),
            None => serde_json::to_vec(&coz.pay).map_err(|_| refused())?,
        };
        cyphr::parsed_coz::verify_signed(&bytes, &coz.sig, key)
            .map(drop)
            .map_err(|_| refused())?;
        Ok((tmb, pay.now))
    }

    /// Every key the held chain ever held, once each.
    pub(crate) fn ever_held_keys(&self) -> Vec<TaggedDigest> {
        self.chain()
            .map_or_else(|_| Vec::new(), |c| c.ever_held_tagged())
    }

    /// How many commits the held chain has.
    pub(crate) fn height(&self) -> u64 {
        self.chain().map_or(0, |chain| chain.commit_count() as u64)
    }

    /// The Principal Root after the commit at `position`.
    pub(crate) fn pr_at(&self, position: u64) -> Option<cyphr::PrincipalRoot> {
        let index = usize::try_from(position).ok()?;
        self.chain()
            .ok()?
            .commit_at(index)
            .map(|commit| commit.pr().clone())
    }

    /// The held chain's ACTIVE key with thumbprint `tmb`, for a transport
    /// or sign-on layer that verifies a statement of its own against the
    /// peer chain without HTTP. Judged against the held snapshot, like every
    /// verification here.
    ///
    /// # Errors
    ///
    /// [`PeerFailure::KeyNotActive`] when no active key has that
    /// thumbprint (never held, or revoked or replaced);
    /// [`PeerFailure::KeyRevoked`] when it has a verified naked revoke;
    /// [`PeerFailure::PinMismatch`] for a refused pin.
    pub fn active_key(&self, tmb: &coz::Thumbprint) -> Result<&Key, PeerFailure> {
        self.signing_key(tmb)
    }

    /// How far the held chain reaches: its commit count and tip PR.
    ///
    /// # Errors
    ///
    /// [`PeerFailure::PinMismatch`] for a refused pin; [`PeerFailure::Replay`]
    /// if the core cannot render the tip PR.
    pub fn held_tip(&self) -> Result<HeldTip, PeerFailure> {
        let chain = self.chain()?;
        let commits = chain.commits().count();
        let pr = tagged_pr(chain).map_err(|source| PeerFailure::Replay {
            commit: commits,
            source,
        })?;
        Ok(HeldTip { commits, pr })
    }

    /// Fetch the peer's full chain and extend the held one with it.
    ///
    /// The patch carries no anchor: the held chain must be a prefix of it,
    /// compared by the coz digests of each bundle, and the commits past it
    /// are replayed by the core onto a copy of the held tip, which is what
    /// authenticates them (the patch's own statement is not consulted).
    /// The held chain changes only when the whole patch verifies and
    /// extends it.
    ///
    /// # Errors
    ///
    /// [`PeerFailure::PinMismatch`] for a refused pin; [`PeerFailure::Patch`]
    /// or [`PeerFailure::Entry`] for a fetch or decode failure;
    /// [`PeerFailure::Replay`] or [`PeerFailure::Malformed`] when the core
    /// refuses a commit; [`PeerFailure::Fork`] when the patch diverges from
    /// the held chain; [`PeerFailure::Behind`] when it is shorter.
    pub async fn follow<C: Connector>(&mut self, connector: &C) -> Result<(), PeerFailure> {
        self.chain()?;
        let patch = fetch_patch(
            connector,
            &PatchRequest {
                pg: &self.pg,
                anchor: None,
            },
            BindingPolicy::NotRequired,
            None,
        )
        .await?;
        if patch.entries.len() > self.limits.max_patch_entries {
            return Err(PeerFailure::PatchTooLarge {
                offered: patch.entries.len(),
                cap: self.limits.max_patch_entries,
            });
        }

        // Every offered bundle is decoded, but only those past the held
        // chain are replayed: the held prefix was verified when it was
        // taken, and the coz digests the offered bundles carry bind their
        // signed content, so a prefix with the same digests is the same
        // history. The replay continues from the held tip, not genesis.
        let mut offered_commits: Vec<(usize, &CommitBundle)> =
            Vec::with_capacity(patch.entries.len());
        let mut offered_actions: Vec<(usize, ActionBundle)> = Vec::new();
        // A server serves data actions as action-only bundles beside the
        // commits, never among them; each is judged at its own `now` once
        // the commits are in.
        for step in replay_order(0, &patch.entries, &patch.actions) {
            match step {
                Step::Commit(index, entry) => {
                    let commit = entry
                        .bundle
                        .as_ref()
                        .map_err(|defect| defect_failure(index, *defect))?;
                    // The full chain is asked for, so an entry's own
                    // sequence is its position.
                    if entry.sequence != index as u64 {
                        return Err(PeerFailure::Entry {
                            index,
                            defect: EntryDefect::SequenceMismatch,
                        });
                    }
                    offered_commits.push((index, commit.decoded()));
                },
                Step::Actions(a) => {
                    let index = patch.entries.len();
                    let blobs = a
                        .blobs
                        .clone()
                        .map_err(|defect| PeerFailure::Entry { index, defect })?;
                    match decode_entry(&WireBundle::actions(blobs))
                        .map_err(|refusal| entry_failure(index, refusal))?
                    {
                        Bundle::Actions(actions) => offered_actions.push((index, actions)),
                        Bundle::Commit(_) => {
                            return Err(PeerFailure::Malformed {
                                commit: index,
                                what: "an action bundle holds a transaction",
                            });
                        },
                    }
                },
            }
        }
        // Commits and action-only bundles are two sequences: an action holds
        // no chain position, so a peer that grows after an action was held
        // must not have the action compared against its next commit.
        let (held_commits, held_actions): (Vec<&BundleId>, Vec<&BundleId>) =
            self.bundles.iter().partition(|h| h.tr.is_some());
        let same =
            |held: &BundleId, offered: Vec<&coz::Czd>| !offered.into_iter().eq(held.czds.iter());
        if let Some((index, _)) = held_commits
            .iter()
            .zip(&offered_commits)
            .find(|(h, (_, o))| same(h, o.cozies().map(|c| c.czd()).collect()))
            .map(|(_, o)| o)
        {
            return Err(PeerFailure::Fork { index: *index });
        }
        if let Some((index, _)) = held_actions
            .iter()
            .zip(&offered_actions)
            .find(|(h, (_, o))| same(h, o.actions().iter().map(|c| c.czd()).collect()))
            .map(|(_, o)| o)
        {
            return Err(PeerFailure::Fork { index: *index });
        }
        if offered_commits.len() < held_commits.len() || offered_actions.len() < held_actions.len()
        {
            return Err(PeerFailure::Behind {
                held: self.bundles.len(),
                offered: offered_commits.len() + offered_actions.len(),
            });
        }
        let mut candidate = self
            .chain()?
            .fork()
            .await
            .map_err(|source| PeerFailure::Replay { commit: 0, source })?;
        candidate.set_clock(self.clock);
        let mut offered = self.bundles.clone();
        let refuse = |index: usize, e: cyphr::replay::ReplayError| {
            entry_failure(index, EntryRefusal::Replay(e.source))
        };
        for (index, commit) in offered_commits.into_iter().skip(held_commits.len()) {
            offered.push(
                replay_held(&mut candidate, commit)
                    .await
                    .map_err(|e| refuse(index, e))?,
            );
        }
        for (index, actions) in offered_actions.into_iter().skip(held_actions.len()) {
            offered.push(
                replay_held(&mut candidate, &actions)
                    .await
                    .map_err(|e| refuse(index, e))?,
            );
        }

        self.pin = Pin::Held(Box::new(candidate));
        self.bundles = offered;
        self.followed = true;
        Ok(())
    }

    /// Verify a signed `/tip` envelope against the keys active in the held
    /// chain snapshot. `pg` is the principal the tip is about (not
    /// the peer's own).
    ///
    /// A key the peer retired after the last [`follow`](Self::follow) is
    /// still active in the snapshot and still accepted; call `follow` to
    /// learn of the retirement.
    ///
    /// # Errors
    ///
    /// [`PeerFailure::KeyNotActive`] when the signing key is not active in
    /// the held chain; [`PeerFailure::KeyRevoked`] when it has a verified
    /// naked revoke whose cutoff is at or before the statement's `now`;
    /// [`PeerFailure::Tip`] for any other refusal of the envelope;
    /// [`PeerFailure::PinMismatch`] for a refused pin.
    pub fn verify_tip(
        &self,
        body: &Value,
        pg: &PrincipalGenesis,
    ) -> Result<TipReport, PeerFailure> {
        self.chain()?;
        let found = body.get("v").and_then(Value::as_u64).unwrap_or(0);
        if found != ENVELOPE_VERSION {
            return Err(PeerFailure::Tip(PatchFailure::UnsupportedVersion {
                found,
                supported: ENVELOPE_VERSION,
            }));
        }
        let Some(Statement::Signed(coz)) = body
            .get("statement")
            .and_then(|s| Statement::deserialize(s).ok())
        else {
            return Err(PeerFailure::Tip(PatchFailure::EnvelopeUnsignedOrMisSigned));
        };
        let header = CozHeader::parse(&coz.pay)
            .map_err(|_| PeerFailure::Tip(PatchFailure::EnvelopeUnsignedOrMisSigned))?;
        let tmb = header.tmb;
        let key = self.signing_key(&tmb)?;
        let authority = PeerKey {
            alg: key.signing_alg(),
            pub_key: key.pub_key().to_vec(),
        };
        verify_authenticated_envelope(body, &authority, pg).map_err(PeerFailure::Tip)
    }

    /// [`verify_tip`](Self::verify_tip), following the peer first when the
    /// held chain cannot yet vouch: the chain was never followed (a bare
    /// pin is key bytes, not a chain) or the signing key is not active in
    /// it (the peer may have rotated). At most one fetch: following cannot
    /// conjure a key, so a key the followed chain still lacks stays refused.
    ///
    /// This admits keys; it does not retire them. On a chain already
    /// followed, a key the snapshot still holds verifies without a fetch
    /// even if the peer has since retired it; re-follow policy is the
    /// caller's.
    ///
    /// # Errors
    ///
    /// As [`verify_tip`](Self::verify_tip) and [`follow`](Self::follow).
    pub async fn verify_tip_following<C: Connector>(
        &mut self,
        connector: &C,
        body: &Value,
        pg: &PrincipalGenesis,
    ) -> Result<TipReport, PeerFailure> {
        let needs_follow = !self.followed
            || matches!(
                self.verify_tip(body, pg),
                Err(PeerFailure::KeyNotActive { .. })
            );
        if !needs_follow {
            return self.verify_tip(body, pg);
        }
        // The body is unverified, so what it can cost is bounded: one
        // follow per interval, however many bodies arrive, a failed fetch
        // included.
        if let Some(last) = self.last_fetch {
            let elapsed = u64::try_from((self.clock)().saturating_sub(last)).unwrap_or(0);
            let interval = self.limits.min_follow_interval_secs;
            if elapsed < interval {
                return Err(PeerFailure::FetchTooSoon {
                    retry_after_secs: interval - elapsed,
                });
            }
        }
        // Counted before the fetch: a fetch that fails still cost the peer.
        // Only statement-triggered fetches spend the budget; a caller's own
        // `follow` is its policy, not an unverified peer's demand.
        self.last_fetch = Some((self.clock)());
        self.follow(connector).await?;
        self.verify_tip(body, pg)
    }
}

/// Why a fetched entry did not replay: its wire form is malformed, or the
/// core refused it.
pub(crate) enum EntryRefusal {
    /// A static description of the wire defect.
    Malformed(&'static str),
    /// The core's refusal, from decoding the pay header or from replay.
    Replay(cyphr::Error),
}

/// Decode one entry's bundle and replay it onto `principal` through the
/// core's one replay entry point, returning the bundle's identity. Shared
/// by [`PeerChain::follow`] and the evidence verifier, so a fetched entry
/// means one thing on both.
/// Decode one entry's bundle, as a defect of its wire form or the core's
/// refusal of its pay header.
pub(crate) fn decode_entry(bundle: &WireBundle) -> Result<Bundle, EntryRefusal> {
    bundle.decode().map_err(|e| match e.error {
        // A pay header the core refuses is the core's refusal here, where
        // the classifier calls it malformed: a peer's entry names it.
        WireError::Header(source) => EntryRefusal::Replay(source),
        other => match other.refusal() {
            Refusal::Protocol(source) => EntryRefusal::Replay(source),
            Refusal::Malformed(defect) => EntryRefusal::Malformed(malformed_text(&defect)),
        },
    })
}

/// What a peer is told of a wire defect the classifier calls malformed. The
/// defects `refusal` classes as protocol (and `Header`, taken by its own
/// arm) never reach it.
fn malformed_text(defect: &WireError) -> &'static str {
    match defect {
        WireError::NotJson => "blob is not JSON",
        WireError::MissingPay => "no pay",
        WireError::BadSig => "sig is not base64url",
        WireError::KeyFields => "a key is malformed",
        WireError::Misplaced => "a coz is in the wrong part of the bundle",
        WireError::EmptyTransaction => "a transaction holds no coz",
        WireError::Rider => "a commit carries data actions",
        WireError::EmptyBundle => "the bundle holds no coz",
        WireError::StrayKeys => "an action-only bundle carries keys",
        WireError::MissingKey
        | WireError::CzdMismatch
        | WireError::CadMismatch
        | WireError::StrayKey { .. }
        | WireError::DuplicateKeyEntry { .. }
        | WireError::Protocol(_)
        | WireError::Header(_)
        | WireError::Key(_)
        | WireError::Shape(_) => "malformed coz",
    }
}

/// The failure a defective commit entry is, at chain position `index`: a
/// shape refusal is the core's own error, as its replay gave it.
pub(crate) fn defect_failure(index: usize, defect: EntryDefect) -> PeerFailure {
    match defect {
        EntryDefect::Shape(shape) => PeerFailure::Replay {
            commit: index,
            source: shape.into(),
        },
        EntryDefect::NoBlobsArray
        | EntryDefect::BadBlobEncoding
        | EntryDefect::EmptyBlobs
        | EntryDefect::Rider
        | EntryDefect::NoSequence
        | EntryDefect::SequenceMismatch => PeerFailure::Entry { index, defect },
    }
}

/// The failure an entry's refusal is, at chain position `index`.
pub(crate) fn entry_failure(index: usize, refusal: EntryRefusal) -> PeerFailure {
    match refusal {
        EntryRefusal::Malformed(what) => PeerFailure::Malformed {
            commit: index,
            what,
        },
        EntryRefusal::Replay(cyphr::Error::EmbedUnresolved) => {
            PeerFailure::Unresolved { commit: index }
        },
        EntryRefusal::Replay(source) => PeerFailure::Replay {
            commit: index,
            source,
        },
    }
}

pub(crate) async fn replay_entry(
    principal: &mut Principal<MemoryStorage>,
    commit: &CommitWire,
) -> Result<BundleId, EntryRefusal> {
    replay_held(principal, commit.decoded())
        .await
        .map_err(|e| EntryRefusal::Replay(e.source))
}
