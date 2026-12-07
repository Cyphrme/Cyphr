//! Embedded principals at default weight (SPEC be0663f §10.3, §10.5, §10.7).
//!
//! An embedded principal B sits in A's Key Tree as one digest leaf, B's PR
//! or PG, inserted by `cyphr/AT/KT/nonce/create`: an embedding is a digest
//! like a nonce, indistinguishable from one until the client reveals it
//! (10.1). At the default weight of one it is one member of A's KR, so
//! below Level 5 (no rules) any key B authorizes may sign for A.
//!
//! Authorization is transitive and conjunctive at every hop (10.3, 10.5):
//! the signer is an active key of B at the tip the verifier holds for B, or
//! a key B's own members authorize in turn, and each digest on the way is
//! in the Key Tree of the principal that embeds it when the coz is applied.
//! A key a member has removed is refused by the tip a new submission is
//! judged by, whatever `now` it claims; a member in `Error` makes everything
//! that passes through it `EmbeddedErrored`. The walk stops at the point of
//! cycle (10): a member that is a principal already on the walk contributes
//! nothing through that edge, and that, with views that are owned and
//! finite, ends every walk. There is no depth. A followed tip is retrieved
//! for a member at every depth, within one budget of visits per
//! [`follow_embedded`](crate::Principal::follow_embedded); a member the
//! budget did not reach is [`Error::EmbedUnresolved`], a signer that cannot
//! be resolved now, never a refusal.
//!
//! Only PG and PR follow a tip (10.7; the "AR" of 10.3 is an editorial
//! error the spec author acknowledged). The verifier reveals a KT digest as
//! an embedded principal with [`Tracking::Follow`], the default, or
//! force-pins it to a state it holds with [`Tracking::Pin`]. Retrieval goes
//! through [`TipSource`], so the core reaches no network and reads no clock
//! for a tip: the source states when it pulled. A digest never revealed is
//! opaque: nothing is retrieved for it and it authorizes nothing, as a pin
//! to an unknown state would. A pinned member is static at every depth: it
//! and what it holds are never retrieved again.
//!
//! Verdicts do not change after the fact: a newer tip is consulted for the
//! cozies verified after it arrives, and the commits A already holds are
//! never judged again. History being replayed is the exception that proves
//! it: a commit already admitted is judged by the key history each member
//! showed at the commit's own `now`, a new submission by that and the tip.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;

use coz::Thumbprint;

use crate::error::{Error, Result};
use crate::key::Key;
use crate::nonce::NonceLevel;
use crate::principal::PrincipalState;
use crate::state::{PrincipalRoot, StateDigest as _, TaggedDigest};

/// The members one [`follow_embedded`](crate::Principal::follow_embedded)
/// visits when the caller sets no budget: each visit, retrieved or
/// remembered, costs one, so the walk over a graph of shared members is
/// bounded by it whatever the sources answer. SPEC 10 sets no depth; how
/// much to spend is a service's policy.
pub const DEFAULT_BUDGET: usize = 256;

/// Whether a key is judged by the member's tip or by its history at a
/// `now`: the one rule the commit path and the data-action path share.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Mode {
    /// By the tip the verifier holds.
    Tip,
    /// By the key history at this `now` (SPEC 6.5).
    At(i64),
    /// By both: a key must be valid at the tip and at this `now`.
    Both(i64),
}

/// What a verifier holds of an embedded principal B: B's state replayed to
/// a tip, when the verifier pulled it, and what else the source verified
/// about B (naked revokes, a fork).
#[derive(Debug, Clone)]
pub struct Tip {
    state: PrincipalState,
    revoked: BTreeSet<String>,
    errored: bool,
    pulled_at: i64,
}

impl Tip {
    /// B's `state` (a [`Principal`](crate::Principal) derefs to it) as
    /// pulled at `pulled_at`: Unix seconds, the verifier's own clock at the
    /// pull.
    #[must_use]
    pub fn new(state: &PrincipalState, pulled_at: i64) -> Self {
        Self {
            state: state.clone(),
            revoked: BTreeSet::new(),
            errored: false,
            pulled_at,
        }
    }

    /// Keys the source saw revoked by a verified naked revoke (SPEC 6.4):
    /// inactive in B from then on, though B's chain does not show it yet.
    /// Thumbprints are base64url, as the revokes carry them.
    #[must_use]
    pub fn with_revoked<'a>(mut self, tmbs: impl IntoIterator<Item = &'a str>) -> Self {
        self.revoked.extend(tmbs.into_iter().map(str::to_owned));
        self
    }

    /// Reveal every Key Tree digest of B as an embedded principal to follow
    /// (SPEC 10.7), so B's own members are retrieved with B. A digest that
    /// names no principal is a nonce and stays harmless; one B had pinned
    /// is followed from now on.
    #[must_use]
    pub fn following_kt(mut self) -> Self {
        self.state.follow_every_kt_digest();
        self
    }

    /// Pin B's member `member` (tagged `ALG:digest`) to `tip`, as B's own
    /// replay judged a commit against it.
    ///
    /// # Errors
    ///
    /// `MalformedPayload` if `member` is not a tagged digest;
    /// `StateMismatch` if `tip` is not a state of `member`.
    pub fn with_pinned_member(mut self, member: &str, tip: Tip) -> Result<Self> {
        let id: TaggedDigest = member.parse().map_err(|_| Error::MalformedPayload)?;
        self.state
            .embedded_mut()
            .reveal(id, Tracking::Pin(Box::new(tip)))?;
        Ok(self)
    }

    /// Mark B as in `Error` (SPEC 11.1): the source found a fork.
    #[must_use]
    pub fn in_error(mut self) -> Self {
        self.errored = true;
        self
    }

    /// When the verifier pulled this tip.
    #[must_use]
    pub fn pulled_at(&self) -> i64 {
        self.pulled_at
    }

    /// The newest `now` in B's chain at this tip.
    #[must_use]
    pub fn newest_now(&self) -> i64 {
        self.state.latest_timestamp
    }

    /// Whether B is in `Error`.
    #[must_use]
    pub fn is_errored(&self) -> bool {
        self.errored
    }

    /// Whether this tip is a state of the principal `member` names: B's PG,
    /// or a PR B has held, under the member's algorithm.
    #[must_use]
    pub fn names(&self, member: &TaggedDigest) -> bool {
        let same = |d: Option<&[u8]>| d == Some(member.as_bytes());
        self.state.pg().is_some_and(|pg| same(pg.get(member.alg())))
            || self
                .state
                .held_prs
                .iter()
                .any(|pr| same(pr.get(member.alg())))
    }

    /// The principal this tip is a state of, named by the first PR it held:
    /// the genesis PR, which no other chain shares.
    fn origin(&self) -> Option<&PrincipalRoot> {
        self.state.held_prs.iter().next()
    }

    /// B's own key `tmb`, judged per `mode`: `None` if `tmb` was never a
    /// key of B (or, at `now`, not one B's history knows).
    fn own(&self, tmb: &Thumbprint, mode: Mode) -> Option<Result<&Key>> {
        match mode {
            Mode::Both(now) => match (self.own(tmb, Mode::Tip), self.own(tmb, Mode::At(now))) {
                (Some(Ok(key)), Some(Ok(_))) => Some(Ok(key)),
                (Some(Err(e)), _) | (_, Some(Err(e))) => Some(Err(e)),
                // Only a principal with no commit yet holds a key its key
                // history does not know; it has no history to judge by.
                (Some(Ok(key)), None) => Some(Ok(key)),
                (None, _) => None,
            },
            Mode::At(now) => {
                if self.revoked.contains(&tmb.to_b64()) {
                    return Some(Err(Error::KeyRevoked));
                }
                self.state.key_timeline.authorize(tmb, now)
            },
            Mode::Tip => {
                let b64 = tmb.to_b64();
                if self.revoked.contains(&b64) || self.state.ever_revoked(tmb) {
                    return Some(Err(Error::KeyRevoked));
                }
                self.state.auth.keys.get(&b64).map(Ok)
            },
        }
    }

    /// Step onto this member's principal: `false` if it is already on the
    /// walk (the cut at the point of cycle), else it is pushed.
    fn enter<'a>(&'a self, walk: &mut Vec<&'a PrincipalRoot>) -> bool {
        let Some(origin) = self.origin() else {
            return false;
        };
        if walk.iter().any(|on| on.0.matches(&origin.0)) {
            return false;
        }
        walk.push(origin);
        true
    }

    /// `tmb` as this member authorizes it: one of B's keys, or one B's own
    /// members authorize below it, `walk` carrying the principals already
    /// on the way. B in `Error` refuses whatever passes through it.
    fn signer<'a>(
        &'a self,
        tmb: &Thumbprint,
        mode: Mode,
        walk: &mut Vec<&'a PrincipalRoot>,
        via: &mut Vec<&'a TaggedDigest>,
    ) -> Option<Result<&'a Key>> {
        if !self.enter(walk) {
            return None;
        }
        let own = self.own(tmb, mode);
        let mark = via.len();
        let below = self.state.embedded.signer(
            tmb,
            mode,
            &|d| self.state.nonces.holds(NonceLevel::Kt, d),
            walk,
            via,
        );
        walk.pop();
        if matches!(own, Some(Ok(_))) {
            via.truncate(mark);
        }
        let found = match (own, below) {
            (Some(Ok(key)), _) | (_, Some(Ok(key))) => Some(Ok(key)),
            // A member not reached may yet accept, so it outranks a refusal.
            (_, Some(Err(Error::EmbedUnresolved))) => Some(Err(Error::EmbedUnresolved)),
            (Some(refused), _) | (None, Some(refused)) => Some(refused),
            (None, None) => None,
        };
        match found {
            Some(Ok(_)) if self.is_errored() => {
                via.truncate(mark);
                Some(Err(Error::EmbeddedErrored))
            },
            found => found,
        }
    }

    /// A key some principal this tip holds has held under `tmb` at any
    /// commit, at any depth ([`PrincipalState::key_ever_held`]).
    fn key_ever_held<'a>(
        &'a self,
        tmb: &Thumbprint,
        walk: &mut Vec<&'a PrincipalRoot>,
    ) -> Option<&'a Key> {
        if !self.enter(walk) {
            return None;
        }
        let found = self
            .state
            .key_ever_held(tmb)
            .or_else(|| self.state.embedded.key_ever_held(tmb, walk));
        walk.pop();
        found
    }
}

/// Where a verifier gets the tip of an embedded principal: gossip, a store,
/// or a test fake. The seam keeps the core off the network and off the
/// clock.
pub trait TipSource: Send {
    /// The tip of the principal `member` names (its PG or a PR it held,
    /// tagged `ALG:digest`), or `None` if the source has none.
    fn tip(&mut self, member: &str) -> impl Future<Output = Option<Tip>> + Send;

    /// The visits a follow through this source may spend: a service's policy
    /// on what resolving an embedded principal may cost.
    fn budget(&self) -> usize {
        DEFAULT_BUDGET
    }
}

/// A [`TipSource`] that holds no tip: for a replay that follows nothing.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoTips;

impl TipSource for NoTips {
    async fn tip(&mut self, _member: &str) -> Option<Tip> {
        None
    }
}

/// How a revealed embedding is tracked (SPEC 10.7).
#[derive(Debug, Clone)]
pub enum Tracking {
    /// Follow B's tip: every [`follow_embedded`] asks the [`TipSource`].
    ///
    /// [`follow_embedded`]: crate::Principal::follow_embedded
    Follow,
    /// Pin B to this state: never retrieved, never updated.
    Pin(Box<Tip>),
}

/// The state one KT digest was judged against by
/// [`follow_embedded`](crate::Principal::follow_embedded).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum EmbedStatus {
    /// Followed: the tip the source pulled at `pulled_at`, whose newest
    /// `now` is `newest_now`. Never current: it is as old as the pull.
    Followed {
        /// When the verifier pulled the tip.
        pulled_at: i64,
        /// The newest `now` in B's chain at that tip.
        newest_now: i64,
    },
    /// Followed, but the source had no tip that is a state of the member:
    /// it authorizes nothing until one arrives.
    Unavailable,
    /// Static: nothing was retrieved. `opaque` is a digest never revealed
    /// (10.3: opaque nodes do not trigger state synchronization); otherwise
    /// the client pinned it.
    Pinned {
        /// Whether the digest was never revealed.
        opaque: bool,
    },
}

/// One KT digest and how it stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmbedReport {
    /// The digest, tagged `ALG:digest`.
    pub member: String,
    /// How it was judged.
    pub status: EmbedStatus,
}

/// What one follow carries down the members: where retrievals go, what is
/// left to spend, what the source was asked, and the principals on the way.
struct Walk<'w, T> {
    source: &'w mut T,
    budget: usize,
    asked: BTreeMap<String, Option<Tip>>,
    path: Vec<PrincipalRoot>,
}

/// The embeddings a verifier has revealed on one principal, by digest
/// bytes. Verifier knowledge, never hashed into any root.
#[derive(Debug, Clone, Default)]
pub(crate) struct Members(BTreeMap<Vec<u8>, Member>);

#[derive(Debug, Clone)]
struct Member {
    id: TaggedDigest,
    follow: bool,
    view: Option<Tip>,
    /// The last follow ran out of budget before this member: its signers
    /// are unresolved, not unknown.
    cut: bool,
}

impl Members {
    /// Reveal `id` as an embedded principal tracked by `tracking`.
    ///
    /// # Errors
    ///
    /// `StateMismatch` if a pinned tip is not a state of `id`.
    pub(crate) fn reveal(&mut self, id: TaggedDigest, tracking: Tracking) -> Result<()> {
        let (follow, view) = match tracking {
            Tracking::Follow => (true, None),
            Tracking::Pin(tip) if tip.names(&id) => (false, Some(*tip)),
            Tracking::Pin(_) => return Err(Error::StateMismatch),
        };
        self.0.insert(
            id.as_bytes().to_vec(),
            Member {
                id,
                follow,
                view,
                cut: false,
            },
        );
        Ok(())
    }

    /// Reveal each of `digests` (tagged `ALG:digest`) as followed; a string
    /// that is no digest is skipped.
    pub(crate) fn reveal_followed(&mut self, digests: &[String]) {
        for id in digests.iter().filter_map(|d| d.parse().ok()) {
            // Following asks nothing of the state, so it cannot be refused.
            let _ = self.reveal(id, Tracking::Follow);
        }
    }

    /// Refresh every followed member in `kt` (A's KT digests) from `source`,
    /// and report every digest of `kt`; see [`Self::refresh`].
    pub(crate) async fn follow<T: TipSource>(
        &mut self,
        kt: &[(Vec<u8>, TaggedDigest)],
        root: Option<&PrincipalRoot>,
        source: &mut T,
        budget: usize,
    ) -> Vec<EmbedReport> {
        let mut walk = Walk {
            source,
            budget,
            asked: BTreeMap::new(),
            path: root.cloned().into_iter().collect(),
        };
        self.refresh(
            kt.iter().map(|(bytes, _)| bytes.clone()).collect(),
            &mut walk,
        )
        .await;
        kt.iter()
            .map(|(bytes, tagged)| {
                let status = match self.0.get(bytes) {
                    None => EmbedStatus::Pinned { opaque: true },
                    Some(m) if !m.follow => EmbedStatus::Pinned { opaque: false },
                    Some(m) => m.view.as_ref().map_or(EmbedStatus::Unavailable, |t| {
                        EmbedStatus::Followed {
                            pulled_at: t.pulled_at(),
                            newest_now: t.newest_now(),
                        }
                    }),
                };
                EmbedReport {
                    member: tagged.to_string(),
                    status,
                }
            })
            .collect()
    }

    /// Refresh the followed members among `digests` from the walk's source,
    /// each fetched tip's own followed members in turn, never through a
    /// principal already on the walk's path, each member asked of the source
    /// once. Every visit costs one of the budget; a member the budget does
    /// not reach is dropped, not kept as if it were still the newest, and
    /// marked cut. Boxed: it recurses down the members.
    fn refresh<'a, 'w, T: TipSource>(
        &'a mut self,
        digests: Vec<Vec<u8>>,
        walk: &'a mut Walk<'w, T>,
    ) -> std::pin::Pin<Box<dyn Future<Output = ()> + Send + 'a>>
    where
        'w: 'a,
    {
        Box::pin(async move {
            for digest in digests {
                let Some(member) = self.0.get_mut(&digest).filter(|m| m.follow) else {
                    continue;
                };
                member.view = None;
                member.cut = walk.budget == 0;
                if member.cut {
                    continue;
                }
                walk.budget -= 1;
                let id = member.id.clone();
                let name = id.to_string();
                let reached = match walk.asked.get(&name) {
                    Some(known) => known.clone(),
                    None => {
                        // Boxed: a source's retrieval is a whole pull, and
                        // kept inline it would sit in this future, on the
                        // stack of every caller.
                        let tip = Box::pin(walk.source.tip(&name))
                            .await
                            .filter(|t| t.names(&id));
                        walk.asked.insert(name, tip.clone());
                        tip
                    },
                };
                // A tip that is a principal already on the way closes a cycle.
                let Some(mut tip) = reached.filter(|t| {
                    t.origin()
                        .is_none_or(|o| !walk.path.iter().any(|p| p.0.matches(&o.0)))
                }) else {
                    continue;
                };
                let below: Vec<Vec<u8>> = tip
                    .state
                    .nonces
                    .at_level(NonceLevel::Kt)
                    .into_iter()
                    .map(|(d, _)| d.to_vec())
                    .collect();
                let origin = tip.origin().cloned();
                walk.path.extend(origin.clone());
                tip.state.embedded_mut().refresh(below, walk).await;
                if origin.is_some() {
                    walk.path.pop();
                }
                if let Some(member) = self.0.get_mut(&digest) {
                    member.view = Some(tip);
                }
            }
        })
    }

    /// The key `tmb` of a member that is in A's KT (`in_kt`) and authorizes
    /// it, judged per `mode` at every depth: `walk` holds the principals
    /// already on the way. `None` if no member reached knows `tmb`. A
    /// refusal from one member wins over silence from the rest; an
    /// acceptance wins over both.
    ///
    /// `via` is left holding the members, from this level down, the key was
    /// found through when it is accepted.
    pub(crate) fn signer<'a>(
        &'a self,
        tmb: &Thumbprint,
        mode: Mode,
        in_kt: &dyn Fn(&[u8]) -> bool,
        walk: &mut Vec<&'a PrincipalRoot>,
        via: &mut Vec<&'a TaggedDigest>,
    ) -> Option<Result<&'a Key>> {
        let mut refusal = None;
        let mut unresolved = false;
        for (bytes, member) in &self.0 {
            if !in_kt(bytes) {
                continue;
            }
            let Some(tip) = &member.view else {
                unresolved |= member.cut;
                continue;
            };
            let mark = via.len();
            via.push(&member.id);
            match tip.signer(tmb, mode, walk, via) {
                Some(Ok(key)) => return Some(Ok(key)),
                Some(Err(Error::EmbedUnresolved)) => unresolved = true,
                Some(Err(e)) => refusal = Some(Err(e)),
                None => {},
            }
            via.truncate(mark);
        }
        // A member the budget did not reach may yet accept: say so, never
        // that the key is unknown.
        if unresolved {
            Some(Err(Error::EmbedUnresolved))
        } else {
            refusal
        }
    }

    /// A key some member in view, at any depth, has held under `tmb` at
    /// any commit ([`PrincipalState::key_ever_held`]).
    pub(crate) fn key_ever_held<'a>(
        &'a self,
        tmb: &Thumbprint,
        walk: &mut Vec<&'a PrincipalRoot>,
    ) -> Option<&'a Key> {
        self.0
            .values()
            .filter_map(|member| member.view.as_ref())
            .find_map(|tip| tip.key_ever_held(tmb, walk))
    }
}
