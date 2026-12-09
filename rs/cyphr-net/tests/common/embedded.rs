//! Scenes where principal A embeds principal B (SPEC 10.3): B holds
//! `carol`, A names B in its Key Tree, and a peer serves both chains by
//! principal. A suite that does not build such scenes leaves this out
//! (`#[path = "common/embedded.rs"] mod embedded;`, after `common` and
//! `gossip`).
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::sync::Mutex;

use cyphr::{Principal, PrincipalGenesis, Tip};
use cyphr_net::{
    Anchor, ChannelBinding, ConnectError, Connector, GossipTips, PullReport, Record, Request, pull,
    pull_with,
};
use serde_json::{Value, json};

use crate::common::*;
use crate::gossip::*;

pub const T0: i64 = 1_700_000_000;

/// The verifier's clock: after every `now` the scenes sign.
pub fn clock() -> i64 {
    T0 + 10_000
}

/// One chain as a peer serves it: each commit's blobs, and the PR and
/// commit id reached after it.
#[derive(Clone)]
pub struct Line {
    pub entries: Vec<Vec<String>>,
    pub prs: Vec<String>,
    pub ids: Vec<String>,
}

pub fn commit_id(p: &Principal) -> String {
    p.commits()
        .last()
        .expect("a commit")
        .tr()
        .0
        .tagged_first()
        .expect("commit id")
        .to_string()
}

impl Line {
    fn push(&mut self, p: &Principal) {
        self.entries
            .push(wire_commit(p.commits().last().expect("a commit")));
        self.prs.push(p.pr_tagged().expect("pr"));
        self.ids.push(commit_id(p));
    }

    fn of_genesis(p: &Principal) -> Self {
        let mut line = Self {
            entries: Vec::new(),
            prs: Vec::new(),
            ids: Vec::new(),
        };
        line.push(p);
        line
    }

    pub fn tip(&self) -> &str {
        self.ids.last().expect("a commit")
    }
}

/// A genesis commit opened by `opener` over `{opener} + others` at `T0`:
/// its principal, its line, its PG.
pub async fn genesis_over(opener: &Kp, others: &[&Kp]) -> (Principal, Line, PrincipalGenesis) {
    let mut p = Principal::implicit(opener.key().with_first_seen(T0))
        .await
        .expect("genesis");
    let others: Vec<_> = others.iter().map(|k| k.key().with_first_seen(T0)).collect();
    p.commit_genesis(&opener.signer(), &others, T0, "cyphr.me")
        .await
        .expect("genesis commit");
    let pg = p.pg().expect("PG").clone();
    let line = Line::of_genesis(&p);
    (p, line, pg)
}

/// One commit on `p`: `signer` signs `typ` naming `id`, and finalizes it.
/// The commit joins `line` only if the core accepts it.
pub async fn step(
    p: &mut Principal,
    line: &mut Line,
    signer: &Kp,
    typ: &str,
    id: &str,
    sidecar: Option<cyphr::Key>,
    now: i64,
) -> cyphr::error::Result<()> {
    let pay = serde_json::to_vec(&json!({
        "alg": signer.alg.as_str(), "id": id, "now": now,
        "tmb": signer.tmb.to_b64(), "typ": format!("cyphr.me/cyphr/{typ}"),
    }))
    .expect("pay");
    let alg = signer.alg.as_str();
    let (sig, cad) = test_fixtures::sign_unchecked(alg, signer.prv(), &pay).expect("sign");
    let czd = coz::czd_for_alg(&cad, &sig, alg).expect("czd");
    let mut scope = p.begin_commit();
    scope.verify_and_apply(&pay, &sig, czd, sidecar)?;
    scope
        .finalize_with_software(&signer.signer(), now, "cyphr.me")
        .await?;
    line.push(p);
    Ok(())
}

/// `signer` adds `new` to `p`.
pub async fn add_key(
    p: &mut Principal,
    line: &mut Line,
    signer: &Kp,
    new: &Kp,
    now: i64,
) -> cyphr::error::Result<()> {
    let id = new.tmb.to_b64();
    step(
        p,
        line,
        signer,
        "key/create",
        &id,
        Some(new.key().with_first_seen(now)),
        now,
    )
    .await
}

/// B: genesis opened by `bob` over `{bob, carol}` at `T0`, so `carol` is
/// B's key from its first commit.
pub struct B {
    pub principal: Principal,
    pub line: Line,
    pub pg: PrincipalGenesis,
}

pub async fn b_of(bob: &Kp, carol: &Kp) -> B {
    let (principal, line, pg) = genesis_over(bob, &[carol]).await;
    B {
        principal,
        line,
        pg,
    }
}

impl B {
    /// The PR B's genesis commit reached: the name a committed PR gives B.
    pub fn genesis_pr(&self) -> String {
        self.line.prs[0].clone()
    }

    /// B as it stands, pinned at `pulled_at`: what a builder of A signs
    /// against.
    pub fn pin(&self, pulled_at: i64) -> Tip {
        Tip::new(&self.principal, pulled_at)
    }

    /// `victim` removes itself (SPEC 4.2.4) in a commit `finalizer` signs.
    pub async fn remove(&mut self, victim: &Kp, finalizer: &Kp, now: i64) {
        let mut chain = Chain {
            genesis: finalizer,
            principal: self.principal.fork().await.expect("fork"),
            genesis_commit: Vec::new(),
        };
        let blobs = chain.revoke_by(victim, finalizer, now).await;
        self.principal = chain.principal;
        self.line.entries.push(blobs);
        self.line.prs.push(self.principal.pr_tagged().expect("pr"));
        self.line.ids.push(commit_id(&self.principal));
    }
}

/// A after its genesis (`alice`, `T0`) and the commit embedding `member`
/// (`cyphr/AT/KT/nonce/create`, `T0 + 1`).
pub async fn a_embedding(alice: &Kp, member: &str) -> (Principal, Line, PrincipalGenesis) {
    let (mut a, mut line, pg) = genesis_over(alice, &[]).await;
    step(
        &mut a,
        &mut line,
        alice,
        "AT/KT/nonce/create",
        member,
        None,
        T0 + 1,
    )
    .await
    .expect("A embeds");
    (a, line, pg)
}

/// A peer serving the chains it holds by principal, and keeping every
/// request it was sent.
pub struct Peer {
    lines: BTreeMap<String, Line>,
    /// What the peer answers for a principal root, whatever it holds: a
    /// peer that lies about where a principal is.
    lies: BTreeMap<String, String>,
    seen: Mutex<Vec<String>>,
}

impl Peer {
    pub fn serving(lines: &[(&PrincipalGenesis, &Line)]) -> Self {
        Self {
            lines: lines
                .iter()
                .map(|(pg, line)| (pg.to_string(), (*line).clone()))
                .collect(),
            lies: BTreeMap::new(),
            seen: Mutex::default(),
        }
    }

    /// A peer that locates the principal root `pr` at `as_pg` instead of at
    /// the chain that holds it.
    #[must_use]
    pub fn locating(mut self, pr: &str, as_pg: &PrincipalGenesis) -> Self {
        self.lies.insert(pr.to_owned(), as_pg.to_string());
        self
    }

    /// The principal `root` names here: a PG it holds, else the one chain
    /// whose PRs include it, else what the peer lies it is.
    fn locate(&self, root: &str) -> Option<String> {
        if let Some(lie) = self.lies.get(root) {
            return Some(lie.clone());
        }
        if self.lines.contains_key(root) {
            return Some(root.to_owned());
        }
        let mut holders = self
            .lines
            .iter()
            .filter(|(_, line)| line.prs.iter().any(|p| p == root));
        match (holders.next(), holders.next()) {
            (Some((pg, _)), None) => Some(pg.clone()),
            _ => None,
        }
    }

    /// Every request target received, in order, with `%3A` read as `:`.
    pub fn seen(&self) -> Vec<String> {
        self.seen.lock().expect("seen").clone()
    }

    /// Whether any request asked where the principal root `pr` is
    /// (`/tip?pr=`).
    pub fn was_located(&self, pr: &str) -> bool {
        let asked = format!("/tip?pr={pr}");
        self.seen().iter().any(|t| t.starts_with(&asked))
    }

    /// Whether any request named the principal `pg`.
    pub fn was_asked_for(&self, pg: &PrincipalGenesis) -> bool {
        let named = format!("pg={pg}");
        self.seen().iter().any(|t| t.contains(&named))
    }
}

impl Connector for Peer {
    fn channel_binding(&self) -> Option<&ChannelBinding> {
        None
    }

    async fn exchange(&self, request: &Request) -> Result<Vec<u8>, ConnectError> {
        let target = request.target.replace("%3A", ":");
        if !target.contains(FRONT_READ) {
            self.seen.lock().expect("seen").push(target.clone());
        }
        let (path, q) = query_of(&target);
        let held = q.get("pg").and_then(|pg| self.lines.get(pg));
        if path == "/tip" {
            let pg = match (q.get("pr"), q.get("pg")) {
                (Some(pr), _) => self.locate(pr),
                (None, Some(pg)) => self.lines.contains_key(pg).then(|| pg.clone()),
                (None, None) => None,
            };
            let line = pg.as_ref().and_then(|pg| self.lines.get(pg));
            let (Some(pg), Some(line)) = (pg, line) else {
                return Err(ConnectError::NonSuccess(404));
            };
            return Ok(serde_json::to_vec(&json!({
                "v": 1,
                "payload": {
                    "principal_id": pg, "commit_id": line.tip(),
                    "commit_count": line.entries.len(),
                },
                "statement": { "kind": "unsigned" },
            }))
            .expect("json"));
        }
        let payload = match (path, held) {
            ("/revoked", _) => json!({ "revoked": [] }),
            ("/evidence", _) => json!({ "items": [] }),
            ("/branches", Some(line)) => json!({ "branches": [{
                "tip": line.tip(), "sequence": line.entries.len() - 1, "canonical": true,
            }]}),
            ("/patch", Some(line)) => {
                // As a server: an anchor this chain never reached is a 404,
                // which is how a verifier learns the chains differ.
                let start = match q.get("from") {
                    None => 0,
                    Some(pr) => line
                        .prs
                        .iter()
                        .position(|p| p == pr)
                        .map(|i| i + 1)
                        .ok_or(ConnectError::NonSuccess(404))?,
                };
                let entries: Vec<Value> = (start..line.entries.len())
                    .map(|i| entry_bundle(i, &line.entries[i]))
                    .collect();
                json!({ "entries": entries })
            },
            ("/branches" | "/patch", None) => return Err(ConnectError::NonSuccess(404)),
            (other, _) => return Err(ConnectError::Unreachable(format!("no route {other}"))),
        };
        Ok(serde_json::to_vec(&json!({
            "v": 1, "payload": payload, "statement": { "kind": "unsigned" },
        }))
        .expect("json"))
    }
}

/// Each peer pinned over its signed front, dated at the verifier's clock,
/// into `pins`.
pub async fn rigs<'a>(peers: &'a [Peer], pins: &MemPins) -> Vec<Rig<'a, Peer>> {
    let mut rigs = Vec::with_capacity(peers.len());
    for (i, peer) in peers.iter().enumerate() {
        let front = Signed::new(peer).await;
        let rig = Rig::over(&format!("peer{i}"), front, pins.clone()).await;
        rig.front.date(clock());
        rigs.push(rig);
    }
    rigs
}

/// A verifier anchored at `alice`'s genesis key, holding nothing else,
/// pulls A from `peers`.
pub async fn pull_a(peers: &[Peer], a_pg: &PrincipalGenesis, alice: &Kp) -> (Record, PullReport) {
    let pins = MemPins::default();
    let rigs = rigs(peers, &pins).await;
    let pinned: Vec<_> = rigs.iter().map(Rig::as_peer).collect();
    let mut record =
        Record::new(a_pg, Anchor::GenesisKey(alice.key().with_first_seen(T0))).with_clock(clock);
    let report = pull(&mut record, &pinned, &pins).await;
    (record, report)
}

/// [`pull_a`], through a [`GossipTips`] kept so the records it located can
/// be read: the records of the members it located, each as its pulls
/// filled it (empty of a chain when the pulls found none).
pub async fn pull_a_located(
    peers: &[Peer],
    a_pg: &PrincipalGenesis,
    alice: &Kp,
) -> (Record, PullReport, Vec<Record>) {
    pull_a_within(peers, a_pg, alice, cyphr::DEFAULT_BUDGET).await
}

/// [`pull_a_located`] with the pull allowed only `budget` visits.
pub async fn pull_a_within(
    peers: &[Peer],
    a_pg: &PrincipalGenesis,
    alice: &Kp,
    budget: usize,
) -> (Record, PullReport, Vec<Record>) {
    let pins = MemPins::default();
    let rigs = rigs(peers, &pins).await;
    let pinned: Vec<_> = rigs.iter().map(Rig::as_peer).collect();
    let mut record = Record::new(a_pg, Anchor::GenesisKey(alice.key().with_first_seen(T0)))
        .with_clock(clock)
        .with_follow_budget(budget);
    let mut tips = GossipTips::new(&pinned, &pins, clock, cyphr_net::DEFAULT_MAX_LOCATED);
    let report = pull_with(&mut record, &pinned, &pins, &mut tips).await;
    (record, report, tips.into_located())
}

/// The refusals the peers' replays met, as `(commit, why)`.
pub fn replay_failures(report: &PullReport) -> Vec<(usize, &cyphr::Error)> {
    report
        .peers
        .iter()
        .filter_map(|o| match &o.standing {
            cyphr_net::PeerStanding::Failed(cyphr_net::PeerFailure::Replay { commit, source }) => {
                Some((*commit, source))
            },
            _ => None,
        })
        .collect()
}
