//! What a relying party's verdict rests on, and for how long. A proved fork
//! is kept through the `VerifierStore` the caller hands `refresh` (SPEC
//! 15.7.1 "Witnesses should keep such transaction as proof of error"), so a
//! restart does not forget it; and the verdict names the peers that answered
//! and the anchor it replayed from, with a warning when one peer is all
//! there was, and never claims currency.

mod common;
#[path = "common/gossip.rs"]
mod gossip;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

use common::*;
use cyphr_net::gossip::VerifierStore as _;
use cyphr_net::login::{self, LoginRequest};
use cyphr_net::{
    Anchor, ChannelBinding, ConnectError, Connector, Refusal, RelyingParty, Request, RpConfig,
    Session, Trust,
};
use gossip::*;
use serde_json::{Value, json};

const T0: i64 = 1_700_000_000;
const AUDIENCE: &str = "rp.example";
const BOUND: Duration = Duration::from_secs(30);
const REFRESH: Duration = Duration::from_secs(10);
const SESSION_TTL: Duration =
    Duration::from_secs(cyphr_net::login::DEFAULT_SESSION_TTL_SECS.unsigned_abs());

fn config() -> RpConfig {
    let site = coz::Alg::Ed25519.generate_keypair();
    RpConfig {
        audience: AUDIENCE.to_owned(),
        issuer: std::sync::Arc::new(cyphr::signer::SoftwareSigner::new(
            site.alg.name(),
            &site.prv_bytes,
            &site.pub_bytes,
            &site.thumbprint,
        )),
        pull_age_bound: BOUND,
        refresh_interval: REFRESH,
        session_ttl: SESSION_TTL,
    }
}

/// A mirror of one chain: each commit's blobs, and the PR and commit id
/// reached after it.
#[derive(Clone)]
struct Line {
    entries: Vec<Vec<String>>,
    prs: Vec<String>,
    ids: Vec<String>,
}

fn commit_id(p: &cyphr::Principal) -> String {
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
    fn of(chain: &Chain<'_>) -> Self {
        Self {
            entries: vec![chain.genesis_commit.clone()],
            prs: vec![chain.principal.pr_tagged().expect("pr")],
            ids: vec![commit_id(&chain.principal)],
        }
    }

    fn push(&mut self, chain: &Chain<'_>, blobs: Vec<String>) {
        self.entries.push(blobs);
        self.prs.push(chain.principal.pr_tagged().expect("pr"));
        self.ids.push(commit_id(&chain.principal));
    }
}

/// A peer serving one line as its canonical branch.
struct Mirror {
    line: Line,
    /// A retained branch the peer lists beside its canonical one.
    rival: Option<Line>,
    /// The fork evidence the peer serves.
    evidence: Vec<Value>,
}

impl Mirror {
    fn of(line: Line) -> Self {
        Self {
            line,
            rival: None,
            evidence: Vec::new(),
        }
    }
}

impl Connector for Mirror {
    fn channel_binding(&self) -> Option<&ChannelBinding> {
        None
    }

    async fn exchange(&self, request: &Request) -> Result<Vec<u8>, ConnectError> {
        let target = request.target.as_str();
        let (path, q) = target.split_once('?').unwrap_or((target, ""));
        let q: BTreeMap<_, _> = q
            .split('&')
            .filter_map(|kv| kv.split_once('='))
            .map(|(k, v)| (k.to_owned(), v.replace("%3A", ":")))
            .collect();
        let payload = match path {
            "/branches" => {
                let head = |line: &Line, canonical| {
                    let n = line.ids.len();
                    json!({
                        "tip": line.ids[n - 1],
                        "pre": n.checked_sub(2).map(|i| line.prs[i].clone()),
                        "sequence": n - 1,
                        "canonical": canonical,
                    })
                };
                let mut heads = vec![head(&self.line, true)];
                heads.extend(self.rival.iter().map(|r| head(r, false)));
                json!({ "branches": heads })
            },
            "/patch" => {
                let from = match q.get("from") {
                    None => 0,
                    Some(pr) => match self.line.prs.iter().position(|p| p == pr) {
                        Some(i) => i + 1,
                        None => return Err(ConnectError::NonSuccess(404)),
                    },
                };
                let upto = q
                    .get("to")
                    .and_then(|t| t.parse::<usize>().ok())
                    .map_or(self.line.entries.len(), |t| t + 1);
                let entries: Vec<Value> = self.line.entries[from..upto]
                    .iter()
                    .enumerate()
                    .map(|(i, blobs)| entry_bundle(from + i, blobs))
                    .collect();
                json!({ "entries": entries })
            },
            "/evidence" => json!({ "items": self.evidence }),
            "/revoked" => json!({ "revoked": [] }),
            other => return Err(ConnectError::Unreachable(format!("no route {other}"))),
        };
        Ok(serde_json::to_vec(
            &json!({ "v": 1, "payload": payload, "statement": { "kind": "unsigned" } }),
        )
        .expect("json"))
    }
}

/// The peer `name` that serves `m`, pinned over its signed front, whose
/// statements are dated at the verifier's `clock`.
async fn peer<'a, F: Connector + Sync>(name: &str, m: &'a F, clock: fn() -> i64) -> Rig<'a, F> {
    let rig = Rig::new(name, m).await;
    rig.front.date(clock());
    rig
}

/// A login signed by `by`, the request the principal's device hands the
/// relying party for `challenge`.
fn login(
    by: &Kp,
    pg: &cyphr::PrincipalGenesis,
    audience: &str,
    challenge: &coz::CozJson,
) -> LoginRequest {
    login_signed(by, pg, audience, challenge, None)
}

fn login_signed(
    by: &Kp,
    pg: &cyphr::PrincipalGenesis,
    audience: &str,
    challenge: &coz::CozJson,
    h: Option<&ChannelBinding>,
) -> LoginRequest {
    let mut pay = json!({
        "alg": by.alg.as_str(),
        "now": T0,
        "tmb": by.tmb.to_b64(),
        "typ": format!("{audience}{}", login::REQUEST_TYP_SUFFIX),
        "pg": pg.to_string(),
        "challenge": challenge.pay["nonce"],
    });
    if let Some(h) = h {
        pay["h"] = login::label_handshake_hash(h.as_bytes()).into();
    }
    LoginRequest {
        coz: serde_json::from_value(sign_as(by, pay)).expect("coz json"),
        challenge: Some(challenge.clone()),
    }
}

/// A genesis commit opened by `opener` over `{opener} + others`: its line
/// and PG.
/// The genesis commit of `g`, then one `key/create` commit per `(key, now)`.
/// Ed25519 signs deterministically, so two lines built from one prefix
/// share it exactly and differ only where the caller makes them differ.
async fn grown(g: &Kp, grow: &[(&Kp, i64)]) -> Line {
    let mut chain = Chain::new(g).await;
    let mut line = Line::of(&chain);
    for (key, now) in grow {
        let blobs = chain.commit(key, *now).await;
        line.push(&chain, blobs);
    }
    line
}

/// A peer holding both branches of the fork at `height`, and proving it.
fn forked_peer(
    pg: &cyphr::PrincipalGenesis,
    canonical: &Line,
    rival: &Line,
    height: usize,
) -> Mirror {
    let mut peer = Mirror::of(canonical.clone());
    peer.rival = Some(rival.clone());
    peer.evidence = vec![json!({
        "kind": "principal-fork",
        "pg": pg.to_string(),
        "height": height,
        "pre": height.checked_sub(1).map(|i| canonical.prs[i].clone()),
        "a": entry_bundle(height, &canonical.entries[height]),
        "b": entry_bundle(height, &rival.entries[height]),
    })];
    peer
}

/// A genesis commit opened by `opener` over `{opener} + others`: its line
/// and PG.
async fn genesis_over(opener: &Kp, others: &[&Kp]) -> (Line, cyphr::PrincipalGenesis) {
    let mut p = cyphr::Principal::implicit(opener.key().with_first_seen(T0))
        .await
        .expect("genesis");
    let others: Vec<_> = others.iter().map(|k| k.key().with_first_seen(T0)).collect();
    p.commit_genesis(&opener.signer(), &others, T0, "cyphr.me")
        .await
        .expect("genesis commit");
    let pg = p.pg().expect("PG").clone();
    let line = Line {
        entries: vec![wire_commit(p.commits().last().expect("commit"))],
        prs: vec![p.pr_tagged().expect("pr")],
        ids: vec![commit_id(&p)],
    };
    (line, pg)
}

static RESTART_CLOCK: AtomicI64 = AtomicI64::new(T0);
fn restart_clock() -> i64 {
    RESTART_CLOCK.load(Ordering::SeqCst)
}

fn new_party(pg: &cyphr::PrincipalGenesis, genesis: &Kp, store: MemPins) -> RelyingParty<MemPins> {
    RelyingParty::new(
        pg,
        Anchor::GenesisKey(genesis.key().with_first_seen(T0)),
        config(),
        restart_clock,
        store,
    )
}

/// A line of `g`'s genesis commit and one `key/create` by `introduce`.
async fn one_commit(g: &Kp, introduce: &Kp, now: i64) -> Line {
    grown(g, &[(introduce, now)]).await
}

/// Claim: a fork the relying party proved is kept in the store the caller
/// hands `refresh`, not in the process: a relying party rebuilt over the
/// same store and pulled from only the honest peer still refuses sign-in as
/// `Forked`, while one over a fresh store signs in (SPEC 15.7.1).
///
/// Turns red if the proved fork lives only in the relying party's fields,
/// so a restart signs the principal in again.
/// End-to-end scenario: yes (two diverging real chains, a restart, a pull
/// the rival peer does not answer).
#[tokio::test]
async fn a_proved_fork_survives_a_restart() {
    let (g, device, rival_key) = (Kp::generate(), Kp::generate(), Kp::generate());
    let pg = g.pg();
    let honest_peer = Mirror::of(one_commit(&g, &device, T0 + 50).await);
    let rival_peer = Mirror::of(one_commit(&g, &rival_key, T0 + 60).await);
    RESTART_CLOCK.store(T0 + 100, Ordering::SeqCst);

    let store = MemPins::default();
    // The same carriers answer before and after the restart: the store
    // remembers which principal each URL was pinned as.
    let honest = peer("honest", &honest_peer, restart_clock).await;
    let rival = peer("rival", &rival_peer, restart_clock).await;
    let mut rp = new_party(&pg, &g, store.clone());
    let report = rp.refresh(&[honest.as_peer(), rival.as_peer()]).await;
    assert!(!report.forks.is_empty(), "the rival peer shows a fork");
    drop(rp);

    let mut restarted = new_party(&pg, &g, store.restarted());
    restarted.refresh(&[honest.as_peer()]).await;
    let c = restarted.challenge().expect("challenge");
    assert_eq!(
        restarted.sign_in(&login(&device, &pg, AUDIENCE, &c)).await,
        Err(Refusal::Forked),
        "the proved fork outlives the process that proved it"
    );

    let mut fresh = new_party(&pg, &g, MemPins::default());
    fresh.refresh(&[honest.as_peer()]).await;
    let c = fresh.challenge().expect("challenge");
    assert!(
        fresh
            .sign_in(&login(&device, &pg, AUDIENCE, &c))
            .await
            .is_ok(),
        "control: the evidence is in the store, so a fresh store has none"
    );
}

/// Claim: a fork the relying party saw but could not write to the store is
/// not forgotten when the next pull no longer serves it: the write is tried
/// again, and until the store has it sign-in stays refused.
///
/// Turns red if a failed write lets the next refresh start from what the
/// store holds, so the principal signs in on a view that lost the fork.
#[tokio::test]
async fn a_failed_fork_write_does_not_forget_the_fork() {
    let (g, device, rival_key) = (Kp::generate(), Kp::generate(), Kp::generate());
    let pg = g.pg();
    let honest_peer = Mirror::of(one_commit(&g, &device, T0 + 50).await);
    let rival_peer = Mirror::of(one_commit(&g, &rival_key, T0 + 60).await);
    RESTART_CLOCK.store(T0 + 100, Ordering::SeqCst);

    let store = MemPins::default();
    let honest = peer("honest", &honest_peer, restart_clock).await;
    let rival = peer("rival", &rival_peer, restart_clock).await;
    let mut rp = new_party(&pg, &g, store.clone());
    store.fail_fork_writes(true);
    let report = rp.refresh(&[honest.as_peer(), rival.as_peer()]).await;
    assert!(!report.forks.is_empty(), "the rival peer shows a fork");

    store.fail_fork_writes(false);
    rp.refresh(&[honest.as_peer()]).await;
    let c = rp.challenge().expect("challenge");
    assert_eq!(
        rp.sign_in(&login(&device, &pg, AUDIENCE, &c)).await,
        Err(Refusal::Forked),
        "the fork the store never got is still refused"
    );
    drop(rp);

    let mut restarted = new_party(&pg, &g, store.restarted());
    restarted.refresh(&[honest.as_peer()]).await;
    let c = restarted.challenge().expect("challenge");
    assert_eq!(
        restarted.sign_in(&login(&device, &pg, AUDIENCE, &c)).await,
        Err(Refusal::Forked),
        "and the retried write reached the store"
    );
}

/// Claim (SPEC 15.8): a fork resolved by a commit that extends one branch
/// is not re-raised by a restart: the restarted relying party, over the
/// store that held the fork, signs in once the pull shows the resolved line.
///
/// Pin: green today (a restart forgets everything); it guards a persisted
/// fork flag that no later resolution clears.
#[tokio::test]
async fn a_resolved_fork_is_not_raised_again_after_a_restart() {
    let (g, device, k2, k3, k4) = (
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
    );
    let pg = g.pg();
    let c1 = (&device, T0 + 50);
    let standing = grown(&g, &[c1, (&k2, T0 + 60)]).await;
    let abandoned = grown(&g, &[c1, (&k3, T0 + 61)]).await;
    let resolved = grown(&g, &[c1, (&k2, T0 + 60), (&k4, T0 + 70)]).await;
    RESTART_CLOCK.store(T0 + 100, Ordering::SeqCst);

    let store = MemPins::default();
    let mut rp = new_party(&pg, &g, store.clone());
    let tied = forked_peer(&pg, &standing, &abandoned, 2);
    let report = rp
        .refresh(&[peer("p1", &tied, restart_clock).await.as_peer()])
        .await;
    assert_eq!(report.forks.len(), 1, "the fork is proved");
    drop(rp);

    let settled = Mirror::of(resolved);
    let mut restarted = new_party(&pg, &g, store.restarted());
    restarted
        .refresh(&[peer("p2", &settled, restart_clock).await.as_peer()])
        .await;
    let c = restarted.challenge().expect("challenge");
    assert!(
        restarted
            .sign_in(&login(&device, &pg, AUDIENCE, &c))
            .await
            .is_ok(),
        "one branch is extended: the principal is Active again"
    );
}

/// Claim (SPEC 15.8): a fork resolved against the relying party's own chain
/// stays resolved across a restart. The record follows one peer onto the
/// branch another peer's extended chain abandons; a relying party rebuilt
/// over the same store and pulled from only the first peer still refuses the
/// key only the abandoned branch added, as one that never restarted does.
///
/// Turns red if the rival's extension is not kept, so the restarted party
/// reads the abandoned branch as the principal's and signs the thief in.
#[tokio::test]
async fn a_lost_branch_survives_a_restart() {
    let (g, device, k2, thief, k4) = (
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
    );
    let pg = g.pg();
    let c1 = (&device, T0 + 50);
    let abandoned = Mirror::of(grown(&g, &[c1, (&thief, T0 + 61)]).await);
    let kept = Mirror::of(grown(&g, &[c1, (&k2, T0 + 60), (&k4, T0 + 70)]).await);
    RESTART_CLOCK.store(T0 + 100, Ordering::SeqCst);

    let store = MemPins::default();
    let first = peer("first", &abandoned, restart_clock).await;
    let second = peer("second", &kept, restart_clock).await;
    let mut rp = new_party(&pg, &g, store.clone());
    rp.refresh(&[first.as_peer()]).await;
    let report = rp.refresh(&[second.as_peer()]).await;
    assert_eq!(report.forks.len(), 1, "the extended chain shows the fork");
    let c = rp.challenge().expect("challenge");
    assert_eq!(
        rp.sign_in(&login(&thief, &pg, AUDIENCE, &c)).await,
        Err(Refusal::LostBranch),
        "control: before the restart"
    );
    drop(rp);

    let mut restarted = new_party(&pg, &g, store.restarted());
    restarted.refresh(&[first.as_peer()]).await;
    let c = restarted.challenge().expect("challenge");
    assert_eq!(
        restarted.sign_in(&login(&thief, &pg, AUDIENCE, &c)).await,
        Err(Refusal::LostBranch),
        "the abandoned branch's key is refused after the restart"
    );
}

/// Claim: a write that fails partway through a fork's evidence leaves the
/// store with a prefix of the fork's lines, never a commit whose parent is
/// missing: the fork's own item first, then the commits that extend it. An
/// extension item stored alone is refused on reload, which would refuse
/// sign-in as `Forked` for good once no peer serves the fork.
///
/// Turns red if the items are written in any order but parent first (the
/// cache keys them by commit id, which is not the order of the chain).
/// Repeated over fresh keys, since the ids' order is random.
#[tokio::test]
async fn a_failed_write_leaves_no_orphan_evidence() {
    for _ in 0..8 {
        let (g, device, k2, thief, k4) = (
            Kp::generate(),
            Kp::generate(),
            Kp::generate(),
            Kp::generate(),
            Kp::generate(),
        );
        let pg = g.pg();
        let c1 = (&device, T0 + 50);
        let abandoned = Mirror::of(grown(&g, &[c1, (&thief, T0 + 61)]).await);
        let kept = Mirror::of(grown(&g, &[c1, (&k2, T0 + 60), (&k4, T0 + 70)]).await);
        RESTART_CLOCK.store(T0 + 100, Ordering::SeqCst);

        let store = MemPins::default();
        let first = peer("first", &abandoned, restart_clock).await;
        let second = peer("second", &kept, restart_clock).await;
        let mut rp = new_party(&pg, &g, store.clone());
        rp.refresh(&[first.as_peer()]).await;
        store.fail_fork_writes_after(1);
        rp.refresh(&[second.as_peer()]).await;

        let stored = store.forks(&pg).await.expect("forks");
        assert_eq!(stored.len(), 1, "the write failed after the first item");
        let item: Value = serde_json::from_slice(&stored[0]).expect("item");
        assert!(
            item["a"] != item["b"],
            "the item stored first is the fork, not an extension of it"
        );
    }
}

/// Rival commits past the relying party's kept-branch budget (the
/// `BRANCH_COMMIT_LIMIT` of `relying_party.rs`, not public).
const RIVALS: usize = 17;

/// Claim: a relying party that could not keep every rival it was shown
/// (the budget is bounded) refuses sign-in, and that refusal survives a
/// restart: the store does not grow without bound, and what it could not
/// keep is still not read as no fork.
///
/// The held count after a reload is a private field; this asserts its
/// observable consequence.
///
/// Turns red if the overflow state is a process field a restart clears.
#[tokio::test]
async fn the_bounded_budget_refusal_survives_a_restart() {
    let (g, device) = (Kp::generate(), Kp::generate());
    let pg = g.pg();
    let honest_peer = Mirror::of(one_commit(&g, &device, T0 + 50).await);
    let mut rival_peers = Vec::new();
    for i in 0..RIVALS {
        let at = T0 + 60 + i64::try_from(i).expect("small");
        rival_peers.push(Mirror::of(one_commit(&g, &Kp::generate(), at).await));
    }
    RESTART_CLOCK.store(T0 + 100, Ordering::SeqCst);

    let store = MemPins::default();
    let mut rigs = vec![peer("honest", &honest_peer, restart_clock).await];
    for (i, m) in rival_peers.iter().enumerate() {
        rigs.push(peer(&format!("rival-{i}"), m, restart_clock).await);
    }
    let peers: Vec<_> = rigs.iter().map(|r| r.as_peer()).collect();
    let mut rp = new_party(&pg, &g, store.clone());
    rp.refresh(&peers).await;
    let c = rp.challenge().expect("challenge");
    assert_eq!(
        rp.sign_in(&login(&device, &pg, AUDIENCE, &c)).await,
        Err(Refusal::Forked),
        "more rivals than the budget keeps: refused"
    );
    drop(rp);

    let mut restarted = new_party(&pg, &g, store.restarted());
    restarted.refresh(&[rigs[0].as_peer()]).await;
    let c = restarted.challenge().expect("challenge");
    assert_eq!(
        restarted.sign_in(&login(&device, &pg, AUDIENCE, &c)).await,
        Err(Refusal::Forked),
        "the overflow refusal outlives the process"
    );
}

/// The `Trust` a successful `check_session` returns and the `Session`
/// `sign_in` returns, after `names` all answered with the same one-key-more
/// chain.
async fn verdict_of(names: &[&str], a: &Kp, b: &Kp) -> (Trust, Session) {
    let (line, pg) = genesis_over(a, &[b]).await;
    let mirror = Mirror::of(line);
    RESTART_CLOCK.store(T0 + 100, Ordering::SeqCst);
    let mut rp = RelyingParty::new(
        &pg,
        Anchor::GenesisKey(a.key().with_first_seen(T0)),
        config(),
        restart_clock,
        MemPins::default(),
    );
    let mut rigs = Vec::new();
    for name in names {
        rigs.push(peer(name, &mirror, restart_clock).await);
    }
    let peers: Vec<_> = rigs.iter().map(|r| r.as_peer()).collect();
    rp.refresh(&peers).await;
    let c = rp.challenge().expect("challenge");
    let session = rp
        .sign_in(&login(b, &pg, AUDIENCE, &c))
        .await
        .expect("signed in");
    let trust = rp.check_session(&session.token).expect("session stands");
    (trust, session)
}

/// The `Debug` text of the verdict, for the one phrase it may not say.
async fn verdict_text(names: &[&str], a: &Kp, b: &Kp) -> (String, String) {
    let (trust, session) = verdict_of(names, a, b).await;
    (format!("{trust:?}"), format!("{session:?}"))
}

/// Claim: the verdict names the peers that answered and the anchor it
/// replayed from (its labelled `ALG:<b64ut>` form), so a reader can tell
/// what the verdict rests on.
///
/// Turns red if `Trust` carries neither the peer URLs nor the anchor.
#[tokio::test]
async fn the_verdict_names_its_peers_and_anchor() {
    let (a, b) = (Kp::generate(), Kp::generate());
    let anchor = format!("SHA-512:{}", a.tmb.to_b64());
    let (trust, session) = verdict_of(&["peer-a.example", "peer-b.example"], &a, &b).await;
    for (what, trust) in [("trust", &trust), ("session", &session.trust)] {
        assert_eq!(
            trust.peers,
            ["peer-a.example", "peer-b.example"],
            "{what} names the peers"
        );
        assert_eq!(trust.anchor, anchor, "{what} names the anchor");
    }
}

/// Claim: exactly one distinct peer (compared with the trailing slash
/// removed) yields a single-peer warning in the verdict; two distinct peers
/// do not.
///
/// Turns red if the verdict carries no warning for a lone peer.
#[tokio::test]
async fn a_single_peer_verdict_carries_a_warning_and_two_peers_do_not() {
    let (a, b) = (Kp::generate(), Kp::generate());
    let (one, _) = verdict_of(&["peer-a.example"], &a, &b).await;
    assert!(one.warning.is_some(), "one peer warns: {one:?}");
    let (same, _) = verdict_of(&["peer-a.example", "peer-a.example/"], &a, &b).await;
    assert!(
        same.warning.is_some(),
        "one peer under two spellings warns: {same:?}"
    );
    let (two, _) = verdict_of(&["peer-a.example", "peer-b.example"], &a, &b).await;
    assert_eq!(two.warning, None, "two distinct peers do not warn");
}

/// Claim: the verdict states the pull age beside any currency and never
/// claims the principal is current as a fact.
///
/// Pin: green today; guards a verdict field that says the principal is
/// current or up to date.
#[tokio::test]
async fn the_verdict_never_claims_currency() {
    let (a, b) = (Kp::generate(), Kp::generate());
    let (trust, session) = verdict_text(&["peer-a.example", "peer-b.example"], &a, &b).await;
    for text in [trust, session] {
        let lower = text.to_lowercase();
        for claim in ["is current", "up to date", "up-to-date", "currently"] {
            assert!(!lower.contains(claim), "claims `{claim}`: {text}");
        }
        assert!(
            lower.contains("pull_age"),
            "the pull age is beside it: {text}"
        );
    }
}
