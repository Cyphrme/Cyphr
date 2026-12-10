//! Fixtures for a relying party over diverging chains: lines of one
//! principal that share a prefix, a peer serving one line as canonical
//! with a rival beside it, and the relying party built over them.
//! A suite takes it with `#[path = "common/fork_mirror.rs"] mod fork_mirror;`
//! after `common` and `gossip`.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

use cyphr_net::login::{self, LoginRequest};
use cyphr_net::{Anchor, ChannelBinding, ConnectError, Connector, RelyingParty, Request, RpConfig};
use serde_json::{Value, json};

use crate::common::*;
use crate::gossip::{MemPins, Rig};

pub const T0: i64 = 1_700_000_000;
pub const AUDIENCE: &str = "rp.example";

pub fn config() -> RpConfig {
    let site = coz::Alg::Ed25519.generate_keypair();
    RpConfig {
        audience: AUDIENCE.to_owned(),
        issuer: std::sync::Arc::new(cyphr::signer::SoftwareSigner::new(
            site.alg.name(),
            &site.prv_bytes,
            &site.pub_bytes,
            &site.thumbprint,
        )),
        pull_age_bound: Duration::from_secs(30),
        refresh_interval: Duration::from_secs(10),
        session_ttl: Duration::from_secs(login::DEFAULT_SESSION_TTL_SECS.unsigned_abs()),
    }
}

/// A mirror of one chain: each commit's blobs, and the PR and commit id
/// reached after it.
#[derive(Clone)]
pub struct Line {
    pub entries: Vec<Vec<String>>,
    pub prs: Vec<String>,
    pub ids: Vec<String>,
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

/// The genesis commit of `g`, then one `key/create` commit per `(key, now)`.
/// Ed25519 signs deterministically, so two lines built from one prefix
/// share it exactly and differ only where the caller makes them differ.
pub async fn grown(g: &Kp, grow: &[(&Kp, i64)]) -> Line {
    let mut chain = Chain::new(g).await;
    let mut line = Line::of(&chain);
    for (key, now) in grow {
        let blobs = chain.commit(key, *now).await;
        line.push(&chain, blobs);
    }
    line
}

/// A peer serving one line as its canonical branch.
pub struct Mirror {
    pub line: Line,
    /// A retained branch the peer lists beside its canonical one.
    pub rival: Option<Line>,
    /// The fork evidence the peer serves.
    pub evidence: Vec<Value>,
    /// The resync proofs the peer serves.
    pub resyncs: Vec<Value>,
    /// Added to every `sequence` the peer declares on a patch entry: a
    /// peer's own numbering is its claim, never the position of a commit.
    pub seq_shift: usize,
}

impl Mirror {
    pub fn of(line: Line) -> Self {
        Self {
            line,
            rival: None,
            evidence: Vec::new(),
            resyncs: Vec::new(),
            seq_shift: 0,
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
                    .map(|(i, blobs)| entry_bundle(from + i + self.seq_shift, blobs))
                    .collect();
                json!({ "entries": entries })
            },
            "/evidence" => json!({ "items": self.evidence }),
            "/resync" => json!({ "resyncs": self.resyncs }),
            "/revoked" => json!({ "revoked": [] }),
            other => return Err(ConnectError::Unreachable(format!("no route {other}"))),
        };
        Ok(serde_json::to_vec(
            &json!({ "v": 1, "payload": payload, "statement": { "kind": "unsigned" } }),
        )
        .expect("json"))
    }
}

/// A peer holding both branches of the fork at `height`, and proving it.
pub fn forked_peer(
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

/// The peer `name` that serves `m`, pinned over its signed front, whose
/// statements are dated at the verifier's `clock`.
pub async fn peer<'a, F: Connector + Sync>(name: &str, m: &'a F, clock: fn() -> i64) -> Rig<'a, F> {
    let rig = Rig::new(name, m).await;
    rig.front.date(clock());
    rig
}

/// The clock every relying party here reads: one static, so a suite that
/// moves it runs its tests one at a time or leaves it alone.
static RESTART_CLOCK: AtomicI64 = AtomicI64::new(T0);

pub fn restart_clock() -> i64 {
    RESTART_CLOCK.load(Ordering::SeqCst)
}

pub fn set_clock(at: i64) {
    RESTART_CLOCK.store(at, Ordering::SeqCst);
}

/// A relying party for `genesis`'s principal under `config`.
pub fn party_with(
    pg: &cyphr::PrincipalGenesis,
    genesis: &Kp,
    config: RpConfig,
    store: MemPins,
) -> RelyingParty<MemPins> {
    RelyingParty::new(
        pg,
        Anchor::GenesisKey(genesis.key().with_first_seen(T0)),
        config,
        restart_clock,
        store,
    )
}

pub fn new_party(
    pg: &cyphr::PrincipalGenesis,
    genesis: &Kp,
    store: MemPins,
) -> RelyingParty<MemPins> {
    party_with(pg, genesis, config(), store)
}

/// A login signed by `by` answering `challenge`, dated at the clock.
pub fn login(by: &Kp, pg: &cyphr::PrincipalGenesis, challenge: &coz::CozJson) -> LoginRequest {
    let pay = json!({
        "alg": by.alg.as_str(),
        "now": restart_clock(),
        "tmb": by.tmb.to_b64(),
        "typ": format!("{AUDIENCE}{}", login::REQUEST_TYP_SUFFIX),
        "pg": pg.to_string(),
        "challenge": challenge.pay["nonce"],
    });
    LoginRequest {
        coz: serde_json::from_value(sign_as(by, pay)).expect("coz json"),
        challenge: Some(challenge.clone()),
    }
}

/// A resync proof by `by` naming the commit whose Principal Root is `pr`.
pub fn resync_by(by: &Kp, pr: &str, now: i64) -> Value {
    sign_as(
        by,
        json!({
            "alg": by.alg.as_str(),
            "id": pr,
            "now": now,
            "tmb": by.tmb.to_b64(),
            "typ": "cyphr.me/cyphr/resync/create",
        }),
    )
}
