//! Fixtures that need the gossip module's pin store: the in-memory store,
//! a signed front for the suite's unsigned peers, and a pinnable host with
//! the knobs a hostile peer turns. A suite that does not pin leaves this
//! out (`#[path = "common/gossip.rs"] mod gossip;`), so it does not depend on
//! the store's shape.
#![allow(dead_code)]

// ---- a signed front for the suite's unsigned peers ------------------------
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::revoke::Cutoff;
use cyphr_net::gossip::{
    ChallengeStore, Peer, PeerAddr, PinError, Pinned, PinnedPeer, VerifierStore, pin,
};
use cyphr_net::{ChannelBinding, ConnectError, Connector, Request};

use crate::common::*;

/// An in-memory pin store that meets the contract
/// every store (the conformance suite in `store_conformance.rs` runs it): a
/// position per principal, shared by the URLs pinned to it and moved only
/// by a compare-and-set `advance`; key cutoffs, the earliest kept; the
/// resync proofs a node accepted. It keeps a log of every position
/// advanced to, can be made to fail, and its clones share state (a
/// restarted process over the same records is [`MemPins::restarted`]).
///
/// Memory is fine for a test's fake; it is the production stores that must
/// not be, which is what the conformance suite's restart items hold them to.
#[derive(Default, Clone)]
pub struct MemPins {
    urls: Arc<Mutex<BTreeMap<String, cyphr::PrincipalGenesis>>>,
    at: Arc<Mutex<BTreeMap<cyphr::PrincipalGenesis, Pinned>>>,
    deaths: Arc<Mutex<BTreeMap<String, Cutoff>>>,
    proofs: Arc<Mutex<BTreeMap<cyphr::PrincipalGenesis, Vec<cyphr::fork::Asserted>>>>,
    forks: Arc<Mutex<BTreeMap<cyphr::PrincipalGenesis, BTreeSet<Vec<u8>>>>>,
    overflows: Arc<Mutex<BTreeSet<cyphr::PrincipalGenesis>>>,
    spent: Arc<Mutex<BTreeMap<String, i64>>>,
    log: Arc<Mutex<Vec<(u64, i64)>>>,
    fail_record: Arc<AtomicBool>,
    fail_read: Arc<AtomicBool>,
    fail_fork: Arc<AtomicBool>,
    fork_allowance: Arc<Mutex<Option<usize>>>,
}

impl MemPins {
    /// The principal pinned at `url`.
    pub fn pg_of(&self, url: &str) -> Option<cyphr::PrincipalGenesis> {
        self.urls.lock().expect("urls").get(url).cloned()
    }

    /// `(height, latest_now)` of the position `url`'s principal holds.
    pub fn position(&self, url: &str) -> Option<(u64, i64)> {
        let pg = self.pg_of(url)?;
        let at = self.at.lock().expect("at");
        at.get(&pg).map(|p| (p.height, p.latest_now))
    }

    /// Every `(height, latest_now)` advanced to, in order.
    pub fn log(&self) -> Vec<(u64, i64)> {
        self.log.lock().expect("log").clone()
    }

    /// Make every write fail (or work again).
    pub fn fail_record(&self, fail: bool) {
        self.fail_record.store(fail, Ordering::SeqCst);
    }

    /// Make every write of fork evidence and of the overflow fact fail (or
    /// work again), and nothing else.
    pub fn fail_fork_writes(&self, fail: bool) {
        self.fail_fork.store(fail, Ordering::SeqCst);
    }

    /// Let `writes` more fork-evidence writes through, then fail every
    /// one after: a crash partway through a batch of writes.
    pub fn fail_fork_writes_after(&self, writes: usize) {
        *self.fork_allowance.lock().expect("allowance") = Some(writes);
    }

    /// Make every read fail (or work again).
    pub fn fail_read(&self, fail: bool) {
        self.fail_read.store(fail, Ordering::SeqCst);
    }

    /// The store as a restarted process finds it: the same records, none
    /// of the process's state.
    pub fn restarted(&self) -> Self {
        Self {
            urls: Arc::new(Mutex::new(self.urls.lock().expect("urls").clone())),
            at: Arc::new(Mutex::new(self.at.lock().expect("at").clone())),
            deaths: Arc::new(Mutex::new(self.deaths.lock().expect("deaths").clone())),
            proofs: Arc::new(Mutex::new(self.proofs.lock().expect("proofs").clone())),
            forks: Arc::new(Mutex::new(self.forks.lock().expect("forks").clone())),
            overflows: Arc::new(Mutex::new(
                self.overflows.lock().expect("overflows").clone(),
            )),
            spent: Arc::new(Mutex::new(self.spent.lock().expect("spent").clone())),
            log: self.log.clone(),
            fail_record: self.fail_record.clone(),
            fail_read: self.fail_read.clone(),
            fail_fork: self.fail_fork.clone(),
            fork_allowance: self.fork_allowance.clone(),
        }
    }

    fn readable(&self) -> Result<(), PinError> {
        if self.fail_read.load(Ordering::SeqCst) {
            return Err(PinError::Store("disk gone".to_owned()));
        }
        Ok(())
    }

    fn fork_writable(&self) -> Result<(), PinError> {
        if self.fail_fork.load(Ordering::SeqCst) {
            return Err(PinError::Store("fork evidence disk gone".to_owned()));
        }
        if let Some(left) = self.fork_allowance.lock().expect("allowance").as_mut() {
            *left = left
                .checked_sub(1)
                .ok_or_else(|| PinError::Store("fork evidence disk gone".to_owned()))?;
        }
        Ok(())
    }

    fn writable(&self) -> Result<(), PinError> {
        if self.fail_record.load(Ordering::SeqCst) {
            return Err(PinError::Store("disk gone".to_owned()));
        }
        Ok(())
    }
}

impl VerifierStore for MemPins {
    async fn pinned(&self, url: &str) -> Result<Option<Pinned>, PinError> {
        self.readable()?;
        let urls = self.urls.lock().expect("urls");
        Ok(urls
            .get(url)
            .and_then(|pg| self.at.lock().expect("at").get(pg).cloned()))
    }

    async fn position(&self, pg: &cyphr::PrincipalGenesis) -> Result<Option<Pinned>, PinError> {
        self.readable()?;
        Ok(self.at.lock().expect("at").get(pg).cloned())
    }

    async fn advance(
        &self,
        url: &str,
        from: Option<&Pinned>,
        to: &Pinned,
        _evidence: &[u8],
    ) -> Result<(), PinError> {
        self.writable()?;
        let mut at = self.at.lock().expect("at");
        // Compare and set, and nothing else: the store holds no chain, so
        // it does not judge heights or tips, only that the position is
        // still the one the caller checked.
        if at.get(&to.pg) != from {
            return Err(PinError::Moved {
                url: url.to_owned(),
            });
        }
        at.insert(to.pg.clone(), to.clone());
        self.urls
            .lock()
            .expect("urls")
            .insert(url.to_owned(), to.pg.clone());
        self.log
            .lock()
            .expect("log")
            .push((to.height, to.latest_now));
        Ok(())
    }

    async fn forget(&self, url: &str) -> Result<(), PinError> {
        self.writable()?;
        self.urls.lock().expect("urls").remove(url);
        Ok(())
    }

    async fn cutoff(&self, tmb: &coz::Thumbprint) -> Result<Option<Cutoff>, PinError> {
        self.readable()?;
        Ok(self
            .deaths
            .lock()
            .expect("deaths")
            .get(&tmb.to_b64())
            .copied())
    }

    async fn note_death(
        &self,
        tmb: &coz::Thumbprint,
        cutoff: Cutoff,
        _envelope: &[u8],
    ) -> Result<(), PinError> {
        self.writable()?;
        let mut deaths = self.deaths.lock().expect("deaths");
        let kept = deaths.entry(tmb.to_b64()).or_insert(cutoff);
        *kept = kept.earliest(cutoff);
        Ok(())
    }

    async fn accepted(
        &self,
        pg: &cyphr::PrincipalGenesis,
    ) -> Result<Vec<cyphr::fork::Asserted>, PinError> {
        self.readable()?;
        Ok(self
            .proofs
            .lock()
            .expect("proofs")
            .get(pg)
            .cloned()
            .unwrap_or_default())
    }

    async fn accept(
        &self,
        pg: &cyphr::PrincipalGenesis,
        proof: &cyphr::resync::VerifiedResync,
    ) -> Result<(), PinError> {
        self.writable()?;
        let mut proofs = self.proofs.lock().expect("proofs");
        let held = proofs.entry(pg.clone()).or_default();
        let asserted = proof.asserted();
        if !held.contains(&asserted) {
            held.push(asserted);
        }
        Ok(())
    }

    async fn forks(&self, pg: &cyphr::PrincipalGenesis) -> Result<Vec<Vec<u8>>, PinError> {
        self.readable()?;
        Ok(self
            .forks
            .lock()
            .expect("forks")
            .get(pg)
            .map_or_else(Vec::new, |items| items.iter().cloned().collect()))
    }

    async fn note_fork(&self, pg: &cyphr::PrincipalGenesis, item: &[u8]) -> Result<(), PinError> {
        self.writable()?;
        self.fork_writable()?;
        self.forks
            .lock()
            .expect("forks")
            .entry(pg.clone())
            .or_default()
            .insert(item.to_vec());
        Ok(())
    }

    async fn fork_overflowed(&self, pg: &cyphr::PrincipalGenesis) -> Result<bool, PinError> {
        self.readable()?;
        Ok(self.overflows.lock().expect("overflows").contains(pg))
    }

    async fn note_fork_overflow(&self, pg: &cyphr::PrincipalGenesis) -> Result<(), PinError> {
        self.writable()?;
        self.fork_writable()?;
        self.overflows.lock().expect("overflows").insert(pg.clone());
        Ok(())
    }
}

impl ChallengeStore for MemPins {
    async fn spend_challenge(&self, nonce: &str, until: i64) -> Result<bool, PinError> {
        self.writable()?;
        let mut spent = self.spent.lock().expect("spent");
        if spent.contains_key(nonce) {
            return Ok(false);
        }
        spent.insert(nonce.to_owned(), until);
        Ok(true)
    }
}

/// A query target split into its path and `key=value` pairs.
pub fn query_of(target: &str) -> (&str, BTreeMap<String, String>) {
    let (path, q) = target.split_once('?').unwrap_or((target, ""));
    let pairs = q
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .map(|(k, v)| (k.to_owned(), v.replace("%3A", ":")))
        .collect();
    (path, pairs)
}

/// Marks the reads a [`Signed`] front makes of its inner peer to build a
/// statement, which are not requests of the verifier and so are not
/// recorded as seen.
pub const FRONT_READ: &str = "&via=front";

/// A server principal in front of an unsigned test peer `inner`. It is the
/// peer's own identity: it answers `/server` with a statement it signs, and
/// serves its own chain at `/patch?pg=<its pg>`. Everything the suite's
/// peers already serve passes through, except that the peer's statements
/// of its heads (`/tip`, and the statement slot of a patch) are the ones
/// this principal signs, derived from the heads `inner` lists at
/// `/branches`. So a suite written against an honest unsigned mirror keeps
/// its scenarios and gains only the signature.
pub struct Signed<'a, F> {
    inner: &'a F,
    sk: Kp,
    pg: cyphr::PrincipalGenesis,
    own_patch: Mutex<Vec<u8>>,
    served_at: std::sync::atomic::AtomicI64,
    withheld: std::sync::atomic::AtomicBool,
}

const SERVED_AT: i64 = 1_700_000_150;

/// The clock a verifier of a [`Signed`] front runs at: the date its
/// statements carry until a test moves it.
pub fn rig_clock() -> i64 {
    SERVED_AT
}

impl<'a, F: Connector> Signed<'a, F> {
    pub async fn new(inner: &'a F) -> Self {
        let sk = Kp::generate();
        let chain = Chain::new(&sk).await;
        let (pg, own_patch) = (chain.pg(), chain.patch(&[]));
        drop(chain);
        Self {
            inner,
            sk,
            pg,
            own_patch: Mutex::new(own_patch),
            served_at: std::sync::atomic::AtomicI64::new(SERVED_AT),
            withheld: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// From now on answer the peer's statements of its heads unsigned, as
    /// a server that lost its key or an impostor at the URL would.
    pub fn withhold(&self, withheld: bool) {
        self.withheld.store(withheld, Ordering::SeqCst);
    }

    /// From now on serve `patch` as the front's own chain, and date what
    /// it signs `now`.
    pub fn serve_own(&self, patch: Vec<u8>) {
        *self.own_patch.lock().expect("own") = patch;
    }

    pub fn date(&self, now: i64) {
        self.served_at.store(now, Ordering::SeqCst);
    }

    /// A front for `inner` that is the principal `sk` roots, over `patch`.
    pub fn with_own(inner: &'a F, sk: Kp, patch: Vec<u8>) -> Self {
        let pg = sk.pg();
        Self {
            inner,
            sk,
            pg,
            own_patch: Mutex::new(patch),
            served_at: std::sync::atomic::AtomicI64::new(SERVED_AT),
            withheld: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// The principal the front is.
    pub fn pg(&self) -> &cyphr::PrincipalGenesis {
        &self.pg
    }

    /// The principal's signing key, as the thumbprint a statement names.
    pub fn signer(&self) -> &Kp {
        &self.sk
    }

    fn signs(&self) -> bool {
        !self.withheld.load(Ordering::SeqCst)
    }

    fn envelope(&self, payload: serde_json::Value, pay: Option<serde_json::Value>) -> Vec<u8> {
        let statement = match pay {
            Some(pay) => serde_json::json!({ "kind": "signed", "coz": sign_as(&self.sk, pay) }),
            None => serde_json::json!({ "kind": "unsigned" }),
        };
        serde_json::to_vec(&serde_json::json!({
            "v": 1, "payload": payload, "statement": statement,
        }))
        .expect("json")
    }

    fn pay(&self, typ: &str, claims: serde_json::Value) -> serde_json::Value {
        let mut pay = serde_json::json!({
            "alg": self.sk.alg.as_str(),
            "now": self.served_at.load(Ordering::SeqCst),
            "tmb": self.sk.tmb.to_b64(),
            "typ": typ,
        });
        if let (Some(pay), Some(claims)) = (pay.as_object_mut(), claims.as_object()) {
            pay.extend(claims.clone());
        }
        pay
    }

    /// The statement `inner`'s heads become: a tip report for one head, a
    /// held report for several.
    async fn heads_statement(
        &self,
        target: &str,
        tip_only: bool,
    ) -> Result<serde_json::Value, ConnectError> {
        let (_, q) = query_of(target);
        // A tip asked for by a principal root names its principal in the
        // inner peer's answer: that is the principal the statement is about.
        let pg = match (q.get("pg"), q.get("pr")) {
            (Some(pg), _) => pg.clone(),
            (None, Some(pr)) => {
                let located = self
                    .inner
                    .exchange(&Request::get(format!("/tip?pr={pr}{FRONT_READ}")))
                    .await?;
                let located: serde_json::Value =
                    serde_json::from_slice(&located).expect("inner json");
                located["payload"]["principal_id"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned()
            },
            (None, None) => String::new(),
        };
        let body = self
            .inner
            .exchange(&Request::get(format!("/branches?pg={pg}{FRONT_READ}")))
            .await?;
        let body: serde_json::Value = serde_json::from_slice(&body).expect("inner json");
        let heads = body["payload"]["branches"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        let canonical = heads.iter().find(|h| h["canonical"] == true);
        Ok(match (heads.len(), canonical) {
            (1, Some(head)) | (_, Some(head)) if tip_only || heads.len() == 1 => self.pay(
                "cyphr-server/receipt/tip",
                serde_json::json!({
                    "pg": pg,
                    "sequence": head["sequence"],
                    "commit_id": head["tip"],
                    "roots": { "pr": digest(1), "sr": null, "ar": null, "cr": null },
                }),
            ),
            _ => {
                let lowest = heads.iter().filter_map(|h| h["sequence"].as_u64()).min();
                self.pay(
                    "cyphr-server/receipt/held",
                    serde_json::json!({
                        "pg": pg,
                        "fork_point": {
                            "height": lowest.unwrap_or(0),
                            "pre": heads.first().map_or(serde_json::Value::Null, |h| h["pre"].clone()),
                        },
                        "heads": heads.iter().map(|h| serde_json::json!({
                            "commit_id": h["tip"],
                            "sequence": h["sequence"],
                            "held_since": null,
                        })).collect::<Vec<_>>(),
                    }),
                )
            },
        })
    }
}

impl<F: Connector + Sync> Connector for Signed<'_, F> {
    fn channel_binding(&self) -> Option<&ChannelBinding> {
        None
    }

    async fn exchange(&self, request: &Request) -> Result<Vec<u8>, ConnectError> {
        let (path, q) = query_of(&request.target);
        let asks_for_itself = q.get("pg").is_some_and(|pg| *pg == self.pg.to_string());
        match path {
            "/server" => {
                let g = &self.sk;
                Ok(self.envelope(
                    serde_json::json!({
                        "tier": "attestor",
                        "genesis": {
                            "alg": g.alg.as_str(),
                            "pub": Base64UrlUnpadded::encode_string(&g.pubb),
                            "tmb": g.tmb.to_b64(),
                            "first_seen": 1_700_000_000,
                        },
                    }),
                    Some(self.pay(
                        "cyphr-server/receipt/server",
                        serde_json::json!({ "pg": self.pg.to_string() }),
                    )),
                ))
            },
            "/patch" if asks_for_itself => Ok(self.own_patch.lock().expect("own").clone()),
            "/tip" => {
                let statement = self.heads_statement(&request.target, false).await?;
                // What the inner peer adds beside its heads (a log root and
                // the like) is its own unsigned word, passed on as such.
                let payload = match self.inner.exchange(request).await {
                    Ok(body) => serde_json::from_slice::<serde_json::Value>(&body)
                        .ok()
                        .and_then(|v| v.get("payload").cloned())
                        .unwrap_or_else(|| serde_json::json!({})),
                    Err(_) => serde_json::json!({}),
                };
                Ok(self.envelope(payload, self.signs().then_some(statement)))
            },
            "/patch" => {
                let body = self.inner.exchange(request).await?;
                let mut body: serde_json::Value =
                    serde_json::from_slice(&body).expect("inner json");
                // An Active patch attests the canonical tip; only a patch
                // that names its branches is answered by a held statement.
                let in_error = body["payload"].get("branches").is_some();
                let statement = self.heads_statement(&request.target, !in_error).await?;
                if self.signs() {
                    body["statement"] = serde_json::json!({ "kind": "signed", "coz": sign_as(&self.sk, statement) });
                }
                Ok(serde_json::to_vec(&body).expect("json"))
            },
            _ => self.inner.exchange(request).await,
        }
    }
}

/// A peer pinned over its signed front: what a pull takes. `pins` is the
/// store it was pinned into and the one a pull of it is given.
pub struct Rig<'a, F> {
    pub front: Signed<'a, F>,
    pub peer: Peer,
    pub pins: MemPins,
}

impl<'a, F: Connector + Sync> Rig<'a, F> {
    /// Pin the peer named `url` that serves `inner`, into a store of its own.
    pub async fn new(url: &str, inner: &'a F) -> Self {
        let front = Signed::new(inner).await;
        Self::over(url, front, MemPins::default()).await
    }

    /// Pin `front` at `url` into `pins`.
    pub async fn over(url: &str, front: Signed<'a, F>, pins: MemPins) -> Self {
        let peer = pin(&PeerAddr(url.to_owned()), &front, &pins, rig_clock)
            .await
            .expect("the front pins");
        Self { front, peer, pins }
    }

    pub fn as_peer(&self) -> PinnedPeer<'_, Signed<'a, F>> {
        PinnedPeer {
            peer: &self.peer,
            connector: &self.front,
        }
    }
}

// ---- a pinnable host with the knobs a hostile peer turns -----------------

/// The clock a verifier of a [`Host`] runs at.
pub const CLOCK_AT: i64 = 1_700_010_000;

pub fn fixed_clock() -> i64 {
    CLOCK_AT
}

/// A server at some URL. `/server` is signed by `signer` and names `pg`
/// (hint: `genesis`), `/patch` serves `patch` whatever is asked, and `/tip`
/// states a head of `subject()` signed by `tip_signer`. A date of `None` is
/// an undated statement. Every knob is public so one test can turn it
/// between calls.
pub struct Host {
    pub genesis: Kp,
    pub pg: cyphr::PrincipalGenesis,
    pub signer: Kp,
    pub tip_signer: Kp,
    pub server_now: Mutex<Option<i64>>,
    pub tip_now: Mutex<Option<i64>>,
    pub patch: Mutex<Vec<u8>>,
}

impl Host {
    /// A host for the principal `genesis` roots, serving `patch`, signing
    /// everything as `genesis`, dated [`CLOCK_AT`].
    pub fn new(genesis: &Kp, patch: Vec<u8>) -> Self {
        Self {
            genesis: genesis.clone(),
            pg: genesis.pg(),
            signer: genesis.clone(),
            tip_signer: genesis.clone(),
            server_now: Mutex::new(Some(CLOCK_AT)),
            tip_now: Mutex::new(Some(CLOCK_AT)),
            patch: Mutex::new(patch),
        }
    }

    pub fn serve(&self, patch: Vec<u8>) {
        *self.patch.lock().expect("patch") = patch;
    }

    fn server(&self) -> Vec<u8> {
        let (g, s) = (&self.genesis, &self.signer);
        let mut pay = serde_json::json!({
            "alg": s.alg.as_str(),
            "pg": self.pg.to_string(),
            "tmb": s.tmb.to_b64(),
            "typ": "cyphr-server/receipt/server",
        });
        if let Some(at) = *self.server_now.lock().expect("now") {
            pay["now"] = at.into();
        }
        serde_json::to_vec(&serde_json::json!({
            "v": 1,
            "payload": { "genesis": {
                "alg": g.alg.as_str(),
                "pub": Base64UrlUnpadded::encode_string(&g.pubb),
                "tmb": g.tmb.to_b64(),
                "first_seen": 1_700_000_000,
            }},
            "statement": { "kind": "signed", "coz": sign_as(s, pay) },
        }))
        .expect("json")
    }

    fn tip(&self) -> Vec<u8> {
        let (about, _) = subject();
        let s = &self.tip_signer;
        let mut pay = serde_json::json!({
            "alg": s.alg.as_str(),
            "tmb": s.tmb.to_b64(),
            "typ": "cyphr-server/receipt/tip",
            "pg": about.to_string(),
            "sequence": 0,
            "commit_id": digest(9),
            "roots": { "pr": digest(1), "sr": digest(2), "ar": digest(3), "cr": digest(4) },
        });
        if let Some(at) = *self.tip_now.lock().expect("now") {
            pay["now"] = at.into();
        }
        serde_json::to_vec(&serde_json::json!({
            "v": 1,
            "payload": {},
            "statement": { "kind": "signed", "coz": sign_as(s, pay) },
        }))
        .expect("json")
    }
}

impl Connector for Host {
    fn channel_binding(&self) -> Option<&ChannelBinding> {
        None
    }

    async fn exchange(&self, request: &Request) -> Result<Vec<u8>, ConnectError> {
        match request.target.split('?').next().unwrap_or_default() {
            "/server" => Ok(self.server()),
            "/patch" => Ok(self.patch.lock().expect("patch").clone()),
            "/tip" => Ok(self.tip()),
            other => Err(ConnectError::Unreachable(format!("no route {other}"))),
        }
    }
}
