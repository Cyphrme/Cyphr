//! Fixtures shared by the client's integration suites: real chains built
//! with `cyphr`, served as `/patch` bodies by an in-memory carrier.
//!
//! Each integration crate compiles this module independently and uses only
//! the subset it needs, so per-crate `dead_code` is inherent to the pattern
//! (the same arrangement as `cyphr-server/tests/common`).
#![allow(dead_code)]

use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr_net::{ChannelBinding, ConnectError, Connector, Request};

pub fn b64(b: u8) -> String {
    Base64UrlUnpadded::encode_string(&[b; 32])
}

/// A signing key with its thumbprint.
pub struct Kp {
    pub kp: coz::KeyPair,
    pub tmb: coz::Thumbprint,
}

pub fn kp() -> Kp {
    let kp = coz::Alg::Ed25519.generate_keypair();
    let tmb = kp
        .alg
        .compute_thumbprint(&kp.pub_bytes)
        .expect("ed25519 thumbprint");
    Kp { kp, tmb }
}

impl Kp {
    /// A second handle on the same key.
    pub fn duplicate(&self) -> Kp {
        Kp {
            kp: self.kp.clone(),
            tmb: self.tmb.clone(),
        }
    }

    /// The implicit-genesis PG this key roots (Ed25519 thumbprints are SHA-512).
    pub fn pg(&self) -> cyphr::PrincipalGenesis {
        format!("SHA-512:{}", self.tmb.to_b64())
            .parse()
            .expect("labelled genesis id")
    }

    pub fn signer(&self) -> cyphr::signer::SoftwareSigner {
        cyphr::signer::SoftwareSigner::new(
            self.kp.alg.name(),
            &self.kp.prv_bytes,
            &self.kp.pub_bytes,
            &self.tmb,
        )
    }

    pub fn domain_key(&self, first_seen: i64) -> cyphr::Key {
        cyphr::Key::new(
            self.kp.alg.name().to_string(),
            self.tmb.clone(),
            self.kp.pub_bytes.clone(),
        )
        .expect("key binds its tmb")
        .with_first_seen(first_seen)
    }
}

/// A principal with a single-key genesis on `genesis` (its genesis commit,
/// SPEC 5.1, committed by `new`), grown one `key/create` commit at a time.
/// `commit` returns the commit's wire blobs (base64url of each coz JSON,
/// introduced keys embedded), exactly what `/patch` carries; `patch` serves
/// the genesis commit first, then the given commits.
pub struct Chain<'a> {
    pub genesis: &'a Kp,
    pub principal: cyphr::Principal<cyphr::eml::MemoryStorage>,
    /// The wire blobs of the genesis commit, the chain's first entry.
    pub genesis_commit: Vec<String>,
}

impl<'a> Chain<'a> {
    pub async fn new(genesis: &'a Kp) -> Self {
        let mut principal = cyphr::Principal::implicit(genesis.domain_key(1_700_000_000))
            .await
            .expect("implicit genesis");
        principal
            .commit_genesis(&genesis.signer(), &[], 1_700_000_000, "cyphr.me")
            .await
            .expect("genesis commit");
        let genesis_commit = wire_commit(principal.commits().last().expect("genesis commit"));
        Self {
            genesis,
            principal,
            genesis_commit,
        }
    }

    /// The PG: the genesis commit creates only the genesis key, so it is
    /// that key's thumbprint.
    pub fn pg(&self) -> cyphr::PrincipalGenesis {
        format!("SHA-512:{}", self.genesis.tmb.to_b64())
            .parse()
            .expect("labelled genesis id")
    }

    /// A `/patch` body carrying the genesis commit, then `entries`.
    pub fn patch(&self, entries: &[Vec<String>]) -> Vec<u8> {
        let mut all = vec![self.genesis_commit.clone()];
        all.extend_from_slice(entries);
        patch_body(&all)
    }

    pub async fn commit(&mut self, introduce: &Kp, now: i64) -> Vec<String> {
        let g = self.genesis;
        let pay = serde_json::to_vec(&serde_json::json!({
            "alg": g.kp.alg.name(),
            "id": introduce.tmb.to_b64(),
            "now": now,
            "tmb": g.tmb.to_b64(),
            "typ": "cyphr.me/cyphr/key/create",
        }))
        .expect("pay json");
        let (sig, cad) =
            coz::sign_json(&pay, g.kp.alg.name(), &g.kp.prv_bytes, &g.kp.pub_bytes).expect("sign");
        let czd = coz::czd_for_alg(&cad, &sig, g.kp.alg.name()).expect("czd");

        let mut scope = self.principal.begin_commit();
        scope
            .verify_and_apply(&pay, &sig, czd, Some(introduce.domain_key(now)))
            .expect("key/create applies");
        scope
            .finalize_with_software(
                &cyphr::signer::SoftwareSigner::new(
                    g.kp.alg.name(),
                    &g.kp.prv_bytes,
                    &g.kp.pub_bytes,
                    &g.tmb,
                ),
                now,
                "cyphr.me",
            )
            .await
            .expect("commit finalizes");

        wire_commit(self.principal.commits().last().expect("a commit exists"))
    }
}

/// The cozies of `commit` as base64url wire blobs, each introduced key
/// carried on its coz as a `key` member for [`patch_body`] to move into the
/// entry's `keys`.
pub fn wire_commit(commit: &cyphr::Commit) -> Vec<String> {
    commit
        .iter_all_cozies()
        .map(|cz| {
            let mut coz = serde_json::to_value(cz.raw()).expect("coz json");
            if let Some(key) = cz.new_key() {
                coz["key"] = serde_json::json!({
                    "alg": key.alg(),
                    "pub": Base64UrlUnpadded::encode_string(key.pub_key()),
                    "tmb": key.tmb().to_b64(),
                });
            }
            Base64UrlUnpadded::encode_string(&serde_json::to_vec(&coz).expect("json"))
        })
        .collect()
}

impl Chain<'_> {
    /// A commit in which `victim` revokes itself (SPEC section 4.2.4), the
    /// commit finalized by the genesis key. Returns the wire blobs.
    pub async fn revoke(&mut self, victim: &Kp, now: i64) -> Vec<String> {
        let finalizer = self.genesis;
        self.revoke_by(victim, finalizer, now).await
    }

    /// [`Chain::revoke`] with the commit finalized by `g`, a key active
    /// in the chain: how a key that is not the genesis key removes the
    /// genesis key itself.
    pub async fn revoke_by(&mut self, victim: &Kp, g: &Kp, now: i64) -> Vec<String> {
        let pay = serde_json::to_vec(&serde_json::json!({
            "alg": victim.kp.alg.name(),
            "now": now,
            "rvk": now,
            "tmb": victim.tmb.to_b64(),
            "typ": "cyphr.me/cyphr/key/revoke",
        }))
        .expect("pay json");
        let (sig, cad) = coz::sign_json(
            &pay,
            victim.kp.alg.name(),
            &victim.kp.prv_bytes,
            &victim.kp.pub_bytes,
        )
        .expect("sign");
        let czd = coz::czd_for_alg(&cad, &sig, victim.kp.alg.name()).expect("czd");
        let mut scope = self.principal.begin_commit();
        scope
            .verify_and_apply(&pay, &sig, czd, None)
            .expect("self-revoke applies");
        scope
            .finalize_with_software(
                &cyphr::signer::SoftwareSigner::new(
                    g.kp.alg.name(),
                    &g.kp.prv_bytes,
                    &g.kp.pub_bytes,
                    &g.tmb,
                ),
                now,
                "cyphr.me",
            )
            .await
            .expect("commit finalizes");
        self.principal
            .commits()
            .last()
            .expect("a commit exists")
            .iter_all_cozies()
            .map(|cz| {
                Base64UrlUnpadded::encode_string(&serde_json::to_vec(cz.raw()).expect("coz json"))
            })
            .collect()
    }
}

impl Chain<'_> {
    /// A data action of `typ` signed by the genesis key and recorded on the
    /// local principal; returns its wire blob, to be sent before the commit
    /// it precedes.
    pub fn action(&mut self, typ: &str, now: i64) -> String {
        self.action_by(self.genesis, typ, now)
    }

    /// [`Chain::action`] signed by `g`, a key active in the chain.
    pub fn action_by(&mut self, g: &Kp, typ: &str, now: i64) -> String {
        let pay = serde_json::to_vec(&serde_json::json!({
            "alg": g.kp.alg.name(),
            "now": now,
            "tmb": g.tmb.to_b64(),
            "typ": typ,
        }))
        .expect("pay json");
        let (sig, cad) =
            coz::sign_json(&pay, g.kp.alg.name(), &g.kp.prv_bytes, &g.kp.pub_bytes).expect("sign");
        let czd = coz::czd_for_alg(&cad, &sig, g.kp.alg.name()).expect("czd");
        self.principal
            .verify_and_record_action(&pay, &sig, czd)
            .expect("action records");
        let coz: serde_json::Value = serde_json::json!({
            "pay": serde_json::from_slice::<serde_json::Value>(&pay).expect("pay"),
            "sig": Base64UrlUnpadded::encode_string(&sig),
        });
        Base64UrlUnpadded::encode_string(&serde_json::to_vec(&coz).expect("json"))
    }
}

/// One entry's base64url cozies as the bundle `/patch` serves (SPEC
/// 4.6.2): its data actions, each transaction coz a transaction of its own,
/// and every `key` member moved to the entry's `keys`. A coz with no
/// parseable `key` member keeps its exact bytes. Actions travel before
/// the transactions, so an action listed after one is a test defect.
pub fn entry_bundle(i: usize, blobs: &[String]) -> serde_json::Value {
    let (mut actions, mut txs, mut keys) =
        (Vec::new(), Vec::new(), Vec::<serde_json::Value>::new());
    for blob in blobs {
        let mut coz: serde_json::Value =
            serde_json::from_slice(&Base64UrlUnpadded::decode_vec(blob).expect("b64"))
                .unwrap_or_default();
        let mut wire = blob.clone();
        let key = coz.get("key").cloned();
        if let Some(key) = key.filter(|k| k.get("tmb").is_some() && k.get("pub").is_some()) {
            coz.as_object_mut().expect("coz object").remove("key");
            wire = Base64UrlUnpadded::encode_string(&serde_json::to_vec(&coz).expect("json"));
            if !keys.iter().any(|k| k["tmb"] == key["tmb"]) {
                keys.push(key);
            }
        }
        let is_action = coz["pay"]["typ"]
            .as_str()
            .is_some_and(|t| !cyphr::parsed_coz::typ::is_transaction(t));
        if is_action {
            assert!(
                txs.is_empty(),
                "an entry carries its actions before its transactions"
            );
            actions.push(wire);
        } else {
            txs.push(vec![wire]);
        }
    }
    serde_json::json!({ "sequence": i, "actions": actions, "txs": txs, "keys": keys })
}

/// A `/patch` body carrying `entries` (one blob list per bundle).
pub fn patch_body(entries: &[Vec<String>]) -> Vec<u8> {
    let entries: Vec<_> = entries
        .iter()
        .enumerate()
        .map(|(i, blobs)| entry_bundle(i, blobs))
        .collect();
    serde_json::to_vec(&serde_json::json!({
        "v": 1,
        "payload": { "entries": entries },
        "statement": { "kind": "unsigned" },
    }))
    .expect("patch json")
}

/// An in-memory carrier serving whatever body is set, counting exchanges.
pub struct Pipe {
    pub body: Mutex<Vec<u8>>,
    pub exchanges: AtomicUsize,
}

impl Pipe {
    pub fn new(body: Vec<u8>) -> Self {
        Self {
            body: Mutex::new(body),
            exchanges: AtomicUsize::new(0),
        }
    }

    pub fn serve(&self, body: Vec<u8>) {
        *self.body.lock().expect("pipe lock") = body;
    }

    pub fn exchanges(&self) -> usize {
        self.exchanges.load(Ordering::SeqCst)
    }
}

impl Connector for Pipe {
    fn channel_binding(&self) -> Option<&ChannelBinding> {
        None
    }

    async fn exchange(&self, _request: &Request) -> Result<Vec<u8>, ConnectError> {
        self.exchanges.fetch_add(1, Ordering::SeqCst);
        Ok(self.body.lock().expect("pipe lock").clone())
    }
}

pub fn sign_as(signer: &Kp, pay: serde_json::Value) -> serde_json::Value {
    let bytes = serde_json::to_vec(&pay).expect("pay json");
    let (sig, _) = coz::sign_json(
        &bytes,
        signer.kp.alg.name(),
        &signer.kp.prv_bytes,
        &signer.kp.pub_bytes,
    )
    .expect("sign");
    serde_json::json!({ "pay": pay, "sig": Base64UrlUnpadded::encode_string(&sig) })
}

/// The principal a tip statement is about (not the peer's own).
pub fn subject() -> (cyphr::PrincipalGenesis, coz::Thumbprint) {
    (
        digest(7).parse().expect("labelled id"),
        coz::Thumbprint::from_bytes(vec![7; 32]),
    )
}

pub fn digest(b: u8) -> String {
    format!("SHA-256:{}", b64(b))
}

/// A `/tip` envelope signed by `signer`.
pub fn tip_envelope(signer: &Kp) -> serde_json::Value {
    let (pr, _) = subject();
    let pay = serde_json::json!({
        "alg": signer.kp.alg.name(),
        "now": 1_700_000_500,
        "tmb": signer.tmb.to_b64(),
        "typ": "cyphr-server/receipt/tip",
        "pg": pr.to_string(),
        "sequence": 1,
        "commit_id": digest(9),
        "roots": { "pr": digest(1), "sr": digest(2), "ar": digest(3), "cr": digest(4) },
    });
    serde_json::json!({
        "v": 1,
        "payload": {},
        "statement": { "kind": "signed", "coz": sign_as(signer, pay) },
    })
}

/// A peer serving one principal's genesis commit as its whole chain, in
/// the unsigned answer envelope the suite's mirrors use.
pub struct GenesisMirror {
    id: String,
    entry: serde_json::Value,
    /// The naked-revoke envelopes it serves at `/revoked`.
    pub revoked: Vec<serde_json::Value>,
}

impl GenesisMirror {
    pub fn of(chain: &Chain<'_>) -> Self {
        let id = chain
            .principal
            .commits()
            .last()
            .expect("genesis")
            .tr()
            .0
            .tagged_first()
            .expect("commit id")
            .to_string();
        Self {
            id,
            entry: entry_bundle(0, &chain.genesis_commit),
            revoked: Vec::new(),
        }
    }
}

impl Connector for GenesisMirror {
    fn channel_binding(&self) -> Option<&ChannelBinding> {
        None
    }

    async fn exchange(&self, request: &Request) -> Result<Vec<u8>, ConnectError> {
        let path = request.target.split('?').next().unwrap_or_default();
        let payload = match path {
            "/branches" => serde_json::json!({ "branches": [{
                "tip": self.id, "pre": null, "sequence": 0, "canonical": true,
            }] }),
            "/patch" => serde_json::json!({ "entries": [self.entry] }),
            "/evidence" => serde_json::json!({ "items": [] }),
            "/revoked" => serde_json::json!({ "revoked": self.revoked }),
            other => return Err(ConnectError::Unreachable(format!("no route {other}"))),
        };
        Ok(serde_json::to_vec(
            &serde_json::json!({ "v": 1, "payload": payload, "statement": { "kind": "unsigned" } }),
        )
        .expect("json"))
    }
}

/// A naked revoke of `victim`, self-signed as SPEC 4.6.1 asks, disclosing
/// the victim's key in `keys`.
pub fn naked_revoke(victim: &Kp, rvk: i64) -> serde_json::Value {
    let pay = serde_json::json!({
        "alg": victim.kp.alg.name(),
        "now": rvk,
        "rvk": rvk,
        "tmb": victim.tmb.to_b64(),
        "typ": "cyphr.me/cyphr/key/revoke",
    });
    let bytes = serde_json::to_vec(&pay).expect("pay");
    let (sig, _) = coz::sign_json(
        &bytes,
        victim.kp.alg.name(),
        &victim.kp.prv_bytes,
        &victim.kp.pub_bytes,
    )
    .expect("sign");
    serde_json::json!({
        "pay": pay,
        "sig": Base64UrlUnpadded::encode_string(&sig),
        "keys": [{
            "alg": victim.kp.alg.name(),
            "pub": Base64UrlUnpadded::encode_string(&victim.kp.pub_bytes),
        }],
    })
}

// ---- a signed front for the suite's unsigned peers ------------------------

use std::collections::BTreeMap;

use cyphr_net::gossip::{Peer, PeerAddr, PinError, PinStore, PinnedPeer, pin};

/// An in-memory pin store.
#[derive(Default)]
pub struct MemPins(Mutex<BTreeMap<String, cyphr::PrincipalGenesis>>);

impl PinStore for MemPins {
    async fn pinned(&self, url: &str) -> Result<Option<cyphr::PrincipalGenesis>, PinError> {
        Ok(self.0.lock().expect("pins").get(url).cloned())
    }

    async fn record(&self, url: &str, pg: &cyphr::PrincipalGenesis) -> Result<(), PinError> {
        self.0
            .lock()
            .expect("pins")
            .insert(url.to_owned(), pg.clone());
        Ok(())
    }

    async fn forget(&self, url: &str) -> Result<(), PinError> {
        self.0.lock().expect("pins").remove(url);
        Ok(())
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
    own_patch: Vec<u8>,
    withheld: std::sync::atomic::AtomicBool,
}

const SERVED_AT: i64 = 1_700_000_150;

impl<'a, F: Connector> Signed<'a, F> {
    pub async fn new(inner: &'a F) -> Self {
        let sk = kp();
        let chain = Chain::new(&sk).await;
        let (pg, own_patch) = (chain.pg(), chain.patch(&[]));
        drop(chain);
        Self {
            inner,
            sk,
            pg,
            own_patch,
            withheld: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// From now on answer the peer's statements of its heads unsigned, as
    /// a server that lost its key or an impostor at the URL would.
    pub fn withhold(&self, withheld: bool) {
        self.withheld.store(withheld, Ordering::SeqCst);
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
            "alg": self.sk.kp.alg.name(),
            "now": SERVED_AT,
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
        let pg = q.get("pg").cloned().unwrap_or_default();
        let body = self
            .inner
            .exchange(&Request::get(format!("/branches?pg={pg}")))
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
                            "alg": g.kp.alg.name(),
                            "pub": Base64UrlUnpadded::encode_string(&g.kp.pub_bytes),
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
            "/patch" if asks_for_itself => Ok(self.own_patch.clone()),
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

/// A peer pinned over its signed front: what a pull takes.
pub struct Rig<'a, F> {
    pub front: Signed<'a, F>,
    pub peer: Peer,
}

impl<'a, F: Connector + Sync> Rig<'a, F> {
    /// Pin the peer named `url` that serves `inner`.
    pub async fn new(url: &str, inner: &'a F) -> Self {
        let front = Signed::new(inner).await;
        let peer = pin(&PeerAddr(url.to_owned()), &front, &MemPins::default())
            .await
            .expect("the front pins");
        Self { front, peer }
    }

    pub fn as_peer(&self) -> PinnedPeer<'_, Signed<'a, F>> {
        PinnedPeer {
            peer: &self.peer,
            connector: &self.front,
        }
    }
}

// ---- a pinnable host with the knobs a hostile peer turns -----------------

/// The real clock, for statements a verifier judges for freshness.
pub fn now() -> i64 {
    cyphr::principal::system_clock()
}

/// A server at some URL. `/server` is signed by `signer` and names `pg`
/// (hint: `genesis`), `/patch` serves `patch` whatever is asked, and `/tip`
/// states a head of `subject()` signed by `tip_signer`, dated `tip_now`
/// (`None`: undated). Every knob is public so one test can turn it between
/// calls.
pub struct Host {
    pub genesis: Kp,
    pub pg: cyphr::PrincipalGenesis,
    pub signer: Kp,
    pub tip_signer: Kp,
    pub server_now: Mutex<i64>,
    pub tip_now: Mutex<Option<i64>>,
    pub patch: Mutex<Vec<u8>>,
}

impl Host {
    /// A host for the principal `genesis` roots, serving `patch`, and
    /// signing everything as `genesis`, dated now.
    pub fn new(genesis: &Kp, patch: Vec<u8>) -> Self {
        Self {
            genesis: genesis.duplicate(),
            pg: genesis.pg(),
            signer: genesis.duplicate(),
            tip_signer: genesis.duplicate(),
            server_now: Mutex::new(now()),
            tip_now: Mutex::new(Some(now())),
            patch: Mutex::new(patch),
        }
    }

    pub fn serve(&self, patch: Vec<u8>) {
        *self.patch.lock().expect("patch") = patch;
    }

    fn server(&self) -> Vec<u8> {
        let (g, s) = (&self.genesis, &self.signer);
        let at = *self.server_now.lock().expect("now");
        serde_json::to_vec(&serde_json::json!({
            "v": 1,
            "payload": { "genesis": {
                "alg": g.kp.alg.name(),
                "pub": Base64UrlUnpadded::encode_string(&g.kp.pub_bytes),
                "tmb": g.tmb.to_b64(),
                "first_seen": 1_700_000_000,
            }},
            "statement": { "kind": "signed", "coz": sign_as(s, serde_json::json!({
                "alg": s.kp.alg.name(),
                "now": at,
                "pg": self.pg.to_string(),
                "tmb": s.tmb.to_b64(),
                "typ": "cyphr-server/receipt/server",
            })) },
        }))
        .expect("json")
    }

    fn tip(&self) -> Vec<u8> {
        let (about, _) = subject();
        let s = &self.tip_signer;
        let mut pay = serde_json::json!({
            "alg": s.kp.alg.name(),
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
