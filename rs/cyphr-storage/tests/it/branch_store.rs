//! A fork of a stored principal is kept as a branch, never merged (G1).
//!
//! Single-writer-per-principal (AGENTS.md I2) forbids merging, not
//! knowing: a commit that takes an already-taken position is refused as
//! the principal's tip, but a commit that verifies at its `pre` is
//! evidence of a fork and the store retains it, indexed by `pre`, beside
//! the canonical chain. Every scenario here runs over the engine seam on
//! real signed commits.
//!
//! The tests that touch the retention API (`StorageEngine::list_branches`,
//! `EngineError::BranchLimit`) were written red against a base that lacked
//! it; the others characterise behaviour that must survive retention.

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::PrincipalGenesis;
use cyphr::replay::WireBundle;
use cyphr_storage::Genesis;
use cyphr_storage::blob::{BlobStore, MemoryBlobStore};
use cyphr_storage::engine::StorageEngine;
use cyphr_storage::index::{Indexer as _, MemoryIndexer};
use test_fixtures::PushWire as _;
use test_fixtures::kit::Kp;

use crate::common::EngineJson as _;

const NOW: i64 = 1_700_100_000;

type Engine = StorageEngine<MemoryBlobStore, MemoryIndexer>;

/// Apply `pay` signed by `signer` (optionally introducing `sidecar`) and
/// finalize the commit with `finalizer`.
async fn apply(
    p: &mut cyphr::Principal,
    signer: &Kp,
    finalizer: &Kp,
    pay: serde_json::Value,
    sidecar: Option<cyphr::Key>,
    now: i64,
) {
    let pay = serde_json::to_vec(&pay).expect("pay");
    let (sig, cad) = test_fixtures::sign_unchecked(&signer.alg, signer.prv(), &pay).expect("sign");
    let czd = coz::czd_for_alg(&cad, &sig, &signer.alg).expect("czd");
    let mut scope = p.begin_commit();
    scope
        .verify_and_apply(&pay, &sig, czd, sidecar)
        .expect("apply");
    scope
        .finalize_with_software(&finalizer.signer(), now, "cyphr.me")
        .await
        .expect("finalize");
}

fn create_pay(signer: &Kp, new: &Kp, now: i64) -> serde_json::Value {
    serde_json::json!({
        "alg": signer.alg, "id": new.tmb.to_b64(), "now": now,
        "tmb": signer.tmb.to_b64(), "typ": "cyphr.me/cyphr/key/create"
    })
}

/// `signer` creates `new` at time `now` and finalizes the commit itself.
/// Distinct `now` values give distinct commits at one position.
async fn create_key(p: &mut cyphr::Principal, signer: &Kp, new: &Kp, now: i64) {
    apply(
        p,
        signer,
        signer,
        create_pay(signer, new, now),
        Some(new.key()),
        now,
    )
    .await;
}

/// The wire bundle of commit `i` of `p` (SPEC 4.6.2): its keys travel in
/// `keys`, so the principal's genesis is recoverable from its genesis
/// commit's `key/create`s (SPEC 5.1).
fn blobs(p: &cyphr::Principal, i: usize) -> WireBundle {
    WireBundle::of_commit(p.commits().nth(i).expect("commit"))
}

/// The principal with genesis keys `keys` (the first signs), after its
/// genesis commit at `now` (SPEC 5.1).
async fn genesis_of(keys: &[&Kp], now: i64) -> cyphr::Principal {
    let mut p = cyphr::Principal::implicit(keys[0].key())
        .await
        .expect("genesis");
    let others: Vec<cyphr::Key> = keys[1..].iter().map(|k| k.key()).collect();
    p.commit_genesis(&keys[0].signer(), &others, now, "cyphr.me")
        .await
        .expect("genesis commit");
    p
}

/// A principal with one shared commit (position 0, its genesis commit, in
/// which `golden` creates itself and `key_a`) and any number of rival
/// commits at position 1, every one signed by `golden`, a key active at
/// their common `pre` (the Principal Root after commit 0).
struct Fork {
    genesis: Genesis,
    id: PrincipalGenesis,
    pre: String,
    /// Commit 0, shared by every branch.
    first: WireBundle,
    /// Rival commits at position 1; each is valid on its own.
    rivals: Vec<WireBundle>,
    /// Commit 0's principal state, for building more rivals.
    base: cyphr::Principal,
    golden: Kp,
}

impl Fork {
    async fn new(rivals: usize) -> Self {
        Self::over(rivals, &[]).await
    }

    /// [`Self::new`] with the pool keys `extra` in the genesis too: more
    /// keys of the fork point, each of which speaks at the fork.
    async fn over(rivals: usize, extra: &[&str]) -> Self {
        let pool = test_fixtures::Pool::load_default();
        let golden = Kp::of(&pool, "golden");
        let key_a = Kp::of(&pool, "key_a");
        let mut keys = vec![&golden, &key_a];
        let extra: Vec<Kp> = extra.iter().map(|name| Kp::of(&pool, name)).collect();
        keys.extend(&extra);
        let genesis = Genesis::Disclosed(keys.iter().map(|k| k.key()).collect());
        let base = genesis_of(&keys, NOW).await;
        let pre = base.pr_tagged().expect("pr after commit 0");
        let first = blobs(&base, 0);
        let id = test_fixtures::bundle::genesis_id(&first).expect("genesis id");
        let mut fork = Self {
            genesis,
            id,
            pre,
            first,
            rivals: Vec::new(),
            base,
            golden,
        };
        for n in 0..rivals {
            fork.add_rival(n as i64).await;
        }
        fork
    }

    /// The principal after the rival commit `salt` at position 1.
    async fn rival_state(&self, salt: i64) -> cyphr::Principal {
        let pool = test_fixtures::Pool::load_default();
        let mut p = self.base.fork().await.expect("fork");
        let new = Kp::of(&pool, if salt % 2 == 0 { "key_b" } else { "alice" });
        create_key(&mut p, &self.golden, &new, NOW + 1 + salt).await;
        p
    }

    /// One more valid commit at position 1; `salt` makes it distinct.
    async fn add_rival(&mut self, salt: i64) {
        let p = self.rival_state(salt).await;
        self.rivals.push(blobs(&p, 1));
    }

    /// A second, divergent genesis commit of the same principal (the same
    /// genesis keys, so the same PG, at another time).
    async fn second_genesis(&self) -> WireBundle {
        let key_a = Kp::of(&test_fixtures::Pool::load_default(), "key_a");
        blobs(&genesis_of(&[&self.golden, &key_a], NOW + 7).await, 0)
    }

    async fn submit(
        &self,
        e: &Engine,
        bundle: &WireBundle,
    ) -> Result<(), cyphr_storage::engine::EngineError> {
        e.push_wire(&self.id, Some(self.genesis.clone()), bundle)
            .await
            .map(|_| ())
    }

    /// A fresh engine holding commit 0 and then `order` of the rivals.
    async fn engine_with(
        &self,
        order: &[usize],
    ) -> (Engine, Vec<Result<(), cyphr_storage::engine::EngineError>>) {
        let e = StorageEngine::new(MemoryBlobStore::new(), MemoryIndexer::new());
        self.submit(&e, &self.first).await.expect("commit 0");
        let mut outcomes = Vec::new();
        for &i in order {
            outcomes.push(self.submit(&e, &self.rivals[i]).await);
        }
        (e, outcomes)
    }
}

/// Every durable branch manifest in the engine's blob store, as JSON.
async fn branch_manifests(e: &Engine) -> Vec<serde_json::Value> {
    let store = e.blob_store();
    let mut found = Vec::new();
    for hash in store.iter().await.expect("iter") {
        let data = store
            .get(&hash.expect("hash"))
            .await
            .expect("get")
            .expect("stored");
        if let Some(json) = data.strip_prefix(cyphr_storage::engine::BRANCH_MANIFEST_PREFIX) {
            found.push(serde_json::from_slice(json).expect("manifest json"));
        }
    }
    found
}

async fn blob_count(e: &Engine) -> usize {
    e.blob_store()
        .iter()
        .await
        .expect("iter")
        .collect::<Result<Vec<_>, _>>()
        .expect("hashes")
        .len()
}

/// Backs the survival half of G1: a commit at a taken position is refused
/// as the tip and the principal's tip and commit count do not move. Turns
/// red if retention lets the rival become, or move, the tip. A green
/// characterization test at the engine seam; the end-to-end 409 is
/// `principal_id_canonical.rs`.
#[tokio::test]
async fn fork_commit_is_refused_as_the_tip() {
    let f = Fork::new(2).await;
    let (e, outcomes) = f.engine_with(&[0]).await;
    assert!(
        outcomes[0].is_ok(),
        "the first rival is the canonical commit"
    );
    let before = e.get_tip(&f.id).await.expect("tip").expect("stored");
    assert_eq!(before.commit_count, 2);

    let refused = f.submit(&e, &f.rivals[1]).await;
    assert!(
        refused.is_err(),
        "a commit at a taken position must be refused"
    );

    let after = e.get_tip(&f.id).await.expect("tip").expect("stored");
    assert_eq!(
        (&after.commit_id, &after.pr, after.commit_count),
        (&before.commit_id, &before.pr, before.commit_count),
        "the refused fork moved the tip"
    );
}

/// Backs a-verify: a bundle that does not verify at its `pre` retains
/// nothing -- the engine's blob count and tip are unchanged. Turns red if
/// retention stores a rival before (or without) verifying it, e.g. keeps
/// the blobs of a bad signature. Here the signature is corrupted. Green
/// today; must stay green. Unit-level: the invalid bundle is cheaper to
/// build by corrupting a valid one than as a scenario.
#[tokio::test]
async fn unverifiable_rival_is_refused_and_stores_nothing() {
    let f = Fork::new(2).await;
    let (e, _) = f.engine_with(&[0]).await;
    let blobs_before = blob_count(&e).await;
    let tip_before = e.get_tip(&f.id).await.expect("tip").expect("stored");

    let mut bad = f.rivals[1].clone();
    let mut coz: serde_json::Value = serde_json::from_slice(&bad.txs[0][0]).expect("coz");
    let sig = coz["sig"].as_str().expect("sig").to_string();
    let mut raw = Base64UrlUnpadded::decode_vec(&sig).expect("sig b64");
    raw[0] ^= 0xff;
    coz["sig"] = serde_json::Value::String(Base64UrlUnpadded::encode_string(&raw));
    bad.txs[0][0] = serde_json::to_vec(&coz).expect("coz bytes");

    assert!(f.submit(&e, &bad).await.is_err(), "bad signature accepted");
    assert_eq!(
        blob_count(&e).await,
        blobs_before,
        "a refused bundle left blobs"
    );
    let tip_after = e.get_tip(&f.id).await.expect("tip").expect("stored");
    assert_eq!(tip_after.commit_id, tip_before.commit_id);
}

/// Backs the survival half of G1 at sequence 0: a second genesis commit
/// from the same key is refused as the tip and the tip does not move.
/// Turns red if retention lets the second genesis replace the first.
/// Green today. End to end at the engine seam: yes.
#[tokio::test]
async fn second_genesis_is_refused_as_the_tip() {
    let f = Fork::new(0).await;
    let (e, _) = f.engine_with(&[]).await;
    let before = e.get_tip(&f.id).await.expect("tip").expect("stored");
    assert!(
        f.submit(&e, &f.second_genesis().await).await.is_err(),
        "a second commit 0 must be refused"
    );
    let after = e.get_tip(&f.id).await.expect("tip").expect("stored");
    assert_eq!(
        (&after.commit_id, after.commit_count),
        (&before.commit_id, before.commit_count)
    );
}

/// A principal whose `golden` key is revoked at position 1 (`golden`
/// self-revokes, `key_a` finalizes), so `golden` is active at the `pre` of
/// position 1 and revoked at the `pre` of position 2.
struct Revoked {
    f: Fork,
    key_a: Kp,
    /// The principal after the revocation, position 1.
    canonical: cyphr::Principal,
    /// A rival AT the revocation position, signed while golden was active.
    theft: WireBundle,
}

async fn revoked() -> Revoked {
    let f = Fork::new(0).await;
    let pool = test_fixtures::Pool::load_default();
    let key_a = Kp::of(&pool, "key_a");
    let mut canonical = f.base.fork().await.expect("fork");
    apply(
        &mut canonical,
        &f.golden,
        &key_a,
        serde_json::json!({"alg": f.golden.alg, "now": NOW + 10, "rvk": NOW + 10,
                           "tmb": f.golden.tmb.to_b64(), "typ": "cyphr.me/cyphr/key/revoke"}),
        None,
        NOW + 10,
    )
    .await;
    let mut rival = f.base.fork().await.expect("fork");
    create_key(&mut rival, &f.golden, &Kp::of(&pool, "key_b"), NOW + 11).await;
    let theft = blobs(&rival, 1);
    Revoked {
        f,
        key_a,
        canonical,
        theft,
    }
}

/// Position 2 on the revoked chain, hand-built because the `Principal` API
/// will not apply a revoked key: `key_a` (active) builds a valid commit
/// creating `key_c`, then its transaction coz is re-signed by the revoked
/// `golden` through `coz` directly. Its arrow cannot match (the state
/// root after a revoked-key transaction cannot be computed), so the
/// closing coz is not self-consistent with the swapped transaction.
async fn after_revocation(r: &Revoked) -> WireBundle {
    let pool = test_fixtures::Pool::load_default();
    let mut q = r.canonical.fork().await.expect("fork");
    create_key(&mut q, &r.key_a, &Kp::of(&pool, "bob"), NOW + 12).await;
    let mut bundle = blobs(&q, 2);
    let mut coz_v: serde_json::Value = serde_json::from_slice(&bundle.txs[0][0]).expect("tx coz");
    coz_v["pay"]["tmb"] = serde_json::json!(r.f.golden.tmb.to_b64());
    coz_v["pay"]["alg"] = serde_json::json!(r.f.golden.alg);
    let pay = serde_json::to_vec(&coz_v["pay"]).expect("pay");
    let (sig, _) =
        test_fixtures::sign_unchecked(&r.f.golden.alg, r.f.golden.prv(), &pay).expect("sign");
    coz_v["sig"] = serde_json::Value::String(Base64UrlUnpadded::encode_string(&sig));
    let obj = coz_v.as_object_mut().expect("coz object");
    obj.remove("cad");
    obj.remove("czd");
    bundle.txs[0][0] = serde_json::to_vec(&coz_v).expect("coz bytes");
    bundle
}

/// Backs SPEC 6.4: a revoke inside a commit stops the key from the commit's
/// receipt on every branch, not on its own branch only (the spec author on
/// #203: "A revoked stops the key at the time the revoke was received").
/// The canonical commit at 1 revokes `golden`. A `golden`-signed rival R at
/// 1 dated after that receipt is refused as a dead key and not kept ("Why
/// would we keep an invalid signature?"), and so is B over R, so the
/// principal stays Active on the revoking chain, at the engine seam every
/// holder ingests through. Turns red if an in-chain revoke leaves the key
/// alive on a rival branch.
#[tokio::test]
async fn an_in_chain_revoke_stops_the_key_on_every_branch() {
    let r = revoked().await;
    let e = StorageEngine::new(MemoryBlobStore::new(), MemoryIndexer::new());
    r.f.submit(&e, &r.f.first).await.expect("commit 0");
    r.f.submit(&e, &blobs(&r.canonical, 1))
        .await
        .expect("the revocation");
    let pool = test_fixtures::Pool::load_default();
    let after = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs() as i64
        + 10;
    let mut rival = r.f.base.fork().await.expect("fork");
    create_key(&mut rival, &r.f.golden, &Kp::of(&pool, "key_b"), after).await;
    create_key(&mut rival, &r.f.golden, &Kp::of(&pool, "bob"), after + 1).await;
    for position in [1, 2] {
        let refused = r.f.submit(&e, &blobs(&rival, position)).await;
        assert!(
            matches!(
                refused,
                Err(cyphr_storage::engine::EngineError::DeadKey { .. })
            ),
            "position {position}: {refused:?}"
        );
    }
    assert!(!e.is_errored(&r.f.id).await.expect("verdict"));
    assert_eq!(e.list_branches(&r.f.id).await.expect("branches").len(), 1);
}

/// Backs the retention bound on promotion: `golden` already has its
/// [`BRANCH_PER_KEY`](cyphr_storage::engine::BRANCH_PER_KEY) rivals
/// retained at position 1 beside its canonical commit there, and
/// `key_a`'s rival R at 1 is extended by B. The promotion swaps R for the
/// displaced canonical commit one for one: it is admitted whatever
/// `golden`'s quota holds, B is the tip, and the retained set does not
/// grow. Turns red if a full quota refuses the promotion or the retained
/// set outgrows its size before it.
#[tokio::test]
async fn promotion_swaps_retained_commits_one_for_one() {
    let f = Fork::new(3).await;
    let (e, outcomes) = f.engine_with(&[0, 1, 2]).await;
    assert!(outcomes[0].is_ok(), "rival 0 is the canonical commit");
    let pool = test_fixtures::Pool::load_default();
    let key_a = Kp::of(&pool, "key_a");
    let mut r = f.base.fork().await.expect("fork");
    create_key(&mut r, &key_a, &Kp::of(&pool, "bob"), NOW + 20).await;
    create_key(&mut r, &key_a, &Kp::of(&pool, "carol"), NOW + 21).await;
    assert!(f.submit(&e, &blobs(&r, 1)).await.is_err(), "R is a rival");
    let held = e.list_branches(&f.id).await.expect("branches").len();
    f.submit(&e, &blobs(&r, 2))
        .await
        .expect("B promotes R whatever golden's quota holds");
    assert_eq!(
        e.get_tip(&f.id)
            .await
            .expect("tip")
            .expect("held")
            .pr
            .to_string(),
        r.pr_tagged().expect("pr"),
        "B is the tip"
    );
    assert_eq!(e.list_branches(&f.id).await.expect("branches").len(), held);
}

/// A commit that was ever canonical is never removed (I1: the
/// blobs are the truth, so a rebuild must serve what the live store
/// served). After the promotion in the test above `golden` holds three
/// retained rivals, one past its quota, because the displaced canonical
/// commit is retained without quota. A from-scratch rebuild must answer
/// exactly as the live store does. Turns red if the rebuild applies the
/// admission quota to a displaced commit and drops one.
#[tokio::test]
async fn rebuild_keeps_a_displaced_commit_past_the_quota() {
    let f = Fork::new(3).await;
    let (e, _) = f.engine_with(&[0, 1, 2]).await;
    let pool = test_fixtures::Pool::load_default();
    let key_a = Kp::of(&pool, "key_a");
    let mut r = f.base.fork().await.expect("fork");
    create_key(&mut r, &key_a, &Kp::of(&pool, "bob"), NOW + 20).await;
    create_key(&mut r, &key_a, &Kp::of(&pool, "carol"), NOW + 21).await;
    assert!(f.submit(&e, &blobs(&r, 1)).await.is_err(), "R is a rival");
    f.submit(&e, &blobs(&r, 2)).await.expect("B promotes R");
    let live = answers(&e, &f).await;
    let report = e.rebuild_index_with_report().await.expect("rebuild");
    assert!(
        report.quarantined.is_empty(),
        "a rebuild quarantined held history: {:?}",
        report.quarantined
    );
    assert_eq!(answers(&e, &f).await, live, "rebuild == live");
}

/// `k`'s self-signed naked revoke (SPEC 6.4) as of `rvk`: `{pay, sig, key}`.
fn naked_revoke(k: &Kp, rvk: i64) -> serde_json::Value {
    let pay = serde_json::json!({
        "alg": k.alg, "now": rvk, "rvk": rvk, "tmb": k.tmb.to_b64(),
        "typ": "cyphr.me/cyphr/key/revoke"
    });
    let bytes = serde_json::to_vec(&pay).expect("pay");
    let (sig, _) = test_fixtures::sign_unchecked(&k.alg, k.prv(), &bytes).expect("sign");
    serde_json::json!({
        "pay": pay,
        "sig": Base64UrlUnpadded::encode_string(&sig),
        "keys": [{"alg": k.alg, "pub": Base64UrlUnpadded::encode_string(&k.pubb)}],
    })
}

/// Backs key death at admission (SPEC 6.4), at the engine seam every path
/// ingests through (`/push`, gossip, witness sync, a verifier's store),
/// with the cutoff where the spec author puts it (#203): this node's
/// receipt time of the first revoke of `key_a` it accepts, NOW+5. The
/// revoke is a thief's, dated 2^53-1: Coz-valid, so accepted ("Coz valid
/// revokes are always accepted"), and its own `now` decides nothing. A
/// `key_a` commit dated NOW+6 is refused. Turns red if a revoke's own
/// `now` sets the cutoff, or a far-future revoke is refused.
#[tokio::test]
async fn a_dead_keys_commit_after_its_death_is_refused() {
    let f = Fork::new(0).await;
    let pool = test_fixtures::Pool::load_default();
    let key_a = Kp::of(&pool, "key_a");
    let e = StorageEngine::new(MemoryBlobStore::new(), MemoryIndexer::new());
    f.submit(&e, &f.first).await.expect("commit 0");
    e.record_revoke_json(&naked_revoke(&key_a, (1 << 53) - 1), NOW + 5)
        .await
        .expect("the thief's far-future revoke is accepted");
    let mut p = f.base.fork().await.expect("fork");
    create_key(&mut p, &key_a, &Kp::of(&pool, "bob"), NOW + 6).await;
    assert!(
        f.submit(&e, &blobs(&p, 1)).await.is_err(),
        "key_a's commit dated after the receipt of its revoke was admitted"
    );
}

/// Backs the cutoff as this node's receipt time (#203: "honor it from the
/// witness's own receipt time"; SPEC 14.12): `key_a`'s revoke is dated 1,
/// far back, and received at NOW+5. A backdated revoke gains nothing: a
/// `key_a` commit dated NOW+4 is history and admitted, one dated NOW+5 is
/// refused, live and after a rebuild from the blobs. Turns red if the
/// revoke's own `now` sets the cutoff, or a rebuild loses the receipt time.
#[tokio::test]
async fn a_revoke_cuts_off_at_its_receipt_time() {
    let f = Fork::new(0).await;
    let pool = test_fixtures::Pool::load_default();
    let key_a = Kp::of(&pool, "key_a");
    let e = StorageEngine::new(MemoryBlobStore::new(), MemoryIndexer::new());
    f.submit(&e, &f.first).await.expect("commit 0");
    e.record_revoke_json(&naked_revoke(&key_a, 1), NOW + 5)
        .await
        .expect("a backdated revoke is accepted");
    let mut p = f.base.fork().await.expect("fork");
    create_key(&mut p, &key_a, &Kp::of(&pool, "bob"), NOW + 4).await;
    create_key(&mut p, &key_a, &Kp::of(&pool, "carol"), NOW + 5).await;
    f.submit(&e, &blobs(&p, 1))
        .await
        .expect("dated before the receipt: history");
    assert!(
        f.submit(&e, &blobs(&p, 2)).await.is_err(),
        "dated at the receipt: dead"
    );
    e.rebuild_index_from_scratch().await.expect("rebuild");
    assert!(
        f.submit(&e, &blobs(&p, 2)).await.is_err(),
        "a rebuild keeps the receipt time"
    );
}

/// Backs the owner's exit (SPEC 6.4): `golden` is already naked-revoked
/// here, and the owner commits `golden`'s chain-level self-revoke,
/// finalized by `key_a`. A dead key's coz that only revokes its own
/// signer can only end the key, so the commit is admitted. Turns red if a
/// known revoke blocks the key's own chain-level revocation.
#[tokio::test]
async fn a_dead_keys_self_revoke_lands() {
    let r = revoked().await;
    let e = StorageEngine::new(MemoryBlobStore::new(), MemoryIndexer::new());
    r.f.submit(&e, &r.f.first).await.expect("commit 0");
    e.record_revoke_json(&naked_revoke(&r.f.golden, NOW + 5), NOW + 5)
        .await
        .expect("revoke");
    r.f.submit(&e, &blobs(&r.canonical, 1))
        .await
        .expect("the chain-level self-revoke");
}

/// Backs a-verify: a bundle at a position after a key was revoked, signed
/// by that revoked key, is refused and stores nothing. The control builds
/// the same position-2 commit with the active `key_a` and it is accepted,
/// so the refusal is about the swapped signer and not the position. Green
/// today; must stay green. The refusal is `KeyRevoked` (observed), not an
/// arrow mismatch, so it is attributable to the revocation.
#[tokio::test]
async fn revoked_key_bundle_is_refused_and_stores_nothing() {
    let r = revoked().await;
    let (e, _) = {
        let e = StorageEngine::new(MemoryBlobStore::new(), MemoryIndexer::new());
        r.f.submit(&e, &r.f.first).await.expect("commit 0");
        r.f.submit(&e, &blobs(&r.canonical, 1))
            .await
            .expect("revocation");
        (e, ())
    };
    let blobs_before = blob_count(&e).await;
    let tip_before = e.get_tip(&r.f.id).await.expect("tip").expect("stored");

    // Control: the same commit signed by the active key_a is accepted.
    let pool = test_fixtures::Pool::load_default();
    let mut ok = r.canonical.fork().await.expect("fork");
    create_key(&mut ok, &r.key_a, &Kp::of(&pool, "bob"), NOW + 12).await;
    let ok_blobs = blobs(&ok, 2);
    let control = StorageEngine::new(MemoryBlobStore::new(), MemoryIndexer::new());
    r.f.submit(&control, &r.f.first)
        .await
        .expect("control commit 0");
    r.f.submit(&control, &blobs(&r.canonical, 1))
        .await
        .expect("control revocation");
    r.f.submit(&control, &ok_blobs)
        .await
        .expect("control: an active key commits at position 2");

    let refused = r.f.submit(&e, &after_revocation(&r).await).await;
    assert!(
        matches!(
            refused,
            Err(cyphr_storage::engine::EngineError::Protocol(
                cyphr::Error::KeyRevoked
            ))
        ),
        "a bundle signed by a revoked key must be refused as KeyRevoked: {refused:?}"
    );
    assert_eq!(
        blob_count(&e).await,
        blobs_before,
        "a refused bundle left blobs"
    );
    let tip_after = e.get_tip(&r.f.id).await.expect("tip").expect("stored");
    assert_eq!(tip_after.commit_id, tip_before.commit_id);
}

mod retained {
    use cyphr_storage::engine::EngineError;

    use super::*;

    /// Order-independent view of a principal's branches.
    async fn branches(
        e: &Engine,
        id: &PrincipalGenesis,
    ) -> Vec<(String, Option<String>, u64, bool)> {
        let mut v: Vec<_> = e
            .list_branches(id)
            .await
            .expect("list_branches")
            .into_iter()
            .map(|b| {
                (
                    b.tip.to_string(),
                    b.pre.map(|p| p.to_string()),
                    b.sequence,
                    b.canonical,
                )
            })
            .collect();
        v.sort();
        v
    }

    /// Backs a-red-retain: after one commit is stored at a position, a
    /// rival there is refused as the tip yet retained: `list_branches`
    /// returns both tips at that sequence, with the shared `pre`, exactly
    /// one canonical, and the canonical one is the stored chain's tip.
    /// Turns red if the rival is dropped (one branch listed), if both or
    /// neither is canonical, or if `pre` is not the rivals' common parent.
    /// End to end at the engine seam: yes.
    #[tokio::test]
    async fn refused_fork_is_retained_as_a_non_tip_branch() {
        let f = Fork::new(2).await;
        let (e, outcomes) = f.engine_with(&[0, 1]).await;
        assert!(
            outcomes[0].is_ok() && outcomes[1].is_err(),
            "premise: second is refused"
        );
        let tip = e.get_tip(&f.id).await.expect("tip").expect("stored");

        let got = e.list_branches(&f.id).await.expect("list_branches");
        let at_fork: Vec<_> = got.iter().filter(|b| b.sequence == 1).collect();
        assert_eq!(
            at_fork.len(),
            2,
            "both rivals at position 1 must be listed: {got:?}"
        );
        assert!(
            at_fork
                .iter()
                .all(|b| b.pre.as_ref().map(|p| p.to_string()) == Some(f.pre.clone())),
            "pre is the shared parent: {got:?}"
        );
        assert_ne!(at_fork[0].tip, at_fork[1].tip, "two distinct tips");
        assert_eq!(
            at_fork.iter().filter(|b| b.canonical).count(),
            1,
            "exactly one canonical: {got:?}"
        );
        // The canonical branch's tip is the commit id `get_tip` reports.
        let after = e.get_tip(&f.id).await.expect("tip").expect("stored");
        let canonical = at_fork.iter().find(|b| b.canonical).expect("one canonical");
        assert_eq!(
            canonical.tip, after.commit_id,
            "canonical tip is get_tip().commit_id"
        );
        assert_eq!(after.commit_id, tip.commit_id, "retention moved the tip");
        assert_eq!(after.commit_count, 2);
    }

    /// Backs a-red-rebuild: the attack is a key holder forking a principal
    /// so that the tip flips after a restart. `rebuild_index_from_scratch`
    /// over the same blobs must give the same canonical tip and branch set
    /// whichever rival the engine saw first. The same two commits are
    /// stored in both orders, so the blob set (and so the manifest hash
    /// order) is identical and exactly one order has the canonical
    /// manifest sorting after the fork's. Turns red if the rebuild picks
    /// the canonical by manifest hash order (the tip then flips in one
    /// order) or drops the retained branch. End to end at the engine seam:
    /// yes.
    #[tokio::test]
    async fn rebuild_keeps_tip_and_branches_in_both_manifest_orders() {
        let f = Fork::new(2).await;
        for order in [[0, 1], [1, 0]] {
            let (e, _) = f.engine_with(&order).await;
            let tip = e.get_tip(&f.id).await.expect("tip").expect("stored");
            let listed = branches(&e, &f.id).await;
            assert_eq!(
                listed.iter().filter(|b| b.3).count(),
                1,
                "premise: one canonical"
            );

            e.rebuild_index_from_scratch().await.expect("rebuild");

            let rebuilt = e.get_tip(&f.id).await.expect("tip").expect("stored");
            assert_eq!(
                rebuilt.commit_id, tip.commit_id,
                "the tip flipped on rebuild (insertion order {order:?})"
            );
            assert_eq!(
                branches(&e, &f.id).await,
                listed,
                "the branch set changed on rebuild (insertion order {order:?})"
            );
        }
    }

    /// A principal of `n` commits (golden creates one pool key per commit)
    /// plus an authenticated rival at position 1, and the rival's blobs.
    async fn long_chain(n: usize) -> (Fork, Engine, WireBundle, Vec<cyphr::Principal>) {
        let f = Fork::new(0).await;
        let pool = test_fixtures::Pool::load_default();
        let e = StorageEngine::new(MemoryBlobStore::new(), MemoryIndexer::new());
        f.submit(&e, &f.first).await.expect("commit 0");
        let mut p = f.base.fork().await.expect("fork");
        let mut states = vec![p.fork().await.expect("fork")];
        let names = ["key_b", "alice", "bob", "diana_es384", "eve_ed25519"];
        for (i, name) in names.iter().take(n - 1).enumerate() {
            create_key(
                &mut p,
                &f.golden,
                &Kp::of(&pool, name),
                NOW + 100 + i as i64,
            )
            .await;
            f.submit(&e, &blobs(&p, i + 1))
                .await
                .expect("canonical commit");
            states.push(p.fork().await.expect("fork"));
        }
        let mut r = f.base.fork().await.expect("fork");
        create_key(&mut r, &f.golden, &Kp::of(&pool, "eve_ed25519"), NOW + 900).await;
        let rival = blobs(&r, 1);
        (f, e, rival, states)
    }

    /// Backs the cost bound on retention: a refused bundle that is not
    /// signed by a key this principal has ever had, or whose signature
    /// does not verify, replays nothing, and an authenticated rival on a
    /// chain of n commits costs at most n + 1 replays. Turns red if
    /// retention replays before authenticating (anyone could then make the
    /// store replay history) or searches positions by replaying a prefix
    /// for each (quadratic). End to end at the engine seam: yes.
    #[tokio::test]
    async fn retention_cost_is_bounded_and_authenticated_first() {
        const N: usize = 5;
        let (f, e, rival, states) = long_chain(N).await;
        let listed = branches(&e, &f.id).await;

        // Unknown signer: carol never held a key of this principal.
        let pool = test_fixtures::Pool::load_default();
        let carol = Kp::of(&pool, "carol");
        let stranger = genesis_of(&[&carol, &Kp::of(&pool, "bob")], NOW + 5).await;
        let before = e.retention_replays();
        assert!(f.submit(&e, &blobs(&stranger, 0)).await.is_err());
        assert_eq!(e.retention_replays(), before, "unknown signer was replayed");

        // Failed signature by a real key.
        let mut bad = rival.clone();
        let mut coz: serde_json::Value = serde_json::from_slice(&bad.txs[0][0]).expect("coz");
        let mut raw =
            Base64UrlUnpadded::decode_vec(coz["sig"].as_str().expect("sig")).expect("b64");
        raw[0] ^= 0xff;
        coz["sig"] = serde_json::Value::String(Base64UrlUnpadded::encode_string(&raw));
        bad.txs[0][0] = serde_json::to_vec(&coz).expect("coz bytes");
        assert!(f.submit(&e, &bad).await.is_err());
        assert_eq!(e.retention_replays(), before, "bad signature was replayed");
        assert_eq!(branches(&e, &f.id).await, listed, "refused bundles listed");

        // Authenticated rival: retained, within n + 1 replays.
        assert!(f.submit(&e, &rival).await.is_err(), "premise: refused");
        let spent = e.retention_replays() - before;
        assert!(spent <= N as u64 + 1, "{spent} replays for a chain of {N}");
        assert_eq!(
            branches(&e, &f.id).await.iter().filter(|b| !b.3).count(),
            1,
            "the authenticated rival is retained"
        );

        // Only positions where the signer was active are tried: alice
        // joined at commit 2, so a rival at the tip's position (4, after
        // commits 0..=3) is tried at positions 3 and 4 and no earlier.
        let alice = Kp::of(&pool, "alice");
        let mut late = states[3].fork().await.expect("fork");
        create_key(&mut late, &alice, &Kp::of(&pool, "carol"), NOW + 950).await;
        let trials = e.retention_trials();
        assert!(f.submit(&e, &blobs(&late, 4)).await.is_err());
        assert_eq!(
            e.retention_trials() - trials,
            2,
            "searched inactive positions"
        );
        assert_eq!(
            branches(&e, &f.id).await.iter().filter(|b| !b.3).count(),
            2,
            "the late rival is retained"
        );
    }

    /// Backs a-replay: a retained branch is derivable from blobs alone and
    /// equals the branch as ingested. The rival's tip and roots, derived
    /// independently by applying it to the `Principal` at its `pre`, are
    /// what the durable branch manifest records and what the listing
    /// reports, before and after a rebuild from scratch. Turns red if the
    /// branch is kept only in memory (the manifest is absent or the listing
    /// is lost on rebuild), or the manifest records a state the rival does
    /// not produce. End to end at the engine seam: yes.
    #[tokio::test]
    async fn branch_replay_from_blobs_equals_the_branch_as_ingested() {
        let f = Fork::new(2).await;
        let (e, _) = f.engine_with(&[0, 1]).await;
        // `rivals[1]` was refused; the independent derivation of its state.
        let entry = cyphr_storage::export_commits(&f.rival_state(1).await)
            .expect("export")
            .remove(1);

        let first_digest = |v: &serde_json::Value, field: &str| {
            v["commit"][field][0].as_str().expect("digest").to_string()
        };

        let ingested = branches(&e, &f.id).await;
        // The rows the fork rule reads the commit's signers, introduced
        // keys and embedded mark from: written at ingest from the commit,
        // and rewritten by a rebuild from its manifest, they are one row.
        let rows = e.indexer().branches(&f.id).await.expect("rows");
        for round in ["as ingested", "after rebuild"] {
            if round == "after rebuild" {
                e.rebuild_index_from_scratch().await.expect("rebuild");
                assert_eq!(branches(&e, &f.id).await, ingested, "{round}");
                assert_eq!(
                    e.indexer().branches(&f.id).await.expect("rows"),
                    rows,
                    "{round}: the branch row, signers and introduced keys included"
                );
            }
            let found = branch_manifests(&e).await;
            assert_eq!(found.len(), 1, "{round}: one durable branch manifest");
            let m = &found[0];
            assert_eq!(
                Some(first_digest(m, "commit_ids")),
                entry.commit_id.as_ref().map(ToString::to_string),
                "{round}"
            );
            assert_eq!(
                Some(first_digest(m, "prs")),
                entry.pr.as_ref().map(ToString::to_string),
                "{round}"
            );
            assert_eq!(
                Some(first_digest(m, "srs")),
                entry.sr.as_ref().map(ToString::to_string),
                "{round}"
            );
            assert_eq!(
                Some(first_digest(m, "ars")),
                entry.auth_root.as_ref().map(ToString::to_string),
                "{round}"
            );
            assert_eq!(m["commit"]["pre"], f.pre, "{round}");
            assert!(
                ingested.iter().any(|b| Some(&b.0)
                    == entry.commit_id.as_ref().map(ToString::to_string).as_ref()
                    && !b.3
                    && b.1.as_deref() == Some(&f.pre)),
                "{round}: the listing reports the derived rival: {ingested:?}"
            );
        }
    }

    impl Fork {
        /// A valid commit at position 1, signed by `signer` (a key active
        /// at the fork's `pre`); `salt` makes it distinct.
        async fn rival_by(&self, signer: &Kp, salt: i64) -> WireBundle {
            let mut p = self.base.fork().await.expect("fork");
            create_key(&mut p, signer, &Kp::generate(), NOW + 1 + salt).await;
            blobs(&p, 1)
        }
    }

    /// Backs the slot policy (PLAN N18a, per-key quota): one key may retain
    /// at most `BRANCH_PER_KEY` = 2 rivals of a principal; the next, which
    /// changes neither the standing nor the fork point (the unextended
    /// tie is already Error), is refused as `EngineError::Errored` (the
    /// Error refusal is true whether or not the commit is kept; the
    /// `BranchLimit` answer is for a principal not in Error) and stores
    /// nothing. Turns red if the quota is absent (the third rival is
    /// kept), the refusal is `BranchLimit` in Error, or a refusal stores
    /// blobs or a branch. End to end at the engine seam: yes.
    #[tokio::test]
    async fn a_key_past_its_quota_is_refused_naming_it() {
        const BRANCH_PER_KEY: usize = 2;
        let mut f = Fork::new(0).await;
        let (e, _) = f.engine_with(&[]).await;
        // The first rival takes the position; the quota counts rivals
        // refused as the tip.
        for n in 0..=BRANCH_PER_KEY {
            f.add_rival(n as i64).await;
            f.submit(&e, f.rivals.last().expect("rival"))
                .await
                .or_else(|err| match err {
                    EngineError::Protocol(_) => Ok(()),
                    other => Err(other),
                })
                .expect("within the quota the rival is retained");
        }
        let (blobs_before, listed_before) = (blob_count(&e).await, branches(&e, &f.id).await);
        f.add_rival(BRANCH_PER_KEY as i64 + 1).await;
        let refused = f.submit(&e, f.rivals.last().expect("rival")).await;
        match refused {
            Err(EngineError::Errored { .. }) => {},
            other => panic!("expected Errored (the principal is in Error), got {other:?}"),
        }
        assert_eq!(
            blob_count(&e).await,
            blobs_before,
            "BranchLimit stored blobs"
        );
        assert_eq!(
            branches(&e, &f.id).await,
            listed_before,
            "BranchLimit stored a branch"
        );
        assert_eq!(
            listed_before.iter().filter(|b| !b.3).count(),
            BRANCH_PER_KEY,
            "exactly the quota is retained"
        );
    }

    /// Backs the slot policy: a key that has used up its quota does not
    /// stop a rival signed by another key of the same principal from being
    /// retained. Turns red if slots are first-come across keys. End to end
    /// at the engine seam: yes.
    #[tokio::test]
    async fn one_keys_flood_leaves_a_slot_for_another_key() {
        let mut f = Fork::new(0).await;
        let (e, _) = f.engine_with(&[]).await;
        for n in 0..6 {
            f.add_rival(n).await;
            let _ = f.submit(&e, f.rivals.last().expect("rival")).await;
        }
        let key_a = Kp::of(&test_fixtures::Pool::load_default(), "key_a");
        let other = f.rival_by(&key_a, 50).await;
        f.submit(&e, &other).await.expect_err("refused as the tip");
        let listed = e.list_branches(&f.id).await.expect("list_branches");
        let kept_other = listed.iter().filter(|b| !b.canonical).count();
        assert_eq!(
            kept_other, 3,
            "two of golden's and key_a's rival are retained: {listed:?}"
        );
    }

    /// The canonical chain carries one commit past the fork, so a retained
    /// rival line that is extended makes both branches extended: Error.
    async fn extended_canonical(f: &Fork, e: &Engine) {
        let mut p = f.rival_state(0).await;
        f.submit(e, &blobs(&p, 1)).await.expect("canonical rival");
        create_key(&mut p, &f.golden, &Kp::generate(), NOW + 500).await;
        f.submit(e, &blobs(&p, 2)).await.expect("its extension");
    }

    /// Backs the cap counting lines, not commits (`BRANCH_PER_KEY` = 2
    /// lines a signer may open, [`BRANCH_DEPTH`](cyphr_storage::engine::BRANCH_DEPTH)
    /// = 2 commits a line): one key opens two lines and extends each once,
    /// and all four commits are retained, the second line's extension
    /// included. Turns red if the quota counts retained commits (the third
    /// and fourth are then refused). End to end at the engine seam: yes.
    #[tokio::test]
    async fn two_lines_by_one_key_are_each_extended_once() {
        let f = Fork::new(0).await;
        let (e, _) = f.engine_with(&[]).await;
        extended_canonical(&f, &e).await;
        for line in 1..=2 {
            let mut p = f.rival_state(line * 10).await;
            let first = blobs(&p, 1);
            assert!(matches!(
                f.submit(&e, &first).await,
                Err(EngineError::Protocol(_))
            ));
            create_key(&mut p, &f.golden, &Kp::generate(), NOW + 600 + line).await;
            let next = blobs(&p, 2);
            assert!(
                f.submit(&e, &next).await.is_err(),
                "an extension of a retained line is not a tip"
            );
        }
        let kept = branches(&e, &f.id).await.iter().filter(|b| !b.3).count();
        assert_eq!(kept, 4, "two lines of two commits are retained");
        assert!(e.is_errored(&f.id).await.expect("assess"), "both extended");
    }

    /// Backs the depth cap: a third commit on a retained line, signed by a
    /// key of its own, is not retained, and in Error the answer is `Errored` (the refusal is true
    /// whether or not the commit is kept), never `BranchLimit`. Every
    /// commit of the line is signed by a distinct key of the fork point, so
    /// each extends (a key added after the fork point would select nothing)
    /// and the line's depth is the only refusal. Turns red
    /// if the line grows past the depth or the refusal is a 409 quota
    /// error. End to end at the engine seam: yes.
    #[tokio::test]
    async fn a_line_past_the_depth_cap_is_refused_as_errored() {
        let f = Fork::over(0, &["carol"]).await;
        let pool = test_fixtures::Pool::load_default();
        let (key_a, carol) = (Kp::of(&pool, "key_a"), Kp::of(&pool, "carol"));
        let (e, _) = f.engine_with(&[]).await;
        extended_canonical(&f, &e).await;
        // Each commit of the line has its own signer, so no per-signer
        // quota explains a refusal: only the line's depth can.
        let mut p = f.base.fork().await.expect("fork");
        create_key(&mut p, &f.golden, &Kp::generate(), NOW + 10).await;
        let _ = f.submit(&e, &blobs(&p, 1)).await;
        create_key(&mut p, &key_a, &Kp::generate(), NOW + 700).await;
        let _ = f.submit(&e, &blobs(&p, 2)).await;
        assert!(e.is_errored(&f.id).await.expect("assess"));
        let before = branches(&e, &f.id).await;
        create_key(&mut p, &carol, &Kp::generate(), NOW + 701).await;
        match f.submit(&e, &blobs(&p, 3)).await {
            Err(EngineError::Errored { .. }) => {},
            other => panic!("expected Errored past the depth, got {other:?}"),
        }
        assert_eq!(branches(&e, &f.id).await, before, "nothing was retained");
    }

    /// Backs the slot policy: the total ceiling `BRANCH_LIMIT` = 16 holds
    /// across keys. Eight keys retain two rivals each; a ninth key (within
    /// its own quota) is refused, as `Errored` since the unextended tie is
    /// already Error and the offer changes nothing. Turns red if the
    /// ceiling is absent or applied per key only. End to end at the
    /// engine seam: yes.
    #[tokio::test]
    async fn the_total_ceiling_holds_across_keys() {
        const SIGNERS: usize = 9;
        let golden = Kp::of(&test_fixtures::Pool::load_default(), "golden");
        let signers: Vec<Kp> = (0..SIGNERS).map(|_| Kp::generate()).collect();
        let mut base = genesis_of(&[&golden], NOW).await;
        let genesis = Genesis::Implicit(golden.key());
        let id = cyphr_storage::engine::genesis_pg(&genesis).expect("id");
        for (i, k) in signers.iter().enumerate() {
            create_key(&mut base, &golden, k, NOW + 1 + i as i64).await;
        }
        let e = StorageEngine::new(MemoryBlobStore::new(), MemoryIndexer::new());
        let submit = |b: WireBundle| {
            let (e, id, genesis) = (&e, id.clone(), genesis.clone());
            async move { e.push_wire(&id, Some(genesis), &b).await.map(|_| ()) }
        };
        // The genesis commit, then one commit per signer.
        for i in 0..=SIGNERS {
            submit(blobs(&base, i)).await.expect("shared prefix");
        }
        let rival = async |signer: &Kp, salt: i64| {
            let mut p = base.fork().await.expect("fork");
            create_key(&mut p, signer, &Kp::generate(), NOW + 1000 + salt).await;
            blobs(&p, SIGNERS + 1)
        };
        // Signer 0's first rival takes the position; signers 1..=8 then fill
        // all sixteen slots.
        submit(rival(&signers[0], 0).await)
            .await
            .expect("canonical");
        let mut salt = 1;
        for signer in &signers[1..] {
            for _ in 0..2 {
                assert!(matches!(
                    submit(rival(signer, salt).await).await,
                    Err(EngineError::Protocol(_))
                ));
                salt += 1;
            }
        }
        let kept = e
            .list_branches(&id)
            .await
            .expect("list")
            .iter()
            .filter(|b| !b.canonical)
            .count();
        assert_eq!(kept, 16, "every key within its quota is retained");
        match submit(rival(&signers[0], salt).await).await {
            Err(EngineError::Errored { .. }) => {},
            other => panic!("expected Errored at the ceiling (in Error), got {other:?}"),
        }
    }

    /// Backs the cheap check before any clone: a bundle that is, byte for
    /// byte, a commit the engine already holds (canonical or retained) is
    /// nobody's rival, so it is answered with no replay trial. Turns red
    /// if re-pushing a held commit costs retention work. End to end at the
    /// engine seam: yes (the counters are the engine's cost surface).
    #[tokio::test]
    async fn a_held_commit_costs_retention_no_trial() {
        let f = Fork::new(2).await;
        let (e, _) = f.engine_with(&[0, 1]).await;
        let before = e.retention_trials();
        f.submit(&e, &f.rivals[0])
            .await
            .expect_err("canonical re-push refused");
        f.submit(&e, &f.rivals[1])
            .await
            .expect_err("retained re-push refused");
        assert_eq!(e.retention_trials(), before, "a held commit was tried");
    }

    /// A blob store that can be told to fail writes.
    struct Flaky {
        inner: MemoryBlobStore,
        fail_puts: std::sync::atomic::AtomicBool,
    }

    impl BlobStore for Flaky {
        async fn persist(&self) -> Result<(), cyphr_storage::blob::BlobStoreError> {
            self.inner.persist().await
        }

        async fn put(
            &self,
            data: &[u8],
        ) -> Result<cyphr_storage::blob::Blake3Hash, cyphr_storage::blob::BlobStoreError> {
            if self.fail_puts.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(cyphr_storage::blob::BlobStoreError::Backend(
                    "injected write failure".into(),
                ));
            }
            self.inner.put(data).await
        }

        async fn get(
            &self,
            hash: &cyphr_storage::blob::Blake3Hash,
        ) -> Result<Option<Vec<u8>>, cyphr_storage::blob::BlobStoreError> {
            self.inner.get(hash).await
        }

        async fn exists(
            &self,
            hash: &cyphr_storage::blob::Blake3Hash,
        ) -> Result<bool, cyphr_storage::blob::BlobStoreError> {
            self.inner.exists(hash).await
        }

        async fn iter(
            &self,
        ) -> Result<
            Box<
                dyn Iterator<
                        Item = Result<
                            cyphr_storage::blob::Blake3Hash,
                            cyphr_storage::blob::BlobStoreError,
                        >,
                    > + Send,
            >,
            cyphr_storage::blob::BlobStoreError,
        > {
            self.inner.iter().await
        }
    }

    /// Backs best-effort retention (PLAN N18a): when keeping a rival hits a
    /// storage error, the push still answers the fork's own refusal (a
    /// protocol error, 409/422 at the server), never a storage error (500).
    /// Turns red if the storage fault replaces the refusal. Engine seam,
    /// not the server: the server's stores are concrete, so a failing blob
    /// store can only be injected here.
    #[tokio::test]
    async fn a_storage_fault_while_retaining_keeps_the_original_refusal() {
        let f = Fork::new(2).await;
        let e = StorageEngine::new(
            Flaky {
                inner: MemoryBlobStore::new(),
                fail_puts: false.into(),
            },
            MemoryIndexer::new(),
        );
        let go = |b: &WireBundle| {
            let b = b.clone();
            let e = &e;
            let (id, g) = (f.id.clone(), f.genesis.clone());
            async move { e.push_wire(&id, Some(g), &b).await.map(|_| ()) }
        };
        go(&f.first).await.expect("commit 0");
        go(&f.rivals[0]).await.expect("canonical");
        e.blob_store()
            .fail_puts
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let refused = go(&f.rivals[1]).await;
        assert!(
            matches!(refused, Err(EngineError::Protocol(_))),
            "the original refusal must survive a retention fault: {refused:?}"
        );
    }

    /// Backs a-red-formats at sequence 0: a second genesis from the same
    /// key is refused as the tip and listed beside the canonical genesis,
    /// both with `pre` None, exactly one canonical, and the canonical tip
    /// the commit id `get_tip` reports. Turns red if the second genesis is
    /// dropped, or `pre` is not None at sequence 0. End to end at the
    /// engine seam: yes.
    #[tokio::test]
    async fn second_genesis_is_retained_with_no_pre() {
        let f = Fork::new(0).await;
        let (e, _) = f.engine_with(&[]).await;
        assert!(
            f.submit(&e, &f.second_genesis().await).await.is_err(),
            "premise: refused"
        );
        let tip = e.get_tip(&f.id).await.expect("tip").expect("stored");

        let got = e.list_branches(&f.id).await.expect("list_branches");
        let at_zero: Vec<_> = got.iter().filter(|b| b.sequence == 0).collect();
        assert_eq!(at_zero.len(), 2, "both genesis commits listed: {got:?}");
        assert!(
            at_zero.iter().all(|b| b.pre.is_none()),
            "pre is None at sequence 0: {got:?}"
        );
        assert_eq!(
            at_zero.iter().filter(|b| b.canonical).count(),
            1,
            "one canonical: {got:?}"
        );
        let canonical = at_zero.iter().find(|b| b.canonical).expect("canonical");
        assert_eq!(
            canonical.tip, tip.commit_id,
            "canonical tip is get_tip().commit_id"
        );
    }

    /// Backs a-verify (theft evidence): a rival AT the revocation position,
    /// signed by a key that was still active at its `pre`, is retained
    /// beside the revocation, while the revocation stays canonical and the
    /// tip does not move. Turns red if such a rival is dropped. End to end
    /// at the engine seam: yes.
    #[tokio::test]
    async fn rival_at_the_revocation_position_is_retained() {
        let r = revoked().await;
        let e = StorageEngine::new(MemoryBlobStore::new(), MemoryIndexer::new());
        r.f.submit(&e, &r.f.first).await.expect("commit 0");
        r.f.submit(&e, &blobs(&r.canonical, 1))
            .await
            .expect("revocation");
        let tip = e.get_tip(&r.f.id).await.expect("tip").expect("stored");

        assert!(
            r.f.submit(&e, &r.theft).await.is_err(),
            "premise: refused as the tip"
        );
        assert_eq!(
            e.get_tip(&r.f.id)
                .await
                .expect("tip")
                .expect("stored")
                .commit_id,
            tip.commit_id,
            "the rival moved the tip"
        );
        let got = e.list_branches(&r.f.id).await.expect("list_branches");
        let at_rev: Vec<_> = got.iter().filter(|b| b.sequence == 1).collect();
        assert_eq!(at_rev.len(), 2, "revocation and the rival listed: {got:?}");
        let canonical = at_rev.iter().find(|b| b.canonical).expect("one canonical");
        assert_eq!(
            canonical.tip, tip.commit_id,
            "the revocation stays canonical"
        );
    }

    /// Backs a-verify: the refused revoked-key bundle is not listed either.
    /// Turns red if a bundle that does not verify at its `pre` is retained
    /// as a branch. End to end at the engine seam: yes.
    #[tokio::test]
    async fn revoked_key_bundle_is_not_listed() {
        let r = revoked().await;
        let e = StorageEngine::new(MemoryBlobStore::new(), MemoryIndexer::new());
        r.f.submit(&e, &r.f.first).await.expect("commit 0");
        r.f.submit(&e, &blobs(&r.canonical, 1))
            .await
            .expect("revocation");
        let listed = branches(&e, &r.f.id).await;
        assert!(r.f.submit(&e, &after_revocation(&r).await).await.is_err());
        assert_eq!(
            branches(&e, &r.f.id).await,
            listed,
            "an unverified bundle was listed"
        );
    }
}

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig::with_cases(12))]

    /// Backs I1 for the receipt-time cutoff (#203): a chain whose commits
    /// `golden` or `key_a` signs at generated times, with `key_a`'s naked
    /// revoke received at a generated time between two of them, so the
    /// held commits fall on both sides of the cutoff. A revoke gates only
    /// what arrives after it, so the engine's answers (tip, verdict, heads)
    /// are the same live and after a rebuild from the blobs, and the cutoff
    /// survives the rebuild: a `key_a` commit dated at or after the receipt
    /// time is refused either way. Turns red if the record loses or changes
    /// its receipt time, or a rebuild judges a held commit differently.
    #[test]
    fn rebuild_equals_live_under_a_receipt_time_revoke(
        steps in proptest::collection::vec((proptest::bool::ANY, 1i64..4), 1..5),
        revoke_at in 0usize..5,
        wrt_offset in 0i64..12,
    ) {
        let rt = tokio::runtime::Runtime::new().expect("runtime");
        rt.block_on(async {
            let f = Fork::new(0).await;
            let pool = test_fixtures::Pool::load_default();
            let key_a = Kp::of(&pool, "key_a");
            let e = StorageEngine::new(MemoryBlobStore::new(), MemoryIndexer::new());
            f.submit(&e, &f.first).await.expect("commit 0");
            let wrt = NOW + wrt_offset;
            let new_keys = ["key_b", "alice", "bob", "carol"];
            let mut p = f.base.fork().await.expect("fork");
            let mut now = NOW;
            for (i, (by_a, gap)) in steps.iter().enumerate() {
                if i == revoke_at {
                    e.record_revoke_json(&naked_revoke(&key_a, 1), wrt).await.expect("revoke");
                }
                now += gap;
                let signer = if *by_a { &key_a } else { &f.golden };
                let mut next = p.fork().await.expect("fork");
                create_key(&mut next, signer, &Kp::of(&pool, new_keys[i]), now).await;
                if f.submit(&e, &blobs(&next, i + 1)).await.is_ok() {
                    p = next;
                } else {
                    break;
                }
            }
            if revoke_at >= steps.len() {
                e.record_revoke_json(&naked_revoke(&key_a, 1), wrt).await.expect("revoke");
            }
            let live = (
                e.get_tip(&f.id).await.expect("tip"),
                e.assess(&f.id).await.expect("assess"),
            );
            e.rebuild_index_from_scratch().await.expect("rebuild");
            let rebuilt = (
                e.get_tip(&f.id).await.expect("tip"),
                e.assess(&f.id).await.expect("assess"),
            );
            assert_eq!(rebuilt, live, "rebuild equals live");
            let mut dead = p.fork().await.expect("fork");
            create_key(&mut dead, &key_a, &Kp::of(&pool, "diana_es384"), wrt.max(now + 1)).await;
            let at = p.commits().count();
            assert!(
                f.submit(&e, &blobs(&dead, at)).await.is_err(),
                "a key_a commit dated at or after the receipt is refused after a rebuild"
            );
        });
    }
}

/// Backs I1 for revoke records written before the receipt time was kept:
/// a v1 record holds the bare revoke and no receipt time, so a rebuild
/// cannot know the key's cutoff (#203: the witness's own receipt time). It
/// is quarantined and reported, never silently dropped or given a guessed
/// cutoff: the key is not dead after the rebuild. Turns red if a v1 record
/// is read as a death or left out of the report.
#[tokio::test]
async fn a_v1_revoke_record_is_quarantined_and_reported() {
    let f = Fork::new(0).await;
    let pool = test_fixtures::Pool::load_default();
    let key_a = Kp::of(&pool, "key_a");
    let e = StorageEngine::new(MemoryBlobStore::new(), MemoryIndexer::new());
    f.submit(&e, &f.first).await.expect("commit 0");
    let mut v1 = b"\0cyphr-storage/revoke-record/v1\0".to_vec();
    serde_json::to_writer(&mut v1, &naked_revoke(&key_a, 1)).expect("record");
    let hash = e.blob_store().put(&v1).await.expect("put");
    let report = e.rebuild_index_with_report().await.expect("rebuild");
    let quarantined = report
        .quarantined
        .iter()
        .find(|q| q.manifest == hash)
        .expect("the v1 record is reported");
    assert!(
        matches!(
            &quarantined.reason,
            cyphr_storage::engine::QuarantineReason::Malformed(why) if why.contains("v1")
        ),
        "{quarantined:?}"
    );
    let mut p = f.base.fork().await.expect("fork");
    create_key(&mut p, &key_a, &Kp::of(&pool, "bob"), NOW + 6).await;
    f.submit(&e, &blobs(&p, 1))
        .await
        .expect("no cutoff is guessed: key_a is not dead");
}

// ------------------------------------------------------------------------
// A revoke is an admission gate and nothing else (SPEC 14.12: "Principals
// must explicitly mutate their state forward"; the spec author on #203:
// "Retrospection isn't supported"). It refuses a K-signed message arriving
// after it and dated at or after the key's cutoff; a held message is never
// judged again, and the owner answers a thief's held commits forward.
// ------------------------------------------------------------------------

/// The served tip's commit id after `bundle`, or why it was refused.
async fn pushed_tip(e: &Engine, f: &Fork, bundle: &WireBundle) -> Result<String, String> {
    e.push_wire(&f.id, Some(f.genesis.clone()), bundle)
        .await
        .map(|r| r.tip().commit_id.to_string())
        .map_err(|e| format!("{e:?}"))
}

/// Everything the engine answers about `f`'s principal: its tip, its
/// patch, the fork rule's verdict, and what gossip serves (its branches and
/// fork evidence).
async fn answers(e: &Engine, f: &Fork) -> String {
    format!(
        "{:?}\n{:?}\n{:?}\n{:?}\n{:?}",
        e.get_tip(&f.id).await.expect("tip"),
        e.get_patch(&f.id, None, None).await.expect("patch"),
        e.assess(&f.id).await.expect("assess"),
        e.list_branches(&f.id).await.expect("branches"),
        e.fork_evidence(&f.id).await.expect("evidence"),
    )
}

/// What an engine holds of `f`'s principal, without the wall-clock times it
/// records when it first saw a commit: the served tip, the verdict and its
/// heads. Two engines that hold the same chain agree on it however far apart
/// they received it.
async fn held_chain(e: &Engine, f: &Fork) -> String {
    let assessed = e.assess(&f.id).await.expect("assess");
    format!(
        "{:?}\n{:?}\n{:?}",
        e.get_tip(&f.id).await.expect("tip").map(|t| t.commit_id),
        assessed.consensus,
        assessed.heads,
    )
}

/// The thief's `key_a` line X1..X`n` over G, dated NOW+300 on, each pushed
/// and admitted while no revoke of `key_a` is held.
async fn thief_line(e: &Engine, f: &Fork, n: usize) -> cyphr::Principal {
    let pool = test_fixtures::Pool::load_default();
    let key_a = Kp::of(&pool, "key_a");
    let mut x = f.base.fork().await.expect("fork");
    for (i, name) in ["bob", "carol", "alice"].iter().take(n).enumerate() {
        create_key(&mut x, &key_a, &Kp::of(&pool, name), NOW + 300 + i as i64).await;
        pushed_tip(e, f, &blobs(&x, i + 1))
            .await
            .expect("admitted: no revoke is held yet");
    }
    x
}

/// A revoke landing changes nothing a witness answers about a
/// principal, even when the commits it holds signed by the revoked key are
/// dated after the key's cutoff (the thief's X1..X3, dated NOW+300 on, the
/// revoke received at NOW+100). Tip, patch, verdict, branches and fork
/// evidence are the same before the revoke, after it and after a rebuild
/// from the blobs. Turns red if a revoke re-judges a held commit.
#[tokio::test]
async fn a_revoke_changes_no_answer_about_held_commits() {
    let f = Fork::new(0).await;
    let pool = test_fixtures::Pool::load_default();
    let e = StorageEngine::new(MemoryBlobStore::new(), MemoryIndexer::new());
    pushed_tip(&e, &f, &f.first).await.expect("G");
    thief_line(&e, &f, 3).await;
    let before = answers(&e, &f).await;
    e.record_revoke_json(&naked_revoke(&Kp::of(&pool, "key_a"), 1), NOW + 100)
        .await
        .expect("revoke");
    assert_eq!(answers(&e, &f).await, before, "the revoke landing");
    e.rebuild_index_from_scratch().await.expect("rebuild");
    assert_eq!(answers(&e, &f).await, before, "after a rebuild");
}

/// Backs the gate: once `key_a`'s revoke is held (received at
/// NOW+100), the thief's next commit X4, dated NOW+303 and so at or after
/// the cutoff, is refused on arrival, and nothing it carried is kept.
/// Turns red if a dead key's commit arriving after its revoke is admitted
/// or retained.
#[tokio::test]
async fn a_dead_keys_commit_arriving_after_its_revoke_is_refused() {
    let f = Fork::new(0).await;
    let pool = test_fixtures::Pool::load_default();
    let key_a = Kp::of(&pool, "key_a");
    let e = StorageEngine::new(MemoryBlobStore::new(), MemoryIndexer::new());
    pushed_tip(&e, &f, &f.first).await.expect("G");
    let mut x = thief_line(&e, &f, 3).await;
    e.record_revoke_json(&naked_revoke(&key_a, 1), NOW + 100)
        .await
        .expect("revoke");
    let before = answers(&e, &f).await;
    create_key(&mut x, &key_a, &Kp::of(&pool, "key_b"), NOW + 303).await;
    let refused = pushed_tip(&e, &f, &blobs(&x, 4)).await;
    assert!(
        refused.as_ref().is_err_and(|why| why.contains("DeadKey")),
        "{refused:?}"
    );
    assert_eq!(answers(&e, &f).await, before, "nothing of X4 is kept");
}

/// Backs the answer under the fork rule (SPEC 14.12, 15.8; the spec
/// author on #203: both branches extended are out of compliance): the
/// thief's `key_a` line X1, X2 is served and `key_a` is then revoked, so
/// the thief can extend it no further. The revoke judges nothing held, so
/// X1 stays extended. The owner builds a rival line with `golden` alone,
/// within the retention caps: R1 is retained, R2 extends it, so both
/// branches are extended and the principal is Error. R3 does not leave it
/// (the old tallest-wins rule admitted it as the tip): it is refused, and
/// the verdict is the same after a rebuild. Turns red if a taller owner's
/// line settles a both-extended fork.
#[tokio::test]
async fn the_owner_cannot_out_extend_a_revoked_keys_extended_line() {
    let f = Fork::new(0).await;
    let pool = test_fixtures::Pool::load_default();
    let e = StorageEngine::new(MemoryBlobStore::new(), MemoryIndexer::new());
    pushed_tip(&e, &f, &f.first).await.expect("G");
    thief_line(&e, &f, 2).await;
    e.record_revoke_json(&naked_revoke(&Kp::of(&pool, "key_a"), 1), NOW + 100)
        .await
        .expect("revoke");
    let mut r = f.base.fork().await.expect("fork");
    let mut pushed = Vec::new();
    for (i, n) in ["key_b", "diana_es384", "eve_ed25519"].iter().enumerate() {
        create_key(&mut r, &f.golden, &Kp::of(&pool, n), NOW + 600 + i as i64).await;
        pushed.push(pushed_tip(&e, &f, &blobs(&r, i + 1)).await);
    }
    assert!(
        pushed.iter().all(Result::is_err),
        "R1 and R2 are retained, R3 is no exit: {pushed:?}"
    );
    for when in ["live", "after a rebuild"] {
        assert!(
            e.is_errored(&f.id).await.expect("verdict"),
            "{when}: both branches extended"
        );
        e.rebuild_index_from_scratch().await.expect("rebuild");
    }
}

/// A data action signed by `k` at `now`, recorded on `p`: its wire blob.
async fn action_by(p: &mut cyphr::Principal, k: &Kp, now: i64) -> Vec<u8> {
    let pay = serde_json::json!({
        "alg": k.alg, "now": now, "tmb": k.tmb.to_b64(), "typ": "cyphr.me/app/post/create",
    });
    let bytes = serde_json::to_vec(&pay).expect("pay");
    let (sig, cad) = test_fixtures::sign_unchecked(&k.alg, k.prv(), &bytes).expect("sign");
    let czd = coz::czd_for_alg(&cad, &sig, &k.alg).expect("czd");
    p.verify_and_record_action(&bytes, &sig, czd)
        .await
        .expect("the action records");
    serde_json::to_vec(&serde_json::json!({
        "pay": pay,
        "sig": Base64UrlUnpadded::encode_string(&sig),
    }))
    .expect("wire action")
}

/// Backs SPEC 6.4 ("further use of the revoked key must be rejected") for a
/// data action on a linear chain: `key_a` is revoked with a cutoff of
/// NOW+5, then its data action dated NOW+10 arrives, as a bundle of its
/// own (a commit has no actions member, SPEC 4.6.2). It is refused as the
/// core refuses an action by a revoked key (`KeyRevoked`) and nothing is
/// held. A rival commit pushed only afterwards is refused as the tip and
/// does not bring the refused action back; a rebuild agrees. (The sibling
/// test below covers a rival retained before the action arrives.) Turns
/// red if the dead-key gate admits the action (the refusal changes or the
/// action is held).
#[tokio::test]
async fn a_dead_keys_action_is_refused_on_a_linear_chain_and_a_later_rival_does_not_revive_it() {
    let f = Fork::new(0).await;
    let pool = test_fixtures::Pool::load_default();
    let key_a = Kp::of(&pool, "key_a");
    let e = StorageEngine::new(MemoryBlobStore::new(), MemoryIndexer::new());
    pushed_tip(&e, &f, &f.first).await.expect("G");
    let mut c = f.base.fork().await.expect("fork");
    create_key(&mut c, &f.golden, &Kp::of(&pool, "bob"), NOW + 1).await;
    pushed_tip(&e, &f, &blobs(&c, 1)).await.expect("C1");
    e.record_revoke_json(&naked_revoke(&key_a, 1), NOW + 5)
        .await
        .expect("revoke");
    let before = answers(&e, &f).await;

    let mut r = f.base.fork().await.expect("fork");
    let dead = action_by(&mut r, &key_a, NOW + 10).await;
    create_key(&mut r, &f.golden, &Kp::of(&pool, "carol"), NOW + 11).await;
    let refused = pushed_tip(&e, &f, &WireBundle::actions(vec![dead])).await;
    assert_eq!(
        refused,
        Err("Protocol(KeyRevoked)".to_owned()),
        "the dead key's action is refused by name"
    );
    assert_eq!(
        answers(&e, &f).await,
        before,
        "a refused push keeps nothing"
    );

    assert!(
        pushed_tip(&e, &f, &blobs(&r, 1)).await.is_err(),
        "the rival is refused as the tip"
    );
    let actions = cyphr_storage::index::Indexer::action_count(e.indexer(), &f.id)
        .await
        .expect("action count");
    assert_eq!(actions, 0, "no action of the dead key is held");
    let kept = answers(&e, &f).await;
    e.rebuild_index_from_scratch().await.expect("rebuild");
    assert_eq!(answers(&e, &f).await, kept, "a rebuild agrees");
}

/// The same gate where a rival line is already retained: `golden`'s rival
/// R1 is retained before `key_a`'s revoke (cutoff NOW+5); `key_a`'s data
/// action dated NOW+10 then arrives as a bundle of its own. It is refused
/// by name (`KeyRevoked`), nothing is kept or promoted, and a rebuild
/// agrees. Turns red if a dead key's action is admitted while a rival line
/// could be promoted.
#[tokio::test]
async fn a_dead_keys_action_is_refused_beside_a_retained_line_and_not_kept() {
    let f = Fork::new(0).await;
    let pool = test_fixtures::Pool::load_default();
    let key_a = Kp::of(&pool, "key_a");
    let e = StorageEngine::new(MemoryBlobStore::new(), MemoryIndexer::new());
    pushed_tip(&e, &f, &f.first).await.expect("G");
    let mut c = f.base.fork().await.expect("fork");
    create_key(&mut c, &f.golden, &Kp::of(&pool, "bob"), NOW + 1).await;
    pushed_tip(&e, &f, &blobs(&c, 1)).await.expect("C1");
    let mut r = f.base.fork().await.expect("fork");
    create_key(&mut r, &f.golden, &Kp::of(&pool, "carol"), NOW + 2).await;
    assert!(
        pushed_tip(&e, &f, &blobs(&r, 1)).await.is_err(),
        "R1 is a rival"
    );
    e.record_revoke_json(&naked_revoke(&key_a, 1), NOW + 5)
        .await
        .expect("revoke");
    let before = answers(&e, &f).await;
    let dead = action_by(&mut r, &key_a, NOW + 10).await;
    let refused = pushed_tip(&e, &f, &WireBundle::actions(vec![dead])).await;
    assert_eq!(
        refused,
        Err("Protocol(KeyRevoked)".to_owned()),
        "the dead key's action is refused by name"
    );
    assert_eq!(answers(&e, &f).await, before, "nothing kept or promoted");
    let actions = cyphr_storage::index::Indexer::action_count(e.indexer(), &f.id)
        .await
        .expect("action count");
    assert_eq!(actions, 0, "no action of the dead key is held");
    e.rebuild_index_from_scratch().await.expect("rebuild");
    assert_eq!(answers(&e, &f).await, before, "a rebuild agrees");
}

/// Backs SPEC 7.6 (a replayed action is ignored) against SPEC 6.4: `key_a`'s
/// data action, dated NOW+100, is admitted while no revoke is held. A naked
/// revoke of `key_a` is then received with a cutoff of NOW+5, which is
/// before the action's date, and the same bundle is pushed again (a client
/// cannot tell which actions a peer holds, so a push repeats them). The
/// repeat is a no-op, not a refusal: the revoke judges nothing already
/// held (SPEC 14.12). Turns red if the revoke gate sees the repeat before
/// the held-action check does.
#[tokio::test]
async fn a_repeat_of_a_held_action_is_a_no_op_after_its_signer_is_revoked() {
    let f = Fork::new(0).await;
    let key_a = Kp::of(&test_fixtures::Pool::load_default(), "key_a");
    let e = StorageEngine::new(MemoryBlobStore::new(), MemoryIndexer::new());
    pushed_tip(&e, &f, &f.first).await.expect("G");
    let mut a = f.base.fork().await.expect("fork");
    let action = WireBundle {
        actions: vec![action_by(&mut a, &key_a, NOW + 100).await],
        ..WireBundle::default()
    };
    pushed_tip(&e, &f, &action)
        .await
        .expect("held: no revoke yet");
    e.record_revoke_json(&naked_revoke(&key_a, 1), NOW + 5)
        .await
        .expect("revoke");
    let before = answers(&e, &f).await;

    let repeated = pushed_tip(&e, &f, &action).await;
    assert!(repeated.is_ok(), "a repeat is ignored: {repeated:?}");
    assert_eq!(answers(&e, &f).await, before, "and changes nothing");
}

/// Backs convergence (honest holders of the same messages hold the same
/// chain) for a key introduced by a live key. `golden` adds `bob` in
/// commit 1, dated NOW+10; `bob`'s holder posts a naked revoke of `bob`.
/// One engine receives the commit and then the revoke, another the revoke
/// (cutoff NOW+5) and then the commit. A naked revoke is in no commit's
/// causal past, so nothing orders the two arrivals, and the introduction
/// is not `bob`'s own act: both engines hold the commit. Turns red if an
/// engine refuses a commit for introducing a key it already holds a
/// revoke of.
#[tokio::test]
async fn a_revoke_and_the_commit_adding_its_key_converge_in_either_order() {
    let f = Fork::new(0).await;
    let pool = test_fixtures::Pool::load_default();
    let bob = Kp::of(&pool, "bob");
    let mut c = f.base.fork().await.expect("fork");
    create_key(&mut c, &f.golden, &bob, NOW + 10).await;
    let commit = blobs(&c, 1);
    let revoke = naked_revoke(&bob, 1);

    let commit_first = StorageEngine::new(MemoryBlobStore::new(), MemoryIndexer::new());
    pushed_tip(&commit_first, &f, &f.first).await.expect("G");
    pushed_tip(&commit_first, &f, &commit)
        .await
        .expect("commit");
    commit_first
        .record_revoke_json(&revoke, NOW + 5)
        .await
        .expect("revoke");

    let revoke_first = StorageEngine::new(MemoryBlobStore::new(), MemoryIndexer::new());
    pushed_tip(&revoke_first, &f, &f.first).await.expect("G");
    revoke_first
        .record_revoke_json(&revoke, NOW + 5)
        .await
        .expect("revoke");
    let late = pushed_tip(&revoke_first, &f, &commit).await;
    assert!(late.is_ok(), "the introduction is admitted: {late:?}");

    assert_eq!(
        held_chain(&revoke_first, &f).await,
        held_chain(&commit_first, &f).await,
        "the two engines hold the same chain"
    );
}

/// Backs SPEC 14.12 for a whole commit: `key_a`'s commit X1, dated NOW+300,
/// is admitted while no revoke is held. Pushed again, a held commit is
/// refused as the reuse it is (SPEC 7.6; the engine's contract for a
/// repeated commit, unlike a repeated action). A naked revoke of `key_a`
/// is then received with a cutoff of NOW+100, and the same bundle is pushed
/// once more: the answer is the same as before the revoke, not `DeadKey`,
/// because the revoke judges nothing already held. Turns red if the revoke
/// gate sees a held commit before the held-bundle check does.
#[tokio::test]
async fn a_revoke_does_not_change_the_answer_to_a_repeat_of_a_held_commit() {
    let f = Fork::new(0).await;
    let key_a = Kp::of(&test_fixtures::Pool::load_default(), "key_a");
    let e = StorageEngine::new(MemoryBlobStore::new(), MemoryIndexer::new());
    pushed_tip(&e, &f, &f.first).await.expect("G");
    let x = thief_line(&e, &f, 1).await;
    let repeat = blobs(&x, 1);
    let before_revoke = pushed_tip(&e, &f, &repeat).await;
    assert!(
        before_revoke
            .as_ref()
            .is_err_and(|why| why.contains("CozReuse")),
        "premise: a held commit repeated is a reuse: {before_revoke:?}"
    );
    e.record_revoke_json(&naked_revoke(&key_a, 1), NOW + 100)
        .await
        .expect("revoke");
    let before = answers(&e, &f).await;

    let after_revoke = pushed_tip(&e, &f, &repeat).await;
    assert_eq!(
        after_revoke, before_revoke,
        "the revoke changed the verdict"
    );
    assert_eq!(answers(&e, &f).await, before, "and changes nothing");
}

/// Backs the theft-recovery shape under Rule F (SPEC 15.8): a peer holds
/// the thief's line as canonical, [G, C1], and the owner's rival R1 at
/// position 1, `key/replace` of `key_a` by `alice` signed by `key_a`, is
/// retained. R2 extends R1, signed by `alice`, a key only the rival branch
/// introduced. A key added after the fork point is no key of the principal
/// there, so R2 selects nothing: it is refused as `Errored`, kept as
/// evidence, and the fork stands. This is the accepted liveness cost: an
/// owner who rotated to a post-fork key cannot settle the fork with it; a
/// fork-point key must settle instead. Turns red if a key the retained
/// branch introduced settles the fork.
#[tokio::test]
async fn a_resolution_signed_by_a_key_the_rival_introduced_selects_nothing() {
    let f = Fork::new(0).await;
    let pool = test_fixtures::Pool::load_default();
    let (key_a, alice, carol) = (
        Kp::of(&pool, "key_a"),
        Kp::of(&pool, "alice"),
        Kp::of(&pool, "carol"),
    );
    let e = StorageEngine::new(MemoryBlobStore::new(), MemoryIndexer::new());
    pushed_tip(&e, &f, &f.first).await.expect("G");

    let mut c = f.base.fork().await.expect("fork");
    create_key(&mut c, &f.golden, &Kp::of(&pool, "bob"), NOW + 10).await;
    pushed_tip(&e, &f, &blobs(&c, 1)).await.expect("C1");

    let mut r = f.base.fork().await.expect("fork");
    let replace = serde_json::json!({
        "alg": key_a.alg, "id": alice.tmb.to_b64(), "now": NOW + 20,
        "tmb": key_a.tmb.to_b64(), "typ": "cyphr.me/cyphr/key/replace"
    });
    // The replace retires key_a, so alice, whom it introduces, closes it.
    apply(&mut r, &key_a, &alice, replace, Some(alice.key()), NOW + 20).await;
    pushed_tip(&e, &f, &blobs(&r, 1))
        .await
        .expect_err("R1 is a rival");
    let before = e.get_tip(&f.id).await.expect("tip").expect("held");

    create_key(&mut r, &alice, &carol, NOW + 21).await;
    let r2 = pushed_tip(&e, &f, &blobs(&r, 2)).await;
    assert!(
        r2.as_ref().is_err_and(|why| why.contains("Errored")),
        "R2, signed by the key R1 introduced, selects nothing: {r2:?}"
    );
    let tip = e.get_tip(&f.id).await.expect("tip").expect("held");
    assert_eq!(tip.commit_id, before.commit_id, "the chain is unchanged");
    assert!(e.is_errored(&f.id).await.expect("verdict"), "still Error");
}

/// Backs SPEC 14.12 for a retained rival: `golden`'s rival R at position 1
/// is retained beside the canonical commit there. Pushed again it is
/// answered as the fork it is, `CommitMismatch`. A naked revoke of `golden`
/// is then received with a cutoff of NOW, before R's date, and R is pushed
/// once more: the answer is the same, not `DeadKey`, because the revoke
/// judges nothing already held. Turns red if the revoke gate sees a
/// retained rival before the held-bundle check does.
#[tokio::test]
async fn a_retained_rival_pushed_again_after_a_revoke_gets_the_same_answer() {
    let f = Fork::new(2).await;
    let (e, _) = f.engine_with(&[0, 1]).await;
    let before = f
        .submit(&e, &f.rivals[1])
        .await
        .map_err(|why| format!("{why:?}"));
    assert!(
        before
            .as_ref()
            .is_err_and(|why| why.contains("CommitMismatch")),
        "premise: a held rival is answered as a fork: {before:?}"
    );
    e.record_revoke_json(&naked_revoke(&f.golden, 1), NOW)
        .await
        .expect("revoke");
    let after = f
        .submit(&e, &f.rivals[1])
        .await
        .map_err(|why| format!("{why:?}"));
    assert_eq!(after, before, "the revoke changed the answer");
}
