//! SPEC 4: stale `pre` is refused and the key tree grows past 256 keys.

use cyphr::{Error, Key, Principal};
use test_fixtures::kit::Kp;

use crate::support::{
    Signed, T, commit_one, genesis_of, key_create_pay, key_delete_pay, sign, snapshot,
};

// ============================================================================
// SPEC 2.3.2 (line 237): commits are append-only; implicit forks prohibited
// ============================================================================
/// One commit by `signer` adding `new`; returns the commit's cozies as a
/// peer would receive them (coz bytes, signature, czd) and the sidecar key.
async fn add_key_commit(p: &mut Principal, signer: &Kp, new: &Kp, now: i64) -> Vec<Signed> {
    commit_one(
        p,
        signer,
        sign(signer, key_create_pay(signer, &new.tmb, now)),
        Some(new.key()),
        now + 1,
    )
    .await
    .expect("honest commit builds");
    p.commits()
        .last()
        .expect("commit recorded")
        .all_cozies()
        .iter()
        .map(|vc| {
            let raw = vc.raw();
            (
                raw.pay_json().to_vec(),
                raw.sig().to_vec(),
                vc.czd().clone(),
            )
        })
        .collect()
}

/// Backs SPEC 2.3.2: "Commits are never removed from the chain and implicit
/// forks are prohibited by the protocol." Scenario: from one ancestor, two
/// fully authorized commits branch (A adds key k3, B adds key k4, both
/// signed by the same active key, so authorization cannot be why B fails). A
/// replayer that has applied A must reject B, because B's `arrow` commits to
/// the ancestor's PR as `pre`, not to A's. Turns red if a second commit on a
/// stale `pre` is appended to a chain that has already advanced. End to end:
/// yes (two peers, one replay).
// @docket: sc-l237 :: scripts/docket-run sc-l237
// @docket: sc-l2827 :: scripts/docket-run sc-l2827
// @docket: sc-l2828 :: scripts/docket-run sc-l2828
#[tokio::test]
async fn s2_3_2_second_commit_on_a_stale_pre_is_rejected() {
    let (a, b) = (Kp::generate(), Kp::generate());
    let (k3, k4) = (Kp::generate(), Kp::generate());
    let ancestor = async || {
        genesis_of(
            Principal::implicit(a.key()).await.expect("ancestor"),
            &a,
            &[b.key()],
        )
        .await
    };

    let wire_a = add_key_commit(&mut ancestor().await, &a, &k3, T).await;
    let wire_b = add_key_commit(&mut ancestor().await, &a, &k4, T + 10).await;

    let replay = async |p: &mut Principal, wire: &[Signed], new: &Kp| -> cyphr::error::Result<()> {
        let mut scope = p.begin_commit();
        for (i, (pay, sig, czd)) in wire.iter().enumerate() {
            let sidecar = (i == 0).then(|| new.key());
            scope.verify_and_apply(pay, sig, czd.clone(), sidecar)?;
        }
        scope.finalize().await.map(|_| ())
    };

    let mut linear = ancestor().await;
    replay(&mut linear, &wire_a, &k3)
        .await
        .expect("control: branch A applies on the ancestor");
    let before = snapshot(&linear);
    let r = replay(&mut linear, &wire_b, &k4).await;
    assert!(
        matches!(r, Err(Error::CommitMismatch)),
        "branch B must fail on its arrow (stale pre), got {r:?}"
    );
    assert_eq!(
        before,
        snapshot(&linear),
        "a rejected fork commit changed state"
    );
    assert!(
        !linear.is_key_active(&k4.tmb),
        "the abandoned branch's key became active"
    );

    replay(&mut ancestor().await, &wire_b, &k4)
        .await
        .expect("control: branch B is valid on its own ancestor, so the rejection is the pre");
}

// ============================================================================
// SPEC 4 (line 463): the Merkle tree primitive must support n-arity
// ============================================================================
/// Backs SPEC 4 ("Merkle tree primitive must support n-arity"): the Key Tree
/// is a Merkle tree, so a principal must be able to hold more keys than a
/// fixed fan-out. Scenario: a genesis commit creating 257 distinct keys.
/// Control: 256 keys build. Turns red if the tree refuses a key set the SPEC
/// does not bound. End to end: no; a unit-level boundary, because no
/// scenario reaches 257 keys more cheaply.
#[tokio::test]
async fn s4_key_tree_supports_more_than_256_keys() {
    let a = Kp::generate();
    let genesis = async |others: usize| {
        let others: Vec<Key> = (0..others).map(|_| Kp::generate().key()).collect();
        genesis_of(
            Principal::implicit(a.key()).await.expect("principal"),
            &a,
            &others,
        )
        .await
    };
    genesis(255).await;
    let p = genesis(256).await;
    assert_eq!(p.active_key_count(), 257, "not every key is active");
}

/// Backs SPEC 4 ("Merkle tree primitive must support n-arity") as a
/// lifecycle: a principal at the old 256-key bound can grow past it by signed
/// `key/create`, and `key/delete` returns it to the earlier Key Root. Scenario:
/// a genesis of 256 keys (control: builds today); `a` creates keys
/// 257-259 one commit each, every Key Root distinct from all before it; `a`
/// then deletes them in reverse and each Key Root equals the one recorded
/// when that size was first reached. Turns red if: the 257th key is refused
/// (the cap stays), a key beyond 256 is dropped from the root (Key Root
/// unchanged by the create), or a delete leaves residue (root not restored).
/// End to end: yes (signed commits through `finalize`); the genesis-only form is the
/// `s4_key_tree_supports_more_than_256_keys` red above.
#[tokio::test]
async fn key_tree_arity_growth_past_256_and_delete_restores_the_key_root() {
    let a = Kp::generate();
    let mut keys = vec![a.key()];
    keys.extend((1..256).map(|_| Kp::generate().key()));
    let mut p = genesis_of(
        Principal::implicit(keys[0].clone())
            .await
            .expect("principal"),
        &a,
        &keys[1..],
    )
    .await;
    let mut roots = vec![p.key_root().expect("live KR").clone()];
    let extra: Vec<Kp> = (0..3).map(|_| Kp::generate()).collect();
    for (i, k) in extra.iter().enumerate() {
        let now = T + i as i64;
        commit_one(
            &mut p,
            &a,
            sign(&a, key_create_pay(&a, &k.tmb, now)),
            Some(k.key()),
            now,
        )
        .await
        .unwrap_or_else(|e| panic!("key {} refused: {e:?}", 257 + i));
        assert!(
            !roots.contains(p.key_root().expect("live KR")),
            "key {} did not change the Key Root",
            257 + i
        );
        roots.push(p.key_root().expect("live KR").clone());
    }
    for (step, (i, k)) in extra.iter().enumerate().rev().enumerate() {
        // Commit timestamps must not go backwards, so `now` follows the
        // delete order, not the key index.
        let now = T + 10 + step as i64;
        commit_one(
            &mut p,
            &a,
            sign(&a, key_delete_pay(&a, &k.tmb, now)),
            None,
            now,
        )
        .await
        .expect("delete of an added key");
        assert_eq!(
            p.key_root(),
            Some(&roots[i]),
            "deleting key {} did not restore the Key Root",
            257 + i
        );
    }
}
