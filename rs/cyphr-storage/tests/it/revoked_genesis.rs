//! SPEC 1900-1902: "creating a new principal reusing the existing keys
//! (unless those keys were revoked)". A revoked key stays dead for a new
//! principal's genesis, in a store that holds the revoke.
//!
//! The core cannot see this refusal: a revoke made in another principal's
//! commit, or naked, is in no commit's causal past of the new principal, so
//! the one core rule for in-chain revokes of a principal's own keys does not
//! reach it. The engine's death table does (`refuse_dead`, global by
//! thumbprint, SPEC 6.4), and this file pins that it reaches a genesis.
//! `dead_key_arrival.rs` covers a revoked signer of a commit or action of a
//! principal that held the key; no test there submits a genesis.

use cyphr::replay::WireBundle;
use cyphr_storage::Genesis;
use cyphr_storage::engine::EngineError;
use test_fixtures::PushWire as _;
use test_fixtures::kit::wall_clock;

use crate::common::*;

/// `k` revokes itself inside a commit that `finalizer` closes.
async fn revoke_in_chain(p: &mut cyphr::Principal, k: &Kp, finalizer: &Kp, now: i64) {
    let pay = serde_json::to_vec(&serde_json::json!({
        "alg": k.alg, "now": now, "rvk": now, "tmb": k.tmb.to_b64(),
        "typ": "cyphr.me/cyphr/key/revoke"
    }))
    .expect("pay");
    let (sig, cad) = test_fixtures::sign_unchecked(&k.alg, k.prv(), &pay).expect("sign");
    let czd = coz::czd_for_alg(&cad, &sig, &k.alg).expect("czd");
    let mut scope = p.begin_commit();
    scope
        .verify_and_apply(&pay, &sig, czd, None)
        .expect("applies");
    scope
        .finalize_with_software(&finalizer.signer(), now, "cyphr.me")
        .await
        .expect("finalizes");
}

/// A new principal whose only genesis key is `k`: its id, its genesis and
/// its genesis commit's bundle dated `now`.
async fn new_principal_of(k: &Kp, now: i64) -> (cyphr::PrincipalGenesis, Genesis, WireBundle) {
    let genesis = Genesis::Implicit(k.key());
    let id = cyphr_storage::engine::genesis_principal_id(&genesis).expect("id");
    let mut p = cyphr::Principal::implicit(k.key()).await.expect("implicit");
    p.commit_genesis(&k.signer(), &[], now, "cyphr.me")
        .await
        .expect("genesis commit");
    (id, genesis, last(&p))
}

async fn offer(e: &Engine, k: &Kp, now: i64) -> (cyphr::PrincipalGenesis, Result<(), EngineError>) {
    let (id, genesis, bundle) = new_principal_of(k, now).await;
    let r = e.push_wire(&id, Some(genesis), &bundle).await.map(|_| ());
    (id, r)
}

async fn holds_principal(e: &Engine, id: &cyphr::PrincipalGenesis) -> bool {
    e.get_tip(id).await.expect("tip").is_some()
}

/// Claim: a genesis signed by a key this store holds a revoke of is refused
/// as the engine refuses a revoked signer (`DeadKey`) and the store holds no
/// new principal, when the revoke was made inside another principal's
/// commit (a naked revoke is `death_set.rs`'s). Control: a genesis by a key another principal holds
/// and nobody revoked is admitted, so the refusals are the revoke's and not
/// a refusal of every reused key.
///
/// Pin for `death.rs`'s `refuse_dead`: red if the gate skips a genesis
/// bundle's `key/create`. The doc comment there, "Introducing a revoked key
/// is not refused", is the claim an implementer of the core rule corrects
/// for in-chain revokes; this test must stay green through that change.
#[tokio::test]
async fn a_genesis_signed_by_a_revoked_key_is_refused_and_stores_nothing() {
    // A key revoked inside another principal's commit.
    let rig = Rig::new(2).await;
    let e = rig.fed(1).await;
    let k = &rig.keys[0];
    let mut legit = rig.states[1].fork().await.expect("fork");
    revoke_in_chain(&mut legit, k, &rig.golden, NOW + 10).await;
    rig.submit(&e, &last(&legit))
        .await
        .expect("the commit that revokes K");
    let (id, r) = offer(&e, k, wall_clock() + 10).await;
    assert!(
        matches!(r, Err(EngineError::DeadKey { .. })),
        "a genesis by a key revoked in another principal's commit: {r:?}"
    );
    assert!(
        !holds_principal(&e, &id).await,
        "the refused genesis was stored"
    );

    // Control: the same store, a key it holds that nobody revoked.
    let rig = Rig::new(2).await;
    let e = rig.fed(1).await;
    let (id, r) = offer(&e, &rig.keys[0], wall_clock() + 10).await;
    assert!(r.is_ok(), "a genesis by a never-revoked reused key: {r:?}");
    assert!(
        holds_principal(&e, &id).await,
        "the control genesis was not stored"
    );
}
