//! How a revoke or a deleted key rejudges held rivals.

use axum::http::StatusCode;
use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr_server::build_router;
use test_fixtures::PushWire as _;
use test_fixtures::kit::Kp;

use crate::common::{keyless_server, post_json};
use crate::support::{
    ERRORED, NOW, RecordJson as _, create_key, errored, genesis, push, reopen, revoke_eve,
    sign_commit, theft, theft_server, tip_payload, verdict, wire,
};

/// The chain the A1/A3 attacks start from: genesis (`golden`, `diana`,
/// `eve`) at NOW+2, then A by `golden` at NOW+3, X by `eve` (K) at NOW+10,
/// Y by `golden` at NOW+11. The attacker holds `eve` and builds B over A,
/// dated A's `now` (NOW+3), and B' over B at NOW+3.
struct Rewrite {
    id: cyphr::PrincipalGenesis,
    n: usize,
    chain: cyphr::Principal,
    b: cyphr::Principal,
    b2: cyphr::Principal,
}

async fn rewrite() -> Rewrite {
    let pool = test_fixtures::Pool::load_default();
    let (g, e) = (Kp::of(&pool, "golden"), Kp::of(&pool, "eve_ed25519"));
    let (shared, id) = genesis(&[&g, &Kp::of(&pool, "diana_es384"), &e], NOW + 2).await;
    let n = cyphr_storage::export_commits(&shared)
        .expect("export")
        .len();
    let mut a = shared.fork().await.expect("fork");
    create_key(&mut a, &g, &Kp::of(&pool, "key_a"), NOW + 3).await;
    let mut chain = a.fork().await.expect("fork");
    create_key(&mut chain, &e, &Kp::of(&pool, "alice"), NOW + 10).await;
    create_key(&mut chain, &g, &Kp::of(&pool, "bob"), NOW + 11).await;
    let mut b = a.fork().await.expect("fork");
    create_key(&mut b, &e, &Kp::of(&pool, "key_b"), NOW + 3).await;
    let mut b2 = b.fork().await.expect("fork");
    create_key(&mut b2, &e, &Kp::of(&pool, "carol"), NOW + 3).await;
    Rewrite {
        id,
        n,
        chain,
        b,
        b2,
    }
}

/// A server holding the whole canonical chain of `r` (genesis .. Y).
async fn rewrite_server(
    r: &Rewrite,
) -> (
    axum::Router,
    std::sync::Arc<cyphr_server::AppState>,
    tempfile::TempDir,
) {
    let (state, dir) = keyless_server();
    let app = build_router(state.clone());
    for i in 0..r.n + 3 {
        assert_eq!(
            push(&app, &r.chain, i, &r.id).await,
            StatusCode::CREATED,
            "chain {i}"
        );
    }
    (app, state, dir)
}

/// A1, a revoke after a backdated rival line (SPEC 14.12: a revoke gates
/// arrivals and re-judges nothing held). The holder of K (`eve`, which
/// signed canonical X at n+1, NOW+10) pushes B at n+1 dated A's `now`,
/// then B' over B: B' ties Y, Error. K's revoke, received at NOW+4, takes
/// nothing out: X, Y, B and B' are all held, Error stands with Y served,
/// live and after a rebuild. Both A's children are extended (X by Y, B by
/// B'), so the owner's forward commit over Y does not leave Error: it is
/// refused, and Error stands. Turns red if a revoke moves or uncounts a
/// held commit, or the owner's forward commit resolves the fork (the old
/// tallest-wins rule, which let it out-extend B').
#[tokio::test]
async fn a_revoke_rejudges_no_held_rival() {
    let r = rewrite().await;
    let (app, state, dir) = rewrite_server(&r).await;
    let (status, body) = post_json(app.clone(), "/push", wire(&r.b, r.n + 1, &r.id)).await;
    assert!(status.is_client_error(), "B is refused: {body:?}");
    let (status, body) = post_json(app.clone(), "/push", wire(&r.b2, r.n + 2, &r.id)).await;
    assert!(status.is_client_error(), "B' is refused: {body:?}");
    let before = verdict(&app, &state, &r.id).await;
    assert!(before.0, "B' ties Y: Error");
    revoke_eve(&state, NOW + 4).await;
    assert_eq!(verdict(&app, &state, &r.id).await, before, "live");
    drop((app, state));
    let (app, state) = reopen(dir.path()).await;
    assert_eq!(
        verdict(&app, &state, &r.id).await,
        before,
        "after a restart"
    );
    let pool = test_fixtures::Pool::load_default();
    let mut next = r.chain.fork().await.expect("fork");
    create_key(
        &mut next,
        &Kp::of(&pool, "golden"),
        &Kp::of(&pool, "carol"),
        NOW + 12,
    )
    .await;
    assert_eq!(push(&app, &next, r.n + 3, &r.id).await, ERRORED);
    assert!(
        errored(&state, &r.id).await,
        "both branches are extended: the owner's commit resolves nothing"
    );
}

/// A deleted key's signatures from its active period stand (SPEC
/// 6.2). `eve` was active at position n and the owner has since deleted
/// it on-chain (A then D at n+1). Its holder pushes B at n and B' over B:
/// B' ties D, so the principal is in Error: A (extended by D) and B
/// (extended by B') are both extended. The owner's next ordinary commit
/// extends D but cannot leave Error (the spec author on #203: both
/// branches extended are out of compliance): it is refused, live and after
/// a rebuild. Turns red if the deleted key's branch is not counted, or the
/// owner's commit is admitted (the old tallest-wins rule).
#[tokio::test]
async fn a_deleted_keys_extended_branch_keeps_the_fork_in_error() {
    let pool = test_fixtures::Pool::load_default();
    let (g, e) = (Kp::of(&pool, "golden"), Kp::of(&pool, "eve_ed25519"));
    let (shared, id) = genesis(&[&g, &Kp::of(&pool, "diana_es384"), &e], NOW + 2).await;
    let n = cyphr_storage::export_commits(&shared)
        .expect("export")
        .len();
    let mut chain = shared.fork().await.expect("fork");
    create_key(&mut chain, &g, &Kp::of(&pool, "key_a"), NOW + 3).await;
    sign_commit(
        &mut chain,
        &g,
        serde_json::json!({"id": e.tmb.to_b64(), "typ": "cyphr.me/cyphr/key/delete"}),
        None,
        NOW + 4,
    )
    .await;
    let mut b = shared.fork().await.expect("fork");
    create_key(&mut b, &e, &Kp::of(&pool, "key_b"), NOW + 3).await;
    let mut b2 = b.fork().await.expect("fork");
    create_key(&mut b2, &e, &Kp::of(&pool, "carol"), NOW + 3).await;

    let (state, dir) = keyless_server();
    let app = build_router(state.clone());
    for i in 0..n + 2 {
        let (status, body) = post_json(app.clone(), "/push", wire(&chain, i, &id)).await;
        assert_eq!(status, StatusCode::CREATED, "chain {i}: {body:?}");
    }
    let (status, body) = post_json(app.clone(), "/push", wire(&b, n, &id)).await;
    assert!(status.is_client_error(), "B: {body:?}");
    let (status, body) = post_json(app.clone(), "/push", wire(&b2, n + 1, &id)).await;
    assert!(status.is_client_error(), "B': {body:?}");
    assert!(errored(&state, &id).await, "B' ties the delete: Error");

    let mut next = chain.fork().await.expect("fork");
    create_key(&mut next, &g, &Kp::of(&pool, "bob"), NOW + 5).await;
    let (status, body) = post_json(app.clone(), "/push", wire(&next, n + 2, &id)).await;
    assert_eq!(status, ERRORED, "the owner's commit: {body:?}");
    assert!(errored(&state, &id).await, "it leaves Error standing");
    let tip = tip_payload(app.clone(), &id).await;
    drop((app, state));
    let (app, state) = reopen(dir.path()).await;
    assert!(errored(&state, &id).await, "a rebuild agrees");
    assert_eq!(tip_payload(app, &id).await, tip);
}

/// Live and rebuilt state must not disagree. K (`eve`) is revoked first as of
/// NOW+5, which invalidates X and Y but leaves no alternative, so live
/// keeps Y. Then B and B' (dated NOW+3, below `rvk`) arrive by gossip
/// ingest (`submit_commit`, which the server's dead-key gate does not
/// front). Live never runs `settle` on ingest, so Y stays the tip; a
/// rebuild runs it and moves the chain to B'. Safe outcome: the rebuilt
/// tip equals the live tip.
#[tokio::test]
async fn live_and_rebuild_disagree() {
    let r = rewrite().await;
    let (app, state, dir) = rewrite_server(&r).await;
    revoke_eve(&state, NOW + 5).await;
    for (p, at) in [(&r.b, r.n + 1), (&r.b2, r.n + 2)] {
        let bundle = cyphr_storage::export_commits(p).expect("export")[at].bundle();
        let refused = state.engine.push_wire(&r.id, None, &bundle).await;
        assert!(refused.is_err(), "a rival is refused as the tip");
    }
    let live = tip_payload(app.clone(), &r.id).await;
    drop((app, state));
    let (app, _state) = reopen(dir.path()).await;
    assert_eq!(
        tip_payload(app, &r.id).await["commit_id"],
        live["commit_id"],
        "a rebuild serves another tip than the live engine did"
    );
}

/// Re-signed revokes store nothing. The earliest receipt of a key's
/// revoke stands (SPEC 6.4; the spec author on #203: the cutoff is the
/// witness's receipt time of it), so a later receipt of it, whatever its
/// `now`, `rvk` or `msg`, adds no blob; only a receipt earlier than the one
/// held replaces it, once. Turns red if a revoke of a key already dead
/// stores a record for a receipt no earlier than the held one, or an
/// earlier receipt does not take the cutoff.
#[tokio::test]
async fn resigned_revokes_store_nothing() {
    use cyphr_storage::blob::BlobStore;

    let t = theft(true).await;
    let (_app, state, _dir) = theft_server(&t).await;
    let blobs = || async {
        state
            .engine
            .blob_store()
            .iter()
            .await
            .expect("iter")
            .count()
    };
    let pool = test_fixtures::Pool::load_default();
    let e = Kp::of(&pool, "eve_ed25519");
    let revoke = |msg: &'static str, now: i64| {
        let pay = serde_json::to_vec(&serde_json::json!({
            "alg": e.alg, "msg": msg, "now": now, "rvk": 1,
            "tmb": e.tmb.to_b64(), "typ": "cyphr.me/cyphr/key/revoke"
        }))
        .expect("pay");
        let (sig, _) = test_fixtures::sign_unchecked(&e.alg, e.prv(), &pay).expect("sign");
        serde_json::json!({
            "pay": serde_json::from_slice::<serde_json::Value>(&pay).expect("pay"),
            "sig": Base64UrlUnpadded::encode_string(&sig),
            "keys": [{"alg": e.alg, "pub": Base64UrlUnpadded::encode_string(&e.pubb)}],
        })
    };
    state
        .engine
        .record_revoke_json(&revoke("first", NOW + 5), NOW + 5)
        .await
        .expect("first");
    // (msg, its own now, when this node receives it): whatever either says,
    // a key already dead stores nothing more.
    for (msg, now, wrt) in [
        ("first", NOW + 5, NOW + 6),
        ("second", NOW + 5, NOW + 6),
        ("later", NOW + 50, NOW + 50),
        ("earlier", NOW + 1, NOW + 7),
    ] {
        let before = blobs().await;
        state
            .engine
            .record_revoke_json(&revoke(msg, now), wrt)
            .await
            .expect("a Coz-valid revoke is accepted");
        assert_eq!(
            blobs().await,
            before,
            "revoke `{msg}` (now {now}, received {wrt}) grew the store"
        );
    }
    // Received before the one held: the earliest receipt stands, as the
    // index and a rebuild keep it, so the cutoff moves and the store grows
    // by that one record.
    let before = blobs().await;
    state
        .engine
        .record_revoke_json(&revoke("received earlier", NOW + 1), NOW + 1)
        .await
        .expect("a Coz-valid revoke is accepted");
    assert_eq!(blobs().await, before + 1, "the earlier receipt is kept");
    let tmb = e.tmb.clone();
    assert_eq!(
        state.engine.cutoff_of(&tmb).await.expect("cutoff"),
        Some(cyphr::revoke::Cutoff(NOW + 1))
    );
}
