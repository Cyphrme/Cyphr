//! A thief's fork: in error until one side is extended, retained, timestamped, and stable across
//! rebuild.

use axum::http::StatusCode;
use coz::base64ct::{Base64UrlUnpadded, Encoding};
use test_fixtures::kit::Kp;

use crate::common;
use crate::common::post_json;
use crate::support::{
    ERRORED, NOW, both_extended, branches, commit_id_at, create_key, error_heads, errored,
    golden_signs, heads, push, reopen, revoke_eve, theft, theft_server, tip_payload, verdict, wire,
};

/// Backs SPEC 15.6 ("Active -> Error: Fork detected") and 15.8 item 1: a
/// plain fork, neither branch extended, is Error at once, live and after a
/// rebuild; a commit extending exactly one tip (here the canonical head)
/// resolves it, and Active survives a rebuild. Turns red if an unextended
/// fork is Active, or the extension is refused or leaves Error. End to end.
#[tokio::test]
async fn plain_fork_is_error_until_extended() {
    let t = theft(true).await;
    let (app, state, dir) = theft_server(&t).await;
    assert_eq!(
        push(&app, &t.b, t.n, &t.id).await,
        StatusCode::CONFLICT,
        "B is a rival"
    );
    assert!(errored(&state, &t.id).await, "an unextended fork is Error");
    drop((app, state));
    let (app, state) = reopen(dir.path()).await;
    assert!(errored(&state, &t.id).await, "a rebuild agrees: Error");

    assert_eq!(
        push(&app, &t.d, t.n + 1, &t.id).await,
        StatusCode::CREATED,
        "D resolves"
    );
    assert!(!errored(&state, &t.id).await, "one extended branch: Active");
    let tip = tip_payload(app.clone(), &t.id).await;
    drop((app, state));
    let (app, state) = reopen(dir.path()).await;
    assert!(!errored(&state, &t.id).await, "Active survives a rebuild");
    assert_eq!(tip_payload(app, &t.id).await, tip);
}

/// Backs the Error gate (SPEC 15.5, 15.7.1 "rejection of both branches
/// until resolved"): with C and D tied, a commit that extends neither (E,
/// a third child of A, beside D) and an action-only bundle are refused
/// without moving the tip, and E, which verifies on a held branch, is
/// retained as evidence (listed at `/branches`), live and after a
/// rebuild. Turns red if either is accepted, the tip moves, or E is
/// dropped. End to end.
#[tokio::test]
async fn errored_refuses_and_retains() {
    let t = theft(false).await;
    let (app, state, dir) = both_extended(&t, false).await;
    let tip = tip_payload(app.clone(), &t.id).await;
    let pool = test_fixtures::Pool::load_default();
    let mut e = t.a.fork().await.expect("fork");
    create_key(
        &mut e,
        &Kp::of(&pool, "golden"),
        &Kp::of(&pool, "alice"),
        NOW + 7,
    )
    .await;
    let status = push(&app, &e, t.n + 1, &t.id).await;
    assert!(status.is_client_error(), "E extends no tied head: {status}");
    let (pay, sig, _) = golden_signs(
        &pool,
        serde_json::json!({"msg": "hi", "now": NOW + 8, "typ": "cyphr.me/comment/create"}),
    );
    let action = serde_json::to_vec(&serde_json::json!({
        "pay": serde_json::from_slice::<serde_json::Value>(&pay).expect("pay"),
        "sig": Base64UrlUnpadded::encode_string(&sig),
    }))
    .expect("coz");
    let (status, body) =
        post_json(app.clone(), "/push", common::push_blobs(&t.id, &[action])).await;
    assert_eq!(
        status, ERRORED,
        "an action-only bundle is refused: {body:?}"
    );
    // E is held as evidence and ties the greatest height too, so it joins
    // the tied heads; nothing else moved.
    let after = tip_payload(app.clone(), &t.id).await;
    assert_eq!(after["fork_point"], tip["fork_point"], "the fork point");
    let (before, now) = (error_heads(&tip), error_heads(&after));
    assert!(
        before.iter().all(|h| now.contains(h)) && now.len() == before.len() + 1,
        "C and D stay heads and E joins them: {before:?} -> {now:?}"
    );
    let list = heads(&app, &t.id).await;
    assert_eq!(
        list.iter()
            .filter(|h| !h.1 && h.0 == t.n as u64 + 1)
            .count(),
        2,
        "C and E are retained at n+1: {list:?}"
    );
    drop((app, state));
    let (app, state) = reopen(dir.path()).await;
    assert!(errored(&state, &t.id).await, "Error survives a rebuild");
    assert_eq!(tip_payload(app.clone(), &t.id).await, after);
    assert_eq!(heads(&app, &t.id).await, list, "E survives a rebuild");
}

/// Backs the heads of an Error: the leaves at or above the children of the
/// contest the walk cannot pass, whatever their heights. The owner's A, D
/// and E are held first (E extends D) and the thief's B and C arrive as
/// rivals, C extending B: both branches are extended, to unequal heights.
/// The shorter branch's tip C is a head beside E, at another sequence, and
/// D (which has E above it) is not; `/tip` and a rebuild say the same.
/// Turns red if the shorter branch's tip is dropped (heads of the greatest
/// height only) or D is listed. End to end.
#[tokio::test]
async fn error_heads_are_the_leaves_above_the_fork_point() {
    let t = theft(false).await;
    let (app, state, dir) = theft_server(&t).await;
    let pool = test_fixtures::Pool::load_default();
    assert_eq!(
        push(&app, &t.d, t.n + 1, &t.id).await,
        StatusCode::CREATED,
        "D"
    );
    let mut e = t.d.fork().await.expect("fork");
    create_key(
        &mut e,
        &Kp::of(&pool, "golden"),
        &Kp::of(&pool, "alice"),
        NOW + 7,
    )
    .await;
    assert_eq!(
        push(&app, &e, t.n + 2, &t.id).await,
        StatusCode::CREATED,
        "E"
    );
    assert!(push(&app, &t.b, t.n, &t.id).await.is_client_error(), "B");
    assert!(
        push(&app, &t.c, t.n + 1, &t.id).await.is_client_error(),
        "C"
    );
    for (p, i) in [(&t.b, t.n), (&t.c, t.n + 1)] {
        let id = commit_id_at(p, i);
        let held = state
            .engine
            .holds_commit(&t.id, id.as_str().expect("id"))
            .await;
        assert!(held.expect("holds"), "the rival at {i} is retained");
    }
    assert!(
        errored(&state, &t.id).await,
        "both branches extended: Error"
    );

    let mut want = vec![
        (commit_id_at(&t.c, t.n + 1), t.n as u64 + 1),
        (commit_id_at(&e, t.n + 2), t.n as u64 + 2),
    ];
    want.sort_by_key(|h| h.0.to_string());
    let read = |tip: &serde_json::Value| -> Vec<(serde_json::Value, u64)> {
        let mut heads: Vec<_> = tip["heads"]
            .as_array()
            .expect("heads")
            .iter()
            .map(|h| {
                (
                    h["commit_id"].clone(),
                    h["sequence"].as_u64().expect("sequence"),
                )
            })
            .collect();
        heads.sort_by_key(|h| h.0.to_string());
        heads
    };
    let tip = tip_payload(app.clone(), &t.id).await;
    assert_eq!(read(&tip), want, "the leaves above the fork point");
    drop((app, state));
    let (app, _state) = reopen(dir.path()).await;
    assert_eq!(
        read(&tip_payload(app, &t.id).await),
        want,
        "a rebuild agrees"
    );
}

/// Backs a revoke as an admission gate only (SPEC 14.12; #203): with the
/// owner's D and the thief's C tied, in either arrival order of the
/// branches, a naked revoke of `eve` received before every thief commit
/// (NOW+4) or after them (NOW+100) re-judges no held commit. Error stands
/// with both heads, nothing moves or is dropped, and a rebuild agrees; no
/// commit resolves a both-extended fork. Turns red if a revoke takes a
/// held commit out of the fork.
#[tokio::test]
async fn a_revoke_does_not_resolve_both_extended() {
    for thief_first in [true, false] {
        for received in [NOW + 4, NOW + 100] {
            let t = theft(thief_first).await;
            let (app, state, dir) = both_extended(&t, thief_first).await;
            let case = format!("thief_first={thief_first}, received {received}");
            let before = verdict(&app, &state, &t.id).await;
            let list = heads(&app, &t.id).await;
            assert!(before.0, "{case}: C and D tie");
            revoke_eve(&state, received).await;
            assert_eq!(verdict(&app, &state, &t.id).await, before, "{case}: live");
            assert_eq!(heads(&app, &t.id).await, list, "{case}: nothing is dropped");
            drop((app, state));
            let (app, state) = reopen(dir.path()).await;
            assert_eq!(
                verdict(&app, &state, &t.id).await,
                before,
                "{case}: a rebuild agrees"
            );
        }
    }
}

/// Backs SPEC 15.9 for branch commits: a rival dated past the witness
/// clock's tolerance (TIMESTAMP_FUTURE) is refused and never retained; one
/// dated before the principal's latest known `now` (TIMESTAMP_PAST) is
/// refused without moving the tip, and kept only as proof of error (SPEC
/// 15.7.1: a quick-succession fork is evidence of compromise). Turns red if
/// either moves the tip, the future-dated rival is kept, or the past-dated
/// one puts the extended chain in Error. End to end.
#[tokio::test]
async fn branch_commits_obey_timestamps() {
    let t = theft(true).await;
    let pool = test_fixtures::Pool::load_default();
    let (app, state, _dir) = theft_server(&t).await;
    let mut ahead = t.a.fork().await.expect("fork");
    create_key(
        &mut ahead,
        &Kp::of(&pool, "golden"),
        &Kp::of(&pool, "alice"),
        NOW + 50,
    )
    .await;
    assert_eq!(
        push(&app, &ahead, t.n + 1, &t.id).await,
        StatusCode::CREATED
    );

    let tip = tip_payload(app.clone(), &t.id).await;

    // B (NOW+4) is older than the latest known `now` (NOW+50).
    let (status, body) = post_json(app.clone(), "/push", wire(&t.b, t.n, &t.id)).await;
    assert!(
        status.is_client_error(),
        "a past-dated rival is refused: {body:?}"
    );

    let mut future = t.shared.fork().await.expect("fork");
    future.set_clock(|| i64::from(u32::MAX));
    let late = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs() as i64
        + 3600;
    create_key(
        &mut future,
        &Kp::of(&pool, "golden"),
        &Kp::of(&pool, "bob"),
        late,
    )
    .await;
    let (status, body) = post_json(app.clone(), "/push", wire(&future, t.n, &t.id)).await;
    assert!(
        status.is_client_error(),
        "a future-dated rival is refused: {body:?}"
    );

    assert_eq!(
        tip_payload(app.clone(), &t.id).await,
        tip,
        "the tip did not move"
    );
    let list = heads(&app, &t.id).await;
    let kept: Vec<_> = list.iter().filter(|h| !h.1).collect();
    assert_eq!(kept.len(), 1, "only B is kept: {list:?}");
    assert_eq!(kept[0].0, t.n as u64, "B, at the fork position: {list:?}");
    assert!(
        !errored(&state, &t.id).await,
        "A is extended and B is not: Active"
    );
}

/// Backs first-seen time (SPEC 15.9; #203 "I saw this at x time"): every
/// listed branch carries the time this server first stored it, and a
/// rebuild serves the same time. Turns red if `seen` is absent, outside
/// the push window, or changes across a rebuild. End to end.
#[tokio::test]
async fn first_seen_survives_rebuild() {
    let t = theft(true).await;
    let clock = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_secs() as i64
    };
    let before = clock();
    let (app, state, dir) = theft_server(&t).await;
    assert_eq!(push(&app, &t.b, t.n, &t.id).await, StatusCode::CONFLICT);
    let after = clock();
    let (_, payload) = branches(app.clone(), &t.id).await;
    let listed = payload["branches"].as_array().expect("branches").clone();
    assert_eq!(listed.len(), 2, "{payload:?}");
    for b in &listed {
        let seen = b["seen"].as_i64().expect("seen is served");
        assert!(
            (before..=after).contains(&seen),
            "{seen} outside {before}..={after}"
        );
    }
    drop((app, state));
    let (app, _state) = reopen(dir.path()).await;
    let (_, payload) = branches(app, &t.id).await;
    assert_eq!(payload["branches"].as_array().expect("branches"), &listed);
}

/// After the thief's C resolves the fork, a commit extending C is still
/// admitted: what the engine admits is the protocol alone, and no viewer
/// strategy is wired into it. Turns red if admission consults anything but
/// the protocol. End to end over `/push` and the engine.
#[tokio::test]
async fn a_commit_extending_the_resolution_is_admitted() {
    let t = theft(true).await;
    let (app, _state, _dir) = theft_server(&t).await;
    assert_eq!(push(&app, &t.b, t.n, &t.id).await, StatusCode::CONFLICT);
    assert_eq!(push(&app, &t.c, t.n + 1, &t.id).await, StatusCode::CREATED);

    let pool = test_fixtures::Pool::load_default();
    let mut next = t.c.fork().await.expect("fork");
    create_key(
        &mut next,
        &Kp::of(&pool, "golden"),
        &Kp::of(&pool, "alice"),
        NOW + 9,
    )
    .await;
    assert_eq!(
        push(&app, &next, t.n + 2, &t.id).await,
        StatusCode::CREATED,
        "the engine admits by the protocol alone"
    );
}
