//! Key deletion and replacement promote or fail to promote a branch.

use axum::http::StatusCode;
use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr_server::build_router;
use test_fixtures::kit::Kp;

use crate::common;
use crate::common::{envelope_payload, get_json, keyless_server, post_json};
use crate::support::{
    ERRORED, NOW, both_extended, create_key, enc, error_heads, errored, genesis, heads, push,
    reopen, revoke_eve, sign_commit, theft, theft_server, tip_payload, wire,
};

/// Backs fix 3 (SPEC 15.7.1, 15.8 item 1): a `key/delete` resolves a fork
/// only as an ordinary extending commit, and removing the rival's signer
/// is no resolution of its own (the spec author on #203). With C and D
/// both extended the owner's delete of `eve` extending D is refused and
/// Error stands. With only A and B held (neither extended) the same
/// delete extends A, the one extended branch: it is admitted and the
/// principal is Active, live and after a rebuild. That the delete takes
/// nothing out of the fork is
/// [`a_deleted_keys_line_counts_and_cannot_out_extend`]. Turns red if the
/// delete over a both-extended fork is admitted (the old tallest-wins
/// rule), or the delete over an unextended fork is refused.
#[tokio::test]
async fn key_delete_resolves_only_as_an_extension() {
    let pool = test_fixtures::Pool::load_default();
    let t = theft(false).await;
    let (app, state, dir) = both_extended(&t, false).await;
    let mut del = t.d.fork().await.expect("fork");
    sign_commit(
        &mut del,
        &Kp::of(&pool, "golden"),
        serde_json::json!({
            "id": Kp::of(&pool, "eve_ed25519").tmb.to_b64(),
            "typ": "cyphr.me/cyphr/key/delete"
        }),
        None,
        NOW + 7,
    )
    .await;
    let (status, body) = post_json(app.clone(), "/push", wire(&del, t.n + 2, &t.id)).await;
    assert_eq!(
        status, ERRORED,
        "no resolution of a both-extended fork: {body:?}"
    );
    assert!(
        errored(&state, &t.id).await,
        "eve's rivals stay in the fork"
    );
    let tip = tip_payload(app.clone(), &t.id).await;
    drop((app, state));
    let (app, state) = reopen(dir.path()).await;
    assert!(errored(&state, &t.id).await, "a rebuild agrees");
    assert_eq!(tip_payload(app, &t.id).await, tip);

    // Neither branch extended: the same delete, over A, resolves.
    let (app, state, dir) = theft_server(&t).await;
    assert_eq!(push(&app, &t.b, t.n, &t.id).await, StatusCode::CONFLICT);
    let mut del = t.a.fork().await.expect("fork");
    sign_commit(
        &mut del,
        &Kp::of(&pool, "golden"),
        serde_json::json!({
            "id": Kp::of(&pool, "eve_ed25519").tmb.to_b64(),
            "typ": "cyphr.me/cyphr/key/delete"
        }),
        None,
        NOW + 7,
    )
    .await;
    let (status, body) = post_json(app.clone(), "/push", wire(&del, t.n + 1, &t.id)).await;
    assert_eq!(status, StatusCode::CREATED, "the delete resolves: {body:?}");
    assert!(!errored(&state, &t.id).await, "one extended branch: Active");
    let tip = tip_payload(app.clone(), &t.id).await;
    drop((app, state));
    let (app, state) = reopen(dir.path()).await;
    assert!(!errored(&state, &t.id).await, "a rebuild agrees: Active");
    assert_eq!(tip_payload(app, &t.id).await, tip);
}

/// The same at the peer whose canonical chain is the losing branch: the
/// thief resolved first here, so B and C are canonical and the owner's A
/// and D are retained. Both are extended, so the owner's `key/delete` of
/// `eve` over D is refused and Error stands, as at the peer where the
/// owner was canonical (verdicts agree whichever branch a peer holds
/// first). Where only B is canonical and unextended, the delete extends
/// the retained A and promotes the owner's branch as any extending commit
/// would (SPEC 15.8 item 1): Active with the delete as `/tip`, live and
/// after a rebuild. Turns red if the delete over a both-extended fork is
/// admitted (the old tallest-wins rule), or the promotion is refused.
/// End to end.
#[tokio::test]
async fn key_delete_promotes_at_the_losing_peer() {
    let pool = test_fixtures::Pool::load_default();
    let t = theft(true).await;
    let (app, state, dir) = both_extended(&t, true).await;
    let mut del = t.d.fork().await.expect("fork");
    sign_commit(
        &mut del,
        &Kp::of(&pool, "golden"),
        serde_json::json!({
            "id": Kp::of(&pool, "eve_ed25519").tmb.to_b64(),
            "typ": "cyphr.me/cyphr/key/delete"
        }),
        None,
        NOW + 7,
    )
    .await;
    let (status, body) = post_json(app.clone(), "/push", wire(&del, t.n + 2, &t.id)).await;
    assert_eq!(
        status, ERRORED,
        "no resolution of a both-extended fork: {body:?}"
    );
    assert!(errored(&state, &t.id).await, "the delete leaves Error");
    let held = tip_payload(app.clone(), &t.id).await;
    drop((app, state));
    let (app, state) = reopen(dir.path()).await;
    assert!(errored(&state, &t.id).await, "a rebuild agrees");
    assert_eq!(tip_payload(app, &t.id).await, held);

    // B canonical and unextended: the delete extends the retained A.
    let (state, dir) = keyless_server();
    let app = build_router(state.clone());
    for i in 0..t.n {
        assert_eq!(push(&app, &t.shared, i, &t.id).await, StatusCode::CREATED);
    }
    assert_eq!(push(&app, &t.b, t.n, &t.id).await, StatusCode::CREATED, "B");
    assert!(push(&app, &t.a, t.n, &t.id).await.is_client_error(), "A");
    assert!(errored(&state, &t.id).await, "an unextended fork is Error");
    let mut del = t.a.fork().await.expect("fork");
    sign_commit(
        &mut del,
        &Kp::of(&pool, "golden"),
        serde_json::json!({
            "id": Kp::of(&pool, "eve_ed25519").tmb.to_b64(),
            "typ": "cyphr.me/cyphr/key/delete"
        }),
        None,
        NOW + 7,
    )
    .await;
    let (status, body) = post_json(app.clone(), "/push", wire(&del, t.n + 1, &t.id)).await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "the delete promotes A: {body:?}"
    );
    assert!(!errored(&state, &t.id).await, "one extended branch: Active");
    let tip = tip_payload(app.clone(), &t.id).await;
    assert_eq!(
        tip["commit_id"], body["payload"]["commit_id"],
        "the delete is /tip"
    );
    drop((app, state));
    let (app, state) = reopen(dir.path()).await;
    assert!(!errored(&state, &t.id).await, "a rebuild agrees");
    assert_eq!(tip_payload(app, &t.id).await, tip);
}

/// Backs SPEC 6.2 ("past signatures from previous active periods remain
/// valid") under the fork rule: the owner deletes K (`eve`) at the head
/// position d; K's holder then pushes R_{d-1} over the commit below the
/// owner's d-1, R_d over it, and R_{d+1} over R_d, all dated inside K's
/// active period. A removal demotes no earlier signature, so the line
/// counts: the owner's chain and R_d are both extended, so Error, and
/// R_{d+1} cannot out-extend it: it is refused (the spec author on #203:
/// both branches extended are out of compliance, whatever their heights).
/// What undoes it is recovery (SPEC 14), not a rule here. Turns red if the
/// deleted key's line is not counted, or R_{d+1} is admitted as the tip
/// (the old tallest-wins rule).
#[tokio::test]
async fn a_deleted_keys_line_counts_and_cannot_out_extend() {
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
    let mut r = shared.fork().await.expect("fork");
    create_key(&mut r, &e, &Kp::of(&pool, "key_b"), NOW + 3).await;
    create_key(&mut r, &e, &Kp::of(&pool, "carol"), NOW + 3).await;
    create_key(&mut r, &e, &Kp::of(&pool, "bob"), NOW + 3).await;

    let (state, _dir) = keyless_server();
    let app = build_router(state.clone());
    for i in 0..n + 2 {
        let (status, body) = post_json(app.clone(), "/push", wire(&chain, i, &id)).await;
        assert_eq!(status, StatusCode::CREATED, "chain {i}: {body:?}");
    }
    let tip = tip_payload(app.clone(), &id).await;
    for i in [n, n + 1] {
        let (status, body) = post_json(app.clone(), "/push", wire(&r, i, &id)).await;
        assert!(status.is_client_error(), "R at {i}: {body:?}");
    }
    assert!(errored(&state, &id).await, "R_d ties the deletion: Error");
    assert!(
        error_heads(&tip_payload(app.clone(), &id).await)
            .contains(&tip["commit_id"].as_str().expect("id").to_owned()),
        "the chain stays held as a tied head"
    );
    let (status, body) = post_json(app.clone(), "/push", wire(&r, n + 2, &id)).await;
    assert_eq!(status, ERRORED, "R_(d+1): {body:?}");
    assert!(errored(&state, &id).await, "the taller line: still Error");
}

/// Backs the retention bound on promotion against a thief: the thief's B
/// is canonical here, the owner's A retained, and the thief also retains
/// two more `eve`-signed rivals B2 and B3 at n, `eve`'s whole quota
/// (`BRANCH_PER_KEY`). The owner's `key/delete` of `eve` over A extends
/// the only unextended-rival line and promotes it, and displaces B.
/// Displaced commits are blobs already held, swapped one for one with the
/// line, so they never count against `eve`'s per-key quota (B would be a
/// third): the thief cannot arm that quota to refuse the owner's
/// resolution. The delete is admitted, the principal is Active and the
/// delete is `/tip`. Turns red if the resolution is refused.
#[tokio::test]
async fn a_thief_cannot_arm_the_quota_against_a_resolution() {
    let pool = test_fixtures::Pool::load_default();
    let t = theft(true).await;
    let (state, _dir) = keyless_server();
    let app = build_router(state.clone());
    for i in 0..t.n {
        assert_eq!(push(&app, &t.shared, i, &t.id).await, StatusCode::CREATED);
    }
    assert_eq!(push(&app, &t.b, t.n, &t.id).await, StatusCode::CREATED, "B");
    assert!(push(&app, &t.a, t.n, &t.id).await.is_client_error(), "A");
    let eve = Kp::of(&pool, "eve_ed25519");
    let mut b2 = t.shared.fork().await.expect("fork");
    create_key(&mut b2, &eve, &Kp::of(&pool, "bob"), NOW + 4).await;
    let (status, body) = post_json(app.clone(), "/push", wire(&b2, t.n, &t.id)).await;
    assert!(status.is_client_error(), "B2 is a rival: {body:?}");
    let mut b3 = t.shared.fork().await.expect("fork");
    create_key(&mut b3, &eve, &Kp::of(&pool, "carol"), NOW + 4).await;
    let (status, body) = post_json(app.clone(), "/push", wire(&b3, t.n, &t.id)).await;
    assert!(status.is_client_error(), "B3 is a rival: {body:?}");
    let retained =
        |b: &Vec<cyphr_storage::engine::BranchTip>| b.iter().filter(|b| !b.canonical).count();
    let before = state.engine.list_branches(&t.id).await.expect("branches");
    assert_eq!(retained(&before), 3, "A, B2 and B3 are retained");
    let mut del = t.a.fork().await.expect("fork");
    sign_commit(
        &mut del,
        &Kp::of(&pool, "golden"),
        serde_json::json!({"id": eve.tmb.to_b64(), "typ": "cyphr.me/cyphr/key/delete"}),
        None,
        NOW + 7,
    )
    .await;
    let (status, body) = post_json(app.clone(), "/push", wire(&del, t.n + 1, &t.id)).await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "the owner's resolution: {body:?}"
    );
    assert!(!errored(&state, &t.id).await, "eve's rivals left the fork");
    let tip = tip_payload(app, &t.id).await;
    assert_eq!(
        tip["commit_id"], body["payload"]["commit_id"],
        "the delete is /tip"
    );
    let after = state.engine.list_branches(&t.id).await.expect("branches");
    assert_eq!(retained(&after), 3, "B, B2 and B3 retained in A's place");
}

/// `old` replaces itself with `new` (SPEC 6.3) at `now`, the commit
/// finalized by `new`, the key it leaves active.
async fn replace_key(p: &mut cyphr::Principal, old: &Kp, new: &Kp, now: i64) {
    let mut pay = serde_json::json!({
        "alg": old.alg, "id": new.tmb.to_b64(), "now": now,
        "tmb": old.tmb.to_b64(), "typ": "cyphr.me/cyphr/key/replace"
    });
    if let Some(obj) = pay.as_object_mut() {
        obj.sort_keys();
    }
    let pay = serde_json::to_vec(&pay).expect("pay");
    let (sig, cad) = test_fixtures::sign_unchecked(&old.alg, old.prv(), &pay).expect("sign");
    let czd = coz::czd_for_alg(&cad, &sig, &old.alg).expect("czd");
    let mut scope = p.begin_commit();
    scope
        .verify_and_apply(&pay, &sig, czd, Some(new.key()))
        .expect("apply");
    scope
        .finalize_with_software(&new.signer(), now, "cyphr.me")
        .await
        .expect("finalize");
}

/// Backs the narrowed rule 3 on S04's rotation shape: the owner and the
/// thief each `key/replace` the stolen key (`eve`) at the same position.
/// A contested commit is judged against the state before its position, so
/// neither replacement disqualifies its rival: every peer, whichever it
/// saw first, is in Error with no branch picked, live and after a
/// rebuild. Turns red if either peer reports Active. End to end.
#[tokio::test]
async fn rival_rotations_are_error_at_every_peer() {
    let pool = test_fixtures::Pool::load_default();
    let (g, e) = (Kp::of(&pool, "golden"), Kp::of(&pool, "eve_ed25519"));
    let (shared, id) = genesis(&[&g, &Kp::of(&pool, "diana_es384"), &e], NOW + 2).await;
    let n = cyphr_storage::export_commits(&shared)
        .expect("export")
        .len();
    let mut owner = shared.fork().await.expect("fork");
    replace_key(&mut owner, &e, &Kp::of(&pool, "alice"), NOW + 3).await;
    let mut thief = shared.fork().await.expect("fork");
    replace_key(&mut thief, &e, &Kp::of(&pool, "bob"), NOW + 4).await;

    for (first, second) in [(&owner, &thief), (&thief, &owner)] {
        let (state, dir) = keyless_server();
        let app = build_router(state.clone());
        for i in 0..n {
            assert_eq!(push(&app, &shared, i, &id).await, StatusCode::CREATED);
        }
        let (status, body) = post_json(app.clone(), "/push", wire(first, n, &id)).await;
        assert_eq!(status, StatusCode::CREATED, "first rotation: {body:?}");
        let (status, body) = post_json(app.clone(), "/push", wire(second, n, &id)).await;
        // Refused as the tip: the key it replaces is gone from the tip.
        assert!(status.is_client_error(), "second rotation: {body:?}");
        let list = heads(&app, &id).await;
        assert_eq!(list.len(), 2, "both rotations are held: {list:?}");
        assert!(errored(&state, &id).await, "rival rotations: Error");
        drop((app, state));
        let (_app, state) = reopen(dir.path()).await;
        assert!(errored(&state, &id).await, "a rebuild agrees: Error");
    }
}

/// Backs the S04 shape at the witness holding the thief's chain: the
/// thief's B is canonical and the owner's A is retained; the stolen key
/// (`eve`) is naked-revoked; the owner then pushes a commit extending A
/// that deletes `eve`. It extends a retained tip, so it promotes A's
/// branch (SPEC 15.8 item 1), and with `eve` revoked B is no rival: the
/// principal is Active, `/tip` answers with the owner's commit, live and
/// after a rebuild. Turns red if `/tip` stops answering, the commit is
/// refused, or Error stands. End to end.
#[tokio::test]
async fn owner_delete_promotes_over_revoked_thief_chain() {
    let pool = test_fixtures::Pool::load_default();
    let t = theft(true).await;
    // Keyed, as scenario peers are: `/tip` re-derives the roots it signs.
    let (state, _identity, dir) = common::attestor_server().await;
    let app = build_router(state.clone());
    for i in 0..t.n {
        assert_eq!(push(&app, &t.shared, i, &t.id).await, StatusCode::CREATED);
    }
    assert_eq!(push(&app, &t.b, t.n, &t.id).await, StatusCode::CREATED, "B");
    // A (NOW+3) is dated before B (NOW+4): refused, kept as the rival.
    assert!(push(&app, &t.a, t.n, &t.id).await.is_client_error(), "A");
    assert_eq!(heads(&app, &t.id).await.len(), 2, "A is retained");
    revoke_eve(&state, NOW + 100).await;

    let mut del = t.a.fork().await.expect("fork");
    sign_commit(
        &mut del,
        &Kp::of(&pool, "golden"),
        serde_json::json!({
            "id": Kp::of(&pool, "eve_ed25519").tmb.to_b64(),
            "typ": "cyphr.me/cyphr/key/delete"
        }),
        None,
        NOW + 7,
    )
    .await;
    let (status, body) = post_json(app.clone(), "/push", wire(&del, t.n + 1, &t.id)).await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "the delete promotes A: {body:?}"
    );
    let (status, tip) = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        get_json(app.clone(), &format!("/tip?pg={}", enc(&t.id))),
    )
    .await
    .expect("/tip answers in time after the promotion");
    assert_eq!(status, StatusCode::OK, "/tip answers: {tip:?}");
    let mut tip = tip["payload"].clone();
    tip.as_object_mut().expect("tip").remove("now");
    assert_eq!(
        tip["commit_id"], body["payload"]["commit_id"],
        "the delete is /tip"
    );
    assert!(!errored(&state, &t.id).await, "B is no rival: Active");
    drop((app, state));
    let (app, state) = reopen(&dir.path().join("data")).await;
    assert_eq!(tip_payload(app, &t.id).await, tip, "a rebuild agrees");
    assert!(!errored(&state, &t.id).await, "a rebuild agrees: Active");
}

/// `signer` signs `fields` plus its own `alg` and `tmb`: (pay, sig, czd).
fn signs(signer: &Kp, mut fields: serde_json::Value) -> (Vec<u8>, Vec<u8>, coz::Czd) {
    fields["alg"] = signer.alg.clone().into();
    fields["tmb"] = signer.tmb.to_b64().into();
    if let Some(obj) = fields.as_object_mut() {
        obj.sort_keys();
    }
    let pay = serde_json::to_vec(&fields).expect("pay");
    let (sig, cad) = test_fixtures::sign_unchecked(&signer.alg, signer.prv(), &pay).expect("sign");
    let czd = coz::czd_for_alg(&cad, &sig, &signer.alg).expect("czd");
    (pay, sig, czd)
}

/// [`data_commit`] signed by `signer`: a data action at `now`, then the
/// `ds/create` including it at `now + 1`.
async fn data_commit_by(
    p: &mut cyphr::Principal,
    signer: &Kp,
    msg: &str,
    now: i64,
) -> (Vec<u8>, cyphr::replay::WireBundle) {
    let (pay, sig, czd) = signs(
        signer,
        serde_json::json!({"msg": msg, "now": now, "typ": "cyphr.me/comment/create"}),
    );
    p.verify_and_record_action(&pay, &sig, czd)
        .await
        .expect("action records");
    let wire_action = serde_json::to_vec(&serde_json::json!({
        "pay": serde_json::from_slice::<serde_json::Value>(&pay).expect("pay"),
        "sig": Base64UrlUnpadded::encode_string(&sig),
    }))
    .expect("coz");
    let dr = p
        .begin_commit()
        .data_tree_id()
        .await
        .expect("DR")
        .expect("DT holds an action");
    let (pay, sig, czd) = signs(
        signer,
        serde_json::json!({"id": dr, "now": now + 1, "typ": "cyphr.me/cyphr/ds/create"}),
    );
    let mut scope = p.begin_commit();
    scope
        .verify_and_apply(&pay, &sig, czd, None)
        .expect("ds/create applies");
    scope
        .finalize_with_software(&signer.signer(), now + 1, "cyphr.me")
        .await
        .expect("commit finalizes");
    let bundle = cyphr::replay::WireBundle::of_commit(p.commits().last().expect("a commit"));
    (wire_action, bundle)
}

/// The S04 shape with data commits, as the scenario's clients make them:
/// at this keyed witness the thief's data commit is canonical and the
/// owner's data commit is retained, each with its action pushed as a bundle
/// of its own first (actions are principal-wide, SPEC 4.8.1). After the
/// stolen key's naked revoke, the owner's `key/delete` of it extends her
/// retained tip: it promotes her branch, `/tip` answers with it, and the
/// principal is Active, live and after a rebuild. Turns red if `/tip`
/// stops answering or Error stands. End to end.
#[tokio::test]
async fn owner_delete_promotes_over_thief_data_chain() {
    let pool = test_fixtures::Pool::load_default();
    let (g, e) = (Kp::of(&pool, "golden"), Kp::of(&pool, "eve_ed25519"));
    let (shared, id) = genesis(&[&g, &Kp::of(&pool, "diana_es384"), &e], NOW + 2).await;
    let n = cyphr_storage::export_commits(&shared)
        .expect("export")
        .len();
    let (state, _identity, dir) = common::attestor_server().await;
    let app = build_router(state.clone());
    for i in 0..n {
        assert_eq!(push(&app, &shared, i, &id).await, StatusCode::CREATED);
    }
    let mut thief = shared.fork().await.expect("fork");
    let (action, commit) = data_commit_by(&mut thief, &e, "thief", NOW + 10).await;
    let (status, body) = post_json(app.clone(), "/push", common::push_blobs(&id, &[action])).await;
    assert!(status.is_success(), "thief action: {body:?}");
    let (status, body) = post_json(app.clone(), "/push", common::push_body(&id, &commit)).await;
    assert_eq!(status, StatusCode::CREATED, "thief commit: {body:?}");

    let mut owner = shared.fork().await.expect("fork");
    let (action, commit) = data_commit_by(&mut owner, &g, "owner", NOW + 3).await;
    // A commit has no actions member (SPEC 4.6.2): the rival's action is
    // held as a bundle of its own, ahead of the commit.
    let (status, body) = post_json(app.clone(), "/push", common::push_blobs(&id, &[action])).await;
    assert!(status.is_success(), "the rival's action: {body:?}");
    let (status, body) = post_json(app.clone(), "/push", common::push_body(&id, &commit)).await;
    assert!(status.is_client_error(), "owner's rival: {body:?}");
    assert_eq!(
        heads(&app, &id).await.len(),
        2,
        "the owner's commit is retained"
    );
    revoke_eve(&state, NOW + 100).await;

    sign_commit(
        &mut owner,
        &g,
        serde_json::json!({"id": e.tmb.to_b64(), "typ": "cyphr.me/cyphr/key/delete"}),
        None,
        NOW + 12,
    )
    .await;
    let del = cyphr::replay::WireBundle::of_commit(owner.commits().last().expect("a commit"));
    let (status, body) = post_json(app.clone(), "/push", common::push_body(&id, &del)).await;
    assert_eq!(status, StatusCode::CREATED, "the delete promotes: {body:?}");
    let (status, tip) = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        get_json(app.clone(), &format!("/tip?pg={}", enc(&id))),
    )
    .await
    .expect("/tip answers in time after the promotion");
    assert_eq!(status, StatusCode::OK, "/tip answers: {tip:?}");
    assert_eq!(tip["payload"]["commit_id"], body["payload"]["commit_id"]);
    assert!(!errored(&state, &id).await, "the thief is no rival: Active");
    let mut tip = tip["payload"].clone();
    tip.as_object_mut().expect("tip").remove("now");
    drop((app, state));
    let (app, state) = reopen(&dir.path().join("data")).await;
    assert_eq!(tip_payload(app, &id).await, tip, "a rebuild agrees");
    assert!(!errored(&state, &id).await, "a rebuild agrees: Active");
}

/// Backs `/patch` matching the server's own replay after a promotion over
/// a thief's data chain (SPEC 4.8.2, 15.8): `/patch` serves the promoted
/// chain's commits and every held action bundle (the thief's and the
/// owner's, which hold no chain position), and a fresh client that replays
/// them from its genesis commit reaches the PR `/tip` publishes.
///
/// Turns red if the fresh client's replay of the served commits and actions
/// reaches another PR than `/tip`, or refuses the peer. End to end over
/// `/push`, `/patch` and the client's pull replay: yes.
#[tokio::test]
async fn fresh_client_replays_after_thief_data_promotion() {
    let pool = test_fixtures::Pool::load_default();
    let (g, e) = (Kp::of(&pool, "golden"), Kp::of(&pool, "eve_ed25519"));
    let (shared, id) = genesis(&[&g, &Kp::of(&pool, "diana_es384"), &e], NOW + 2).await;
    let n = cyphr_storage::export_commits(&shared)
        .expect("export")
        .len();
    let (state, _dir) = keyless_server();
    let app = build_router(state.clone());
    for i in 0..n {
        assert_eq!(push(&app, &shared, i, &id).await, StatusCode::CREATED);
    }
    let mut thief = shared.fork().await.expect("fork");
    let (action, commit) = data_commit_by(&mut thief, &e, "thief", NOW + 10).await;
    let (status, body) = post_json(app.clone(), "/push", common::push_blobs(&id, &[action])).await;
    assert!(status.is_success(), "thief action: {body:?}");
    let (status, body) = post_json(app.clone(), "/push", common::push_body(&id, &commit)).await;
    assert_eq!(status, StatusCode::CREATED, "thief commit: {body:?}");
    let mut owner = shared.fork().await.expect("fork");
    let (action, commit) = data_commit_by(&mut owner, &g, "owner", NOW + 3).await;
    // A commit has no actions member (SPEC 4.6.2): the rival's action is
    // held as a bundle of its own, ahead of the commit.
    let (status, body) = post_json(app.clone(), "/push", common::push_blobs(&id, &[action])).await;
    assert!(status.is_success(), "the rival's action: {body:?}");
    let (status, body) = post_json(app.clone(), "/push", common::push_body(&id, &commit)).await;
    assert!(status.is_client_error(), "owner's rival: {body:?}");
    revoke_eve(&state, NOW + 100).await;
    sign_commit(
        &mut owner,
        &g,
        serde_json::json!({"id": e.tmb.to_b64(), "typ": "cyphr.me/cyphr/key/delete"}),
        None,
        NOW + 12,
    )
    .await;
    let del = cyphr::replay::WireBundle::of_commit(owner.commits().last().expect("a commit"));
    let (status, body) = post_json(app.clone(), "/push", common::push_body(&id, &del)).await;
    assert_eq!(status, StatusCode::CREATED, "the delete promotes: {body:?}");

    let published = tip_payload(app.clone(), &id).await["pr"]
        .as_str()
        .expect("pr")
        .to_owned();
    let (status, served) = get_json(app.clone(), &format!("/patch?pg={}", enc(&id))).await;
    assert_eq!(status, StatusCode::OK, "{served:?}");
    let bytes = serde_json::to_vec(&served).expect("body");
    let patch = cyphr_net::verify_patch_body(&bytes, &id, None).expect("well-formed patch");
    let genesis_commit = envelope_payload(&served)["entries"][0]["commit_id"]
        .as_str()
        .expect("genesis commit id")
        .to_owned();
    let record = cyphr_net::Record::from_entries(
        &id,
        cyphr_net::Anchor::GenesisCommit(genesis_commit),
        cyphr::principal::system_clock,
        &patch.entries,
        &patch.actions,
    )
    .await
    .expect("a fresh client replays the served chain");
    assert_eq!(record.tip().expect("tip").pr.to_string(), published);
    assert_eq!(owner.pr_tagged().expect("pr"), published);
}
