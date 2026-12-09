//! A fork resolves when one branch is extended and the other is not; a rival with data, late
//! extensions, reopen.

use axum::http::StatusCode;
use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr_server::build_router;
use test_fixtures::kit::Kp;

use crate::common;
use crate::common::{envelope_payload, get_json, keyless_server, post_json};
use crate::support::{
    ERRORED, Forked, NOW, branches, create_key, enc, error_heads, forked, golden_signs, heads,
    reopen, tip_payload, wire,
};

/// A data action then the `ds/create` that includes it, on `p`: the action's
/// wire coz and the commit's bundle (SPEC 4.8.2).
async fn data_commit(
    p: &mut cyphr::Principal,
    pool: &test_fixtures::Pool,
    msg: &str,
    now: i64,
) -> (Vec<u8>, cyphr::replay::WireBundle) {
    let g = Kp::of(pool, "golden");
    let (pay, sig, czd) = golden_signs(
        pool,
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
    let (pay, sig, czd) = golden_signs(
        pool,
        serde_json::json!({"id": dr, "now": now + 1, "typ": "cyphr.me/cyphr/ds/create"}),
    );
    let mut scope = p.begin_commit();
    scope
        .verify_and_apply(&pay, &sig, czd, None)
        .expect("ds/create applies");
    scope
        .finalize_with_software(&g.signer(), now + 1, "cyphr.me")
        .await
        .expect("commit finalizes");
    let bundle = cyphr::replay::WireBundle::of_commit(p.commits().last().expect("a commit"));
    (wire_action, bundle)
}

/// Backs a-rival-data: a fork whose commits follow data actions is kept
/// like any other. Actions are principal-wide (SPEC 4.8.1: held in DT,
/// chained to nothing), so each branch's action is pushed as a bundle of its
/// own ahead of its commit, and the rival commit, whose `ds/create` names
/// the rival's own action, must replay from the fork point whatever actions
/// the principal holds, and be listed at `/branches` and proven at
/// `/evidence`.
///
/// Turns red if the rival is dropped (one branch listed, no evidence), or
/// is replayed against the held actions into a state mismatch that retains
/// nothing. End to end over `/push`, `/branches`, `/evidence`.
#[tokio::test]
async fn rival_with_data() {
    let pool = test_fixtures::Pool::load_default();
    let f = forked().await;
    let (state, _dir) = keyless_server();
    let app = build_router(state);
    let n = cyphr_storage::export_commits(&f.shared)
        .expect("export")
        .len();
    for i in 0..n {
        let (status, body) = post_json(app.clone(), "/push", wire(&f.shared, i, &f.id)).await;
        assert_eq!(status, StatusCode::CREATED, "shared commit {i}: {body:?}");
    }

    let mut canonical = f.shared.fork().await.expect("fork");
    let (action, commit) = data_commit(&mut canonical, &pool, "canonical", NOW + 10).await;
    let (status, body) =
        post_json(app.clone(), "/push", common::push_blobs(&f.id, &[action])).await;
    assert!(status.is_success(), "canonical action: {status} {body:?}");
    let (status, body) = post_json(app.clone(), "/push", common::push_body(&f.id, &commit)).await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "canonical data commit: {body:?}"
    );

    let mut rival = f.shared.fork().await.expect("fork");
    let (action, commit) = data_commit(&mut rival, &pool, "rival", NOW + 20).await;
    // A commit has no actions member (SPEC 4.6.2): the rival's action is
    // held as a bundle of its own, ahead of the commit.
    let (status, body) =
        post_json(app.clone(), "/push", common::push_blobs(&f.id, &[action])).await;
    assert!(status.is_success(), "the rival's action: {body:?}");
    let (status, body) = post_json(app.clone(), "/push", common::push_body(&f.id, &commit)).await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "the fork is refused: {body:?}"
    );

    let (status, payload) = branches(app.clone(), &f.id).await;
    assert_eq!(status, StatusCode::OK, "{payload:?}");
    let at_fork = payload["branches"]
        .as_array()
        .expect("branches")
        .iter()
        .filter(|b| b["sequence"] == n as u64)
        .count();
    assert_eq!(at_fork, 2, "both branches are listed: {payload:?}");

    let (status, body) = get_json(app, &format!("/evidence?pg={}", enc(&f.id))).await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    let items = envelope_payload(&body)["items"].as_array().expect("items");
    assert_eq!(items.len(), 1, "the fork is proven: {body:?}");
}

/// Push the shared prefix, the canonical commit A and refuse its rival B;
/// then `C` extends B (SPEC 15.8, a new commit whose `pre` is the chosen
/// branch's tip).
struct Resolved {
    f: Forked,
    n: usize,
    /// B's commit extended by `carol`: the resolution commit.
    c: cyphr::Principal,
    /// A's commit extended by `bob`: a rival resolution.
    d: cyphr::Principal,
    app: axum::Router,
    state: std::sync::Arc<cyphr_server::AppState>,
    dir: tempfile::TempDir,
}

async fn forked_server() -> Resolved {
    let f = forked().await;
    let pool = test_fixtures::Pool::load_default();
    let g = Kp::of(&pool, "golden");
    let (state, dir) = keyless_server();
    let app = build_router(state.clone());
    let n = cyphr_storage::export_commits(&f.shared)
        .expect("export")
        .len();
    for i in 0..n {
        let (status, body) = post_json(app.clone(), "/push", wire(&f.shared, i, &f.id)).await;
        assert_eq!(status, StatusCode::CREATED, "shared commit {i}: {body:?}");
    }
    let (status, body) = post_json(app.clone(), "/push", wire(&f.canonical, n, &f.id)).await;
    assert_eq!(status, StatusCode::CREATED, "A: {body:?}");
    let (status, body) = post_json(app.clone(), "/push", wire(&f.rival, n, &f.id)).await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "B is retained, refused: {body:?}"
    );
    let mut c = f.rival.fork().await.expect("fork");
    create_key(&mut c, &g, &Kp::of(&pool, "carol"), NOW + 5).await;
    let mut d = f.canonical.fork().await.expect("fork");
    create_key(&mut d, &g, &Kp::of(&pool, "bob"), NOW + 6).await;
    Resolved {
        f,
        n,
        c,
        d,
        app,
        state,
        dir,
    }
}

async fn evidence_count(app: &axum::Router, id: &cyphr::PrincipalGenesis) -> usize {
    let (status, body) = get_json(app.clone(), &format!("/evidence?pg={}", enc(id))).await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    let payload = envelope_payload(&body);
    payload["items"].as_array().expect("items").len()
}

/// Backs SPEC 15.8 (new commit): after A and its rival B, a commit C whose
/// `pre` is B's tip is accepted as the tip, B's branch becomes the canonical
/// chain, A stays listed as a retained branch, the evidence of the fork is
/// still served, and a restart serves the same tip. Turns red if C is
/// refused or retained as a rival, A is dropped, or the restart reverts the
/// tip. End to end over `/push`, `/tip`, `/branches`, `/evidence`: yes.
#[tokio::test]
async fn resolution() {
    let r = forked_server().await;
    let (app, id, n) = (&r.app, &r.f.id, r.n);
    let a_head = heads(app, id)
        .await
        .into_iter()
        .find(|h| h.1)
        .expect("canonical head")
        .2;

    let (status, body) = post_json(app.clone(), "/push", wire(&r.c, n + 1, id)).await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "the resolution commit: {body:?}"
    );
    let tip = tip_payload(app.clone(), id).await;
    assert_eq!(tip["commit_count"], n as u64 + 2, "{tip:?}");

    let list = heads(app, id).await;
    let canonical: Vec<_> = list.iter().filter(|h| h.1).collect();
    assert_eq!(canonical.len(), 1, "one canonical head: {list:?}");
    assert!(
        canonical[0].0 == n as u64 + 1 && canonical[0].2 == tip["commit_id"],
        "C is /tip: {list:?}"
    );
    assert!(
        list.iter()
            .any(|h| !h.1 && h.0 == n as u64 && h.2 == a_head),
        "A is retained, not dropped: {list:?}"
    );
    assert_eq!(
        evidence_count(app, id).await,
        1,
        "the fork is still evidence"
    );

    assert!(
        !r.state.engine.is_errored(id).await.expect("verdict"),
        "only B's branch is extended: Active"
    );

    let Resolved {
        dir, app, state, ..
    } = r;
    drop((app, state));
    let (app, state) = reopen(dir.path()).await;
    assert_eq!(
        tip_payload(app.clone(), id).await,
        tip,
        "the tip survives a restart"
    );
    assert_eq!(
        heads(&app, id).await,
        list,
        "the branches survive a restart"
    );
    assert!(
        !state.engine.is_errored(id).await.expect("verdict"),
        "Active survives a restart"
    );
}

/// Backs SPEC 15.8 and 15.7.1 and the spec author on #203 ("They're both
/// out of compliance"): after C extends B, D (extending A) extends the
/// other branch too, so both are extended: both kept, C still held, and
/// the principal is in Error. An extension E of C, a tied head, does not
/// leave Error however tall its branch is: it is refused, and the verdict
/// is the same live and after a restart that rebuilds from the blobs.
/// Turns red if E is admitted (the old tallest-wins rule, which let E
/// out-extend D), or a rebuild disagrees with the live engine. End to end:
/// yes.
#[tokio::test]
async fn both_extended_stays_error_whatever_extends_it() {
    let Resolved {
        f,
        n,
        c,
        d,
        app,
        state,
        dir,
    } = forked_server().await;
    let id = &f.id;
    let (status, body) = post_json(app.clone(), "/push", wire(&c, n + 1, id)).await;
    assert_eq!(status, StatusCode::CREATED, "C: {body:?}");
    let tip = tip_payload(app.clone(), id).await;

    let (status, body) = post_json(app.clone(), "/push", wire(&d, n + 1, id)).await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "D is a fork, not a tip: {body:?}"
    );
    let errored_tip = tip_payload(app.clone(), id).await;
    assert!(
        error_heads(&errored_tip).contains(&tip["commit_id"].as_str().expect("id").to_owned()),
        "C stays held as a tied head"
    );
    let list = heads(&app, id).await;
    assert_eq!(
        list.iter().filter(|h| h.0 == n as u64 + 1).count(),
        2,
        "C and D are both kept at the resolution point: {list:?}"
    );
    assert!(
        state.engine.is_errored(id).await.expect("verdict"),
        "two extended branches: Error"
    );

    // A restart rebuilds the verdict from the blobs alone (I1).
    drop((app, state));
    let (app, state) = reopen(dir.path()).await;
    assert_eq!(tip_payload(app.clone(), id).await, errored_tip);
    assert_eq!(heads(&app, id).await, list);
    assert!(
        state.engine.is_errored(id).await.expect("verdict"),
        "a rebuild agrees: Error"
    );

    let (tip, list) = extend_c(&app, &c, n, id, ERRORED).await;
    assert!(
        state.engine.is_errored(id).await.expect("verdict"),
        "a taller branch is no resolution: Error"
    );
    drop((app, state));
    let (app, state) = reopen(dir.path()).await;
    assert_eq!(tip_payload(app.clone(), id).await, tip);
    assert_eq!(heads(&app, id).await, list);
    assert!(
        state.engine.is_errored(id).await.expect("verdict"),
        "a rebuild agrees: Error"
    );
}

/// The same verdict when E (extending C) arrives before D. With C and E
/// held, only B's branch is extended: Active. D then extends A, so the
/// abandoned branch is extended and the fork re-opens: D is kept as a rival
/// and the principal is in Error, live and after a restart, exactly as when
/// D arrives before E. Turns red if D's late arrival is dropped, the
/// verdict depends on arrival order (the old rule kept Active at the taller
/// tip), or a rebuild disagrees. End to end: yes.
#[tokio::test]
async fn a_late_extension_of_the_abandoned_branch_reopens_the_fork() {
    let Resolved {
        f,
        n,
        c,
        d: _,
        app,
        state,
        dir,
    } = forked_server().await;
    let id = &f.id;
    let (status, body) = post_json(app.clone(), "/push", wire(&c, n + 1, id)).await;
    assert_eq!(status, StatusCode::CREATED, "C: {body:?}");
    let _ = extend_c(&app, &c, n, id, StatusCode::CREATED).await;
    assert!(
        !state.engine.is_errored(id).await.expect("verdict"),
        "only B's branch is extended: Active"
    );

    // D is signed after E: a commit older than the tip's is refused
    // outright (SPEC 15.9), so only a later D can arrive late.
    let pool = test_fixtures::Pool::load_default();
    let mut d = f.canonical.fork().await.expect("fork");
    create_key(
        &mut d,
        &Kp::of(&pool, "golden"),
        &Kp::of(&pool, "bob"),
        NOW + 9,
    )
    .await;
    let (status, body) = post_json(app.clone(), "/push", wire(&d, n + 1, id)).await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "D is kept, not a tip: {body:?}"
    );
    let tip = tip_payload(app.clone(), id).await;
    let list = heads(&app, id).await;
    assert!(
        list.iter().any(|h| !h.1 && h.0 == n as u64 + 1),
        "D is kept as a branch: {list:?}"
    );
    assert!(
        state.engine.is_errored(id).await.expect("verdict"),
        "both branches are extended: Error, though E's is taller"
    );

    drop((app, state));
    let (app, state) = reopen(dir.path()).await;
    assert_eq!(tip_payload(app.clone(), id).await, tip);
    assert_eq!(heads(&app, id).await, list);
    assert!(
        state.engine.is_errored(id).await.expect("verdict"),
        "a rebuild agrees: Error"
    );
}

/// Push E, a commit extending C, expecting `status`, and return the tip
/// and branch list after.
async fn extend_c(
    app: &axum::Router,
    c: &cyphr::Principal,
    n: usize,
    id: &cyphr::PrincipalGenesis,
    status: StatusCode,
) -> (serde_json::Value, Vec<(u64, bool, String)>) {
    let pool = test_fixtures::Pool::load_default();
    let mut e = c.fork().await.expect("fork");
    create_key(
        &mut e,
        &Kp::of(&pool, "golden"),
        &Kp::of(&pool, "alice"),
        NOW + 7,
    )
    .await;
    let (got, body) = post_json(app.clone(), "/push", wire(&e, n + 2, id)).await;
    assert_eq!(got, status, "E extends C: {body:?}");
    (tip_payload(app.clone(), id).await, heads(app, id).await)
}
