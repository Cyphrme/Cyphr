//! The fork verdict table, and what a revoke or a refused action does to it.

use axum::http::StatusCode;
use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr_server::build_router;
use test_fixtures::kit::Kp;

use crate::common;
use crate::common::{keyless_server, post_json};
use crate::support::{
    ERRORED, NOW, both_extended, commit_id_at, create_key, errored, genesis, golden_signs, push,
    reopen, revoke_eve, theft, theft_server, tip_payload, verdict, wire,
};

// ========================================================================
// The fork rule (SPEC 15.8; nrd: "the commit resolves the fork. If that
// fails or it's done maliciously, then you have to fall back on
// recovery"; the spec author on #203: "An invalid fork is resolved when
// the principal unambiguously selects one branch"). The verdict is a pure
// function of the held commits: walk from genesis, and at each fork
// follow the child that is extended; if none or both are, it is Error.
// The thief (holding `eve`) signs A, D, F and G; the owner (`golden`)
// signs B, C and E.
// ========================================================================
/// The commits of the fork-rule table, over one shared prefix of `n`.
struct Table {
    id: cyphr::PrincipalGenesis,
    n: usize,
    shared: cyphr::Principal,
    /// The thief's line: A at n, D, F, G above it.
    thief: cyphr::Principal,
    /// The owner's line: B at n, C, E above it.
    owner: cyphr::Principal,
}

async fn table() -> Table {
    let pool = test_fixtures::Pool::load_default();
    let (g, e) = (Kp::of(&pool, "golden"), Kp::of(&pool, "eve_ed25519"));
    let (shared, id) = genesis(&[&g, &Kp::of(&pool, "diana_es384"), &e], NOW + 2).await;
    let n = cyphr_storage::export_commits(&shared)
        .expect("export")
        .len();
    // The thief adds `alice` in D and signs F and G with it: each key
    // retains at most two rivals here (`BRANCH_PER_KEY`), so one stolen key
    // alone cannot hold a line of four. The owner's C adds `alice` too,
    // which the engine needs before it retains a commit `alice` signs: it
    // authenticates a rival's signer against the canonical chain's keys.
    let mut thief = shared.fork().await.expect("fork");
    let alice = Kp::of(&pool, "alice");
    create_key(&mut thief, &e, &Kp::of(&pool, "key_a"), NOW + 3).await;
    create_key(&mut thief, &e, &alice, NOW + 5).await;
    create_key(&mut thief, &alice, &Kp::of(&pool, "bob"), NOW + 7).await;
    create_key(&mut thief, &alice, &Kp::of(&pool, "carol"), NOW + 8).await;
    let mut owner = shared.fork().await.expect("fork");
    for (new, now) in [("key_b", 4), ("alice", 6), ("bob", 7)] {
        create_key(&mut owner, &g, &Kp::of(&pool, new), NOW + now).await;
    }
    Table {
        id,
        n,
        shared,
        thief,
        owner,
    }
}

/// Backs the fork table end to end, each row's verdict checked live and
/// again after a restart that rebuilds from the blobs:
///
/// | Held                  | Result                      |
/// | A, B at n             | Error                       |
/// | + C on B              | Active on B                 |
/// | + D on A              | Error (both extended)       |
/// | + E on C              | Error (a taller B, no exit) |
/// | + F on D, G on F      | Error (the thief's too)     |
///
/// Turns red if any row's verdict or `/tip` differs, a restart changes
/// them, or a taller branch ever settles a both-extended fork (the old
/// tallest-wins rule made rows 4 and 6 Active). The heads of an Error are
/// not pinned here.
#[tokio::test]
async fn fork_table_two_extended_branches_stay_error_whatever_their_heights() {
    let t = table().await;
    let (state, dir) = keyless_server();
    let mut app = build_router(state.clone());
    let mut state = state;
    for i in 0..t.n {
        assert_eq!(push(&app, &t.shared, i, &t.id).await, StatusCode::CREATED);
    }
    let (n, at) = (t.n, |p: &cyphr::Principal, i| commit_id_at(p, i));
    let a = || at(&t.thief, n);
    // (who pushes, the position, admitted?, Error?, `/tip` while Active)
    let rows: [(&cyphr::Principal, usize, bool, bool, serde_json::Value); 7] = [
        (&t.thief, n, true, false, a()),
        // Row 1: A and B at n.
        (&t.owner, n, false, true, a()),
        // Row 2: C on B.
        (&t.owner, n + 1, true, false, at(&t.owner, n + 1)),
        // Row 3: D on A.
        (&t.thief, n + 1, false, true, at(&t.owner, n + 1)),
        // Row 4: E on C: B's branch is taller, and still no exit.
        (&t.owner, n + 2, false, true, at(&t.owner, n + 2)),
        // The thief catches up (F on D, the third commit of a retained
        // line, past the depth cap: not kept) and out-extends (G on F).
        (&t.thief, n + 2, false, true, at(&t.owner, n + 2)),
        (&t.thief, n + 3, false, true, at(&t.thief, n + 3)),
    ];
    for (row, (p, i, admitted, error, tip)) in rows.into_iter().enumerate() {
        let status = push(&app, p, i, &t.id).await;
        assert_eq!(
            status == StatusCode::CREATED,
            admitted,
            "row {row}: {status}"
        );
        let check = |v: (bool, serde_json::Value, Vec<String>), when: &str| {
            assert_eq!(v.0, error, "row {row}: {when}");
            if !error {
                assert_eq!(v.1, tip, "row {row}: {when}");
                assert_eq!(v.2, vec![tip.as_str().expect("id").to_owned()]);
            } else {
                assert_eq!(v.1, serde_json::Value::Null, "row {row}: no one tip");
            }
        };
        check(verdict(&app, &state, &t.id).await, "live");
        if row == 5 {
            let f = commit_id_at(&t.thief, n + 2);
            assert!(
                !state
                    .engine
                    .holds_commit(&t.id, f.as_str().expect("id"))
                    .await
                    .expect("holds"),
                "F is the third commit of a retained line, past the depth cap"
            );
        }
        // The principal is in Error from row 3: whether the commit extends
        // a held line (E, F) or one that is not held (G on F), and whether
        // or not it is kept, the refusal is the Error answer (423).
        if row >= 4 {
            assert_eq!(status, ERRORED, "row {row}: refused, Error stands");
        }
        drop((app, state));
        let (reopened, rebuilt) = reopen(dir.path()).await;
        (app, state) = (reopened, rebuilt);
        check(verdict(&app, &state, &t.id).await, "after a restart");
    }
}

/// Backs fix 6 (SPEC 14.12: "interpret transaction based on current `now`
/// and not `rvk`"): `eve` is revoked by a revoke dated NOW+5 carrying
/// `rvk` 1. A commit `eve` signed at NOW+4 is still admitted, and one it
/// signed at NOW+5 is refused, so an `rvk` of 1 refuses no history and the
/// revoke's own `now` decides. Turns red if `rvk` decides, or a commit
/// dated at the revoke's `now` is admitted.
#[tokio::test]
async fn a_revoke_takes_effect_from_its_own_now() {
    let t = theft(true).await;
    let (app, state, _dir) = theft_server(&t).await;
    let pool = test_fixtures::Pool::load_default();
    let eve = Kp::of(&pool, "eve_ed25519");
    let mut before = t.a.fork().await.expect("fork");
    create_key(&mut before, &eve, &Kp::of(&pool, "bob"), NOW + 4).await;
    let mut at = before.fork().await.expect("fork");
    create_key(&mut at, &eve, &Kp::of(&pool, "carol"), NOW + 5).await;
    revoke_eve(&state, NOW + 5).await;
    assert_eq!(
        push(&app, &before, t.n + 1, &t.id).await,
        StatusCode::CREATED,
        "dated before the revoke's now"
    );
    let (status, body) = post_json(app.clone(), "/push", wire(&at, t.n + 2, &t.id)).await;
    assert!(
        status.is_client_error(),
        "dated at the revoke's now: {body:?}"
    );
    assert_eq!(
        tip_payload(app, &t.id).await["commit_id"],
        commit_id_at(&before, t.n + 1)
    );
}

/// Backs what lands after a fork is resolved forward: with C (the thief's)
/// and D both extended, the Error gate refuses everything (SPEC 15.5: "no
/// new transactions or actions are processed until resolved"), so the
/// owner's action-only bundle is refused (423). A naked revoke of `eve`
/// received at NOW+5, after C's `now`, re-judges no held commit (SPEC
/// 14.12), and the owner's own next commit over D leaves Error standing
/// whatever its height, so the bundle is still refused. Where only one
/// branch is extended (A and B held, then D over A) the fork is resolved
/// (SPEC 15.8 item 1): Active, and the same bundle lands without moving
/// the tip. Turns red if a revoke or an out-extending commit resolves a
/// both-extended fork (the old tallest-wins rule), or the bundle stays
/// refused after a real resolution.
#[tokio::test]
async fn a_refused_action_lands_only_after_a_real_resolution() {
    let t = theft(false).await;
    let (app, state, _dir) = both_extended(&t, false).await;
    let pool = test_fixtures::Pool::load_default();
    let (pay, sig, _) = golden_signs(
        &pool,
        serde_json::json!({"msg": "hi", "now": NOW + 8, "typ": "cyphr.me/comment/create"}),
    );
    let action = serde_json::to_vec(&serde_json::json!({
        "pay": serde_json::from_slice::<serde_json::Value>(&pay).expect("pay"),
        "sig": Base64UrlUnpadded::encode_string(&sig),
    }))
    .expect("coz");
    let body = common::push_blobs(&t.id, &[action]);
    let (status, refused) = post_json(app.clone(), "/push", body.clone()).await;
    assert_eq!(status, ERRORED, "refused in Error: {refused:?}");
    revoke_eve(&state, NOW + 5).await;
    assert!(errored(&state, &t.id).await, "a revoke resolves nothing");
    let mut e = t.d.fork().await.expect("fork");
    create_key(
        &mut e,
        &Kp::of(&pool, "golden"),
        &Kp::of(&pool, "alice"),
        NOW + 7,
    )
    .await;
    assert_eq!(push(&app, &e, t.n + 2, &t.id).await, ERRORED);
    assert!(errored(&state, &t.id).await, "E resolves nothing: Error");
    let (status, still) = post_json(app.clone(), "/push", body.clone()).await;
    assert_eq!(status, ERRORED, "still refused: {still:?}");

    let (app, state, _dir) = theft_server(&t).await;
    assert_eq!(push(&app, &t.b, t.n, &t.id).await, StatusCode::CONFLICT);
    let (status, _) = post_json(app.clone(), "/push", body.clone()).await;
    assert_eq!(status, ERRORED, "refused in an unextended fork");
    assert_eq!(push(&app, &t.d, t.n + 1, &t.id).await, StatusCode::CREATED);
    assert!(!errored(&state, &t.id).await, "one extended branch: Active");
    let tip = tip_payload(app.clone(), &t.id).await;
    let (status, landed) = post_json(app.clone(), "/push", body).await;
    assert!(status.is_success(), "the bundle lands: {status} {landed:?}");
    assert_eq!(
        tip_payload(app, &t.id).await,
        tip,
        "an action-only bundle moves no tip"
    );
}
