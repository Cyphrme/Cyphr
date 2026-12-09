//! What the read routes and a witness serve while a principal is in error.

use axum::http::StatusCode;
use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::StateDigest;
use cyphr_server::build_router;
use test_fixtures::PushWire as _;
use test_fixtures::kit::Kp;

use crate::common;
use crate::common::{attestor_server, envelope_payload, get_json, keyless_server, post_json};
use crate::support::{
    NOW, Theft, both_extended, commit_id_at, create_key, enc, error_heads, errored, genesis, push,
    reopen, theft, theft_server, tip_payload, wire,
};

// ========================================================================
// ERRSERVE: the read surface says what the engine decided (SPEC 15.5-15.8,
// 13.6): in Error `/tip` reports the fork and its tied heads, never one
// tip; `/patch` serves the common chain, then each branch; a signed
// statement claims only what the server has held since.
// ========================================================================
/// The tied heads of `t`, C and D, as `(commit_id, sequence)`, sorted.
fn tied_heads(t: &Theft) -> Vec<(serde_json::Value, u64)> {
    let at = t.n + 1;
    let mut heads = vec![
        (commit_id_at(&t.c, at), at as u64),
        (commit_id_at(&t.d, at), at as u64),
    ];
    heads.sort_by_key(|h| h.0.to_string());
    heads
}

/// `GET /tip` as the served envelope body, minus the response's own clock.
async fn tip_body(app: &axum::Router, id: &cyphr::PrincipalGenesis) -> serde_json::Value {
    let (status, mut body) = get_json(app.clone(), &format!("/tip?pg={}", enc(id))).await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    body["payload"]
        .as_object_mut()
        .expect("payload object")
        .remove("now");
    body
}

async fn patch_body(app: &axum::Router, id: &cyphr::PrincipalGenesis) -> serde_json::Value {
    let (status, body) = get_json(app.clone(), &format!("/patch?pg={}", enc(id))).await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    body
}

/// Backs SPEC 15.5 (Error: no single tip) and 15.7.1 (both branches held)
/// on `GET /tip`: with C and D tied, the answer states Error, the fork
/// point (the position and the `pre` the branches share) and each tied
/// head with its position, and carries no single tip (`commit_id`, `pr`,
/// `commit_count`); a resolution restores the Active shape, which has no
/// `state`. Turns red if Error answers with one tip, omits a tied head or
/// the fork point, or the Active shape changes. End to end over `/push`
/// and `/tip`.
#[tokio::test]
async fn tip_in_error_reports_the_fork_and_the_tied_heads() {
    let t = theft(false).await;
    let (app, state, _dir) = both_extended(&t, false).await;
    let shared_tip = state
        .engine
        .assess(&t.id)
        .await
        .expect("assess")
        .fork_point
        .expect("Error has a fork point");
    let body = tip_body(&app, &t.id).await;
    let payload = &body["payload"];
    assert_eq!(payload["state"], "error", "{body:?}");
    for single in ["commit_id", "pr", "sr", "ar", "cr", "commit_count"] {
        assert!(
            payload.get(single).is_none(),
            "Error names no single tip, found `{single}`: {body:?}"
        );
    }
    assert_eq!(payload["fork_point"]["height"], t.n as u64, "{body:?}");
    assert_eq!(
        payload["fork_point"]["pre"],
        serde_json::json!(shared_tip.pre),
        "{body:?}"
    );
    let got: Vec<_> = payload["heads"]
        .as_array()
        .expect("heads")
        .iter()
        .map(|h| (h["commit_id"].clone(), h["sequence"].as_u64().expect("seq")))
        .collect();
    assert_eq!(got, tied_heads(&t), "{body:?}");
}

/// Backs the Active shape staying as it was: a resolved fork answers `/tip`
/// with a single tip and no `state`. Turns red if the Active answer gains
/// the Error vocabulary or loses a field. End to end.
#[tokio::test]
async fn tip_after_resolution_keeps_the_active_shape() {
    let t = theft(true).await;
    let (app, _state, _dir) = theft_server(&t).await;
    assert_eq!(push(&app, &t.b, t.n, &t.id).await, StatusCode::CONFLICT);
    assert_eq!(push(&app, &t.d, t.n + 1, &t.id).await, StatusCode::CREATED);
    let body = tip_body(&app, &t.id).await;
    let payload = body["payload"].as_object().expect("payload");
    assert!(!payload.contains_key("state"), "{body:?}");
    assert!(!payload.contains_key("heads"), "{body:?}");
    for field in [
        "principal_id",
        "pr",
        "sr",
        "ar",
        "cr",
        "commit_id",
        "commit_count",
        "last_updated",
    ] {
        assert!(payload.contains_key(field), "missing {field}: {body:?}");
    }
}

/// Backs the patch rule for Error: `/patch` serves the chain up to the
/// fork point (positions below the fork), then each tied branch from the
/// fork to its head, as `fork_point` and `branches`; every branch commit is
/// a bundle a client replays from the common chain. Turns red if a branch
/// is dropped, a branch repeats the common chain, or the common chain
/// reaches into either branch. End to end.
#[tokio::test]
async fn patch_in_error_serves_the_common_chain_then_each_branch() {
    let t = theft(false).await;
    let (app, _state, _dir) = both_extended(&t, false).await;
    let body = patch_body(&app, &t.id).await;
    let payload = &body["payload"];
    let seqs: Vec<u64> = payload["entries"]
        .as_array()
        .expect("entries")
        .iter()
        .map(|e| e["sequence"].as_u64().expect("sequence"))
        .collect();
    assert_eq!(
        seqs,
        (0..t.n as u64).collect::<Vec<_>>(),
        "the common chain ends below the fork: {body:?}"
    );
    assert_eq!(payload["fork_point"]["height"], t.n as u64, "{body:?}");
    let branches = payload["branches"].as_array().expect("branches");
    let mut served: Vec<(serde_json::Value, Vec<u64>)> = branches
        .iter()
        .map(|b| {
            (
                b["head"].clone(),
                b["entries"]
                    .as_array()
                    .expect("branch entries")
                    .iter()
                    .map(|e| e["sequence"].as_u64().expect("sequence"))
                    .collect(),
            )
        })
        .collect();
    served.sort_by_key(|b| b.0.to_string());
    let want: Vec<_> = tied_heads(&t)
        .into_iter()
        .map(|(id, _)| (id, vec![t.n as u64, t.n as u64 + 1]))
        .collect();
    assert_eq!(served, want, "{body:?}");
    assert_eq!(
        branches.iter().filter(|b| b["canonical"] == true).count(),
        1,
        "exactly one branch is the indexed chain: {body:?}"
    );
    // Each branch's last entry is its head, with the bundle served whole.
    for b in branches {
        let last = b["entries"]
            .as_array()
            .and_then(|e| e.last())
            .expect("entry");
        assert_eq!(last["commit_id"], b["head"], "{body:?}");
        assert!(last["txs"].is_array(), "a bundle, not a bare id: {body:?}");
    }
    // The Active shape has neither member.
    let (app2, _s2, _d2) = theft_server(&t).await;
    let active = patch_body(&app2, &t.id).await;
    assert!(active["payload"].get("branches").is_none(), "{active:?}");
    assert!(active["payload"].get("fork_point").is_none(), "{active:?}");
}

/// Backs I1 for the new answers: a restarted server rebuilt from the
/// blobs gives the same `/tip` and `/patch` bytes in Error as the live
/// one. Turns red if either answer depends on state a rebuild loses.
/// End to end.
#[tokio::test]
async fn error_reads_are_identical_after_a_rebuild() {
    let t = theft(true).await;
    let (app, state, dir) = both_extended(&t, true).await;
    let (tip, patch) = (tip_body(&app, &t.id).await, patch_body(&app, &t.id).await);
    assert_eq!(tip["payload"]["state"], "error", "{tip:?}");
    drop((app, state));
    let (app, _state) = reopen(dir.path()).await;
    assert_eq!(tip_body(&app, &t.id).await, tip, "/tip");
    assert_eq!(patch_body(&app, &t.id).await, patch, "/patch");
}

/// Backs SPEC 13.6 (a witness records what it has seen, since when): an
/// attestor in Error signs a `held` statement that names the fork point
/// and each tied head with `held_since`, and no canonical claim (`roots`,
/// `commit_id`, `commit_count`); `held_since` is when this server first
/// stored the head and survives a rebuild. Turns red if the statement is
/// a tip report, claims a canonical tip or roots, or `held_since` differs
/// after a rebuild. End to end through a keyed, bootstrapped server.
#[tokio::test]
async fn signed_statement_in_error_claims_only_held_since() {
    let t = theft(false).await;
    let (state, identity, dir) = common::attestor_server().await;
    let app = build_router(state);
    for i in 0..t.n {
        assert_eq!(push(&app, &t.shared, i, &t.id).await, StatusCode::CREATED);
    }
    assert_eq!(push(&app, &t.a, t.n, &t.id).await, StatusCode::CREATED);
    assert_eq!(push(&app, &t.b, t.n, &t.id).await, StatusCode::CONFLICT);
    assert_eq!(push(&app, &t.d, t.n + 1, &t.id).await, StatusCode::CREATED);
    assert_eq!(push(&app, &t.c, t.n + 1, &t.id).await, StatusCode::CONFLICT);

    let (status, body) = get_json(app.clone(), &format!("/tip?pg={}", enc(&t.id))).await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    assert_eq!(body["statement"]["kind"], "signed", "{body:?}");
    let pay = &body["statement"]["coz"]["pay"];
    assert_eq!(pay["typ"], "cyphr-server/receipt/held", "{body:?}");
    let sig = Base64UrlUnpadded::decode_vec(body["statement"]["coz"]["sig"].as_str().expect("sig"))
        .expect("sig b64");
    assert_eq!(
        identity.verify(&serde_json::to_vec(pay).expect("pay"), &sig),
        Some(true),
        "signed by the server key"
    );
    for canonical in ["roots", "commit_id", "commit_count", "sequence"] {
        assert!(
            pay.get(canonical).is_none(),
            "`{canonical}` is canonical: {body:?}"
        );
    }
    assert_eq!(pay["fork_point"], body["payload"]["fork_point"], "{body:?}");
    let heads = pay["heads"].as_array().expect("heads");
    assert_eq!(heads.len(), 2, "{body:?}");
    for (signed, plain) in heads
        .iter()
        .zip(body["payload"]["heads"].as_array().unwrap())
    {
        assert_eq!(signed["commit_id"], plain["commit_id"]);
        assert_eq!(signed["sequence"], plain["sequence"]);
        assert!(signed["held_since"].is_i64(), "{signed:?}");
        assert_eq!(signed["held_since"], plain["held_since"]);
    }
    let since: Vec<_> = heads.iter().map(|h| h["held_since"].clone()).collect();

    drop(app);
    let (app, _state) = reopen(&dir.path().join("data")).await;
    let (_, again) = get_json(app, &format!("/tip?pg={}", enc(&t.id))).await;
    let again_since: Vec<_> = again["payload"]["heads"]
        .as_array()
        .expect("heads")
        .iter()
        .map(|h| h["held_since"].clone())
        .collect();
    assert_eq!(again_since, since, "held_since survives a rebuild");
}

/// Backs SPEC 15.8 (the abandoned branch stays served as proof of error)
/// for a witness: an authority in Error serves a signed `held` /patch, and
/// a witness configured with the authority's identity syncs the common
/// chain and every branch, ends in Error with both tied heads, and a second
/// poll of the still-Error authority is up to date, not a rejection. Turns
/// red if sync refuses the Error patch, skips the other branch, or reads
/// the held statement as a tip report. End to end: two servers over TCP.
#[tokio::test]
async fn witness_syncs_an_authority_in_error_and_holds_both_heads() {
    use cyphr_server::config::{ServerConfig, ServerMode};

    let t = theft(false).await;
    let (astate, identity, adir) = common::attestor_server().await;
    let app = cyphr_server::build_app_router(astate.clone()).expect("authority router");
    let mut instance = common::multi::Instance {
        name: "authority".to_string(),
        state: astate.clone(),
        identity: Some(identity.clone()),
        dir: adir,
        router: app.clone(),
        listener_addr: None,
        tcp_handle: None,
    };
    instance.bind_tcp().await.expect("bind");
    let url = instance.url().expect("url");
    for i in 0..t.n {
        assert_eq!(push(&app, &t.shared, i, &t.id).await, StatusCode::CREATED);
    }
    assert_eq!(push(&app, &t.a, t.n, &t.id).await, StatusCode::CREATED);
    assert_eq!(push(&app, &t.b, t.n, &t.id).await, StatusCode::CONFLICT);
    assert_eq!(push(&app, &t.d, t.n + 1, &t.id).await, StatusCode::CREATED);
    assert_eq!(push(&app, &t.c, t.n + 1, &t.id).await, StatusCode::CONFLICT);
    assert!(errored(&astate, &t.id).await, "the authority is in Error");

    let wdir = tempfile::tempdir().expect("witness dir");
    let witness = std::sync::Arc::new(
        common::app_state(ServerConfig {
            mode: ServerMode::Witness,
            data_dir: wdir.path().join("data"),
            gossip: common::plain_gossip(url),
            ..Default::default()
        })
        .expect("witness"),
    );
    cyphr_server::gossip::fetch_from_peers(&witness, &t.id).await;
    assert!(
        errored(&witness, &t.id).await,
        "the fork reached the witness"
    );
    let mut mine = witness.engine.assess(&t.id).await.expect("assess").heads;
    let mut theirs = astate.engine.assess(&t.id).await.expect("assess").heads;
    mine.sort();
    theirs.sort();
    assert_eq!(mine, theirs, "both tied heads are held");
    assert_eq!(mine.len(), 2);

    cyphr_server::gossip::fetch_from_peers(&witness, &t.id).await;
}

/// Backs a witness that already moved past the fork: it holds a commit E
/// extending one branch (so it is Active, ahead: only A is extended), and
/// polls an authority in Error with heads C and D. Holding each attested
/// head, not merely having it as a current head, is what sync requires:
/// the poll is not a failure and the witness gains the branch it lacked.
/// That branch is extended (by C), so the witness reads the fork as the
/// authority does, Error: witnesses holding the same commits do not split.
/// Turns red if sync demands the attested heads be the witness's current
/// heads (EntryCommitmentMismatch), the seq guard drops the branch the
/// witness lacks, or the witness stays Active on the taller E. End to end
/// over TCP.
#[tokio::test]
async fn witness_ahead_of_an_error_authority_reads_the_same_error() {
    use cyphr_server::config::{ServerConfig, ServerMode};

    let t = theft(false).await;
    let (astate, identity, adir) = common::attestor_server().await;
    let app = cyphr_server::build_app_router(astate.clone()).expect("authority router");
    let mut instance = common::multi::Instance {
        name: "authority".to_string(),
        state: astate.clone(),
        identity: Some(identity.clone()),
        dir: adir,
        router: app.clone(),
        listener_addr: None,
        tcp_handle: None,
    };
    instance.bind_tcp().await.expect("bind");
    let url = instance.url().expect("url");
    for i in 0..t.n {
        assert_eq!(push(&app, &t.shared, i, &t.id).await, StatusCode::CREATED);
    }
    assert_eq!(push(&app, &t.a, t.n, &t.id).await, StatusCode::CREATED);
    assert_eq!(push(&app, &t.b, t.n, &t.id).await, StatusCode::CONFLICT);
    assert_eq!(push(&app, &t.d, t.n + 1, &t.id).await, StatusCode::CREATED);
    assert_eq!(push(&app, &t.c, t.n + 1, &t.id).await, StatusCode::CONFLICT);
    assert!(errored(&astate, &t.id).await, "the authority is in Error");

    // The witness holds the owner's line and a resolving commit E over D.
    let pool = test_fixtures::Pool::load_default();
    let mut e = t.d.fork().await.expect("fork");
    create_key(
        &mut e,
        &Kp::of(&pool, "golden"),
        &Kp::of(&pool, "alice"),
        NOW + 7,
    )
    .await;
    let wdir = tempfile::tempdir().expect("witness dir");
    let wstate = std::sync::Arc::new(
        common::app_state(ServerConfig {
            mode: ServerMode::Witness,
            data_dir: wdir.path().join("data"),
            gossip: common::plain_gossip(url),
            ..Default::default()
        })
        .expect("witness"),
    );
    let hold = |p: &cyphr::Principal, i: usize| {
        let bundle = cyphr_storage::export_commits(p).expect("export")[i].bundle();
        let (state, id) = (wstate.clone(), t.id.clone());
        async move { state.engine.push_wire(&id, None, &bundle).await }
    };
    for i in 0..t.n {
        hold(&t.shared, i).await.expect("shared");
    }
    hold(&t.a, t.n).await.expect("A");
    hold(&t.d, t.n + 1).await.expect("D");
    hold(&e, t.n + 2).await.expect("E");
    assert!(!errored(&wstate, &t.id).await, "the witness is Active on E");

    cyphr_server::gossip::fetch_from_peers(&wstate, &t.id).await;
    let c_id = commit_id_at(&t.c, t.n + 1).as_str().expect("id").to_owned();
    assert!(
        wstate
            .engine
            .holds_commit(&t.id, &c_id)
            .await
            .expect("holds"),
        "the witness gained the branch it lacked"
    );
    assert!(
        errored(&wstate, &t.id).await,
        "both branches held and extended: Error, as at the authority"
    );
}

/// Backs a witness holding a line only to the depth cap (`BRANCH_DEPTH`):
/// the authority's canonical line is the thief's B, C and F, the owner's A
/// and D retained, so its heads are F and D. The witness holds the owner's
/// A, D and E as its chain, so it retains B and C and refuses F as past the
/// depth cap. F is a head the witness could not keep, not one the authority
/// withheld, so the poll is not a failure; the witness reads the same
/// Error. Turns red if sync demands every attested head be held
/// (EntryCommitmentMismatch). End to end over TCP.
#[tokio::test]
async fn witness_accepts_a_head_its_depth_cap_refused() {
    use cyphr_server::config::{ServerConfig, ServerMode};

    let t = theft(false).await;
    let pool = test_fixtures::Pool::load_default();
    let (g, eve) = (Kp::of(&pool, "golden"), Kp::of(&pool, "eve_ed25519"));
    let mut f = t.c.fork().await.expect("fork");
    create_key(&mut f, &eve, &Kp::of(&pool, "alice"), NOW + 8).await;
    let mut e = t.d.fork().await.expect("fork");
    create_key(&mut e, &g, &Kp::of(&pool, "alice"), NOW + 7).await;

    let (astate, identity, adir) = common::attestor_server().await;
    let app = cyphr_server::build_app_router(astate.clone()).expect("authority router");
    let mut instance = common::multi::Instance {
        name: "authority".to_string(),
        state: astate.clone(),
        identity: Some(identity.clone()),
        dir: adir,
        router: app.clone(),
        listener_addr: None,
        tcp_handle: None,
    };
    instance.bind_tcp().await.expect("bind");
    let url = instance.url().expect("url");
    for i in 0..t.n {
        assert_eq!(push(&app, &t.shared, i, &t.id).await, StatusCode::CREATED);
    }
    for (p, i) in [(&t.b, t.n), (&t.c, t.n + 1), (&f, t.n + 2)] {
        assert_eq!(push(&app, p, i, &t.id).await, StatusCode::CREATED);
    }
    assert!(push(&app, &t.a, t.n, &t.id).await.is_client_error());
    assert!(push(&app, &t.d, t.n + 1, &t.id).await.is_client_error());
    assert!(errored(&astate, &t.id).await, "the authority is in Error");

    let wdir = tempfile::tempdir().expect("witness dir");
    let wstate = std::sync::Arc::new(
        common::app_state(ServerConfig {
            mode: ServerMode::Witness,
            data_dir: wdir.path().join("data"),
            gossip: common::plain_gossip(url),
            ..Default::default()
        })
        .expect("witness"),
    );
    let hold = |p: &cyphr::Principal, i: usize| {
        let bundle = cyphr_storage::export_commits(p).expect("export")[i].bundle();
        let (state, id) = (wstate.clone(), t.id.clone());
        async move { state.engine.push_wire(&id, None, &bundle).await }
    };
    for i in 0..t.n {
        hold(&t.shared, i).await.expect("shared");
    }
    hold(&t.a, t.n).await.expect("A");
    hold(&t.d, t.n + 1).await.expect("D");
    hold(&e, t.n + 2).await.expect("E");

    cyphr_server::gossip::fetch_from_peers(&wstate, &t.id).await;
    let f_id = commit_id_at(&f, t.n + 2).as_str().expect("id").to_owned();
    assert!(
        !wstate
            .engine
            .holds_commit(&t.id, &f_id)
            .await
            .expect("holds"),
        "F is past the witness's depth cap"
    );
    assert!(errored(&wstate, &t.id).await, "the same Error");
}

/// Backs SPEC 15.8 and 6.1 ("create rejects duplicates", judged at the
/// commit's own `pre`): two siblings at one position that both `key/create`
/// the same key are one fork, not a duplicate. The second sibling is
/// refused as a tip with the retained-rival answer (409 `commit_mismatch`,
/// never the tip-state DuplicateKey 422), retained beside the first, and
/// the principal reads Error with both as tied heads; pushing it again
/// answers the same. Turns red if the
/// answer names the canonical tip's state (where the key already exists)
/// instead of what happened to the push, or if the rival is kept nowhere.
/// End to end over `/push` and `/tip`: yes.
#[tokio::test]
async fn fork_siblings_creating_the_same_key_are_held_as_a_fork() {
    let pool = test_fixtures::Pool::load_default();
    let g = Kp::of(&pool, "golden");
    let (shared, id) = genesis(&[&g], NOW + 2).await;
    let new = Kp::of(&pool, "key_a");

    // Same key, different `now`: distinct commits at one position.
    let mut first = shared.fork().await.expect("fork");
    create_key(&mut first, &g, &new, NOW + 3).await;
    let mut second = shared.fork().await.expect("fork");
    create_key(&mut second, &g, &new, NOW + 4).await;

    let (state, _dir) = keyless_server();
    let app = build_router(state);
    let (status, body) = post_json(app.clone(), "/push", wire(&shared, 0, &id)).await;
    assert_eq!(status, StatusCode::CREATED, "genesis: {body:?}");
    let (status, body) = post_json(app.clone(), "/push", wire(&first, 1, &id)).await;
    assert_eq!(status, StatusCode::CREATED, "first sibling: {body:?}");

    let (status, body) = post_json(app.clone(), "/push", wire(&second, 1, &id)).await;
    assert_eq!(status, StatusCode::CONFLICT, "retained rival: {body:?}");
    assert_eq!(
        envelope_payload(&body)["kind"],
        "commit_mismatch",
        "retained rival: {body:?}"
    );

    // The same push again answers the same: the rival is held, so the
    // answer is the fork's, not the tip-state error.
    let (status, body) = post_json(app.clone(), "/push", wire(&second, 1, &id)).await;
    assert_eq!(status, StatusCode::CONFLICT, "re-push: {body:?}");
    assert_eq!(
        envelope_payload(&body)["kind"],
        "commit_mismatch",
        "re-push: {body:?}"
    );

    let heads = error_heads(&tip_payload(app.clone(), &id).await);
    assert_eq!(heads.len(), 2, "both siblings are held: {heads:?}");
}

/// Backs `/patch` attestation (SPEC 15.7): a caught-up peer, one whose
/// resync anchor is the tip, gets an empty range signed whatever digest the
/// anchor is spelled in. The anchor resolves in the engine to chain position
/// `seq + 1`, which the route compares with the attested tip's commit count;
/// a string comparison with the tip's own PR or commit id fails the SHA-384
/// spelling, which names the same state with different text. Turns red if
/// the empty range is served unsigned for the SHA-384 PR spelling or for the
/// commit id. End to end: yes (three hash algorithms, a keyed server).
#[tokio::test]
async fn caught_up_patch_is_signed_whatever_the_anchor_spelling() {
    let pool = test_fixtures::Pool::load_default();
    let g = Kp::of(&pool, "golden");
    let (mut p, id) = genesis(
        &[
            &g,
            &Kp::of(&pool, "diana_es384"),
            &Kp::of(&pool, "eve_ed25519"),
        ],
        NOW + 2,
    )
    .await;
    create_key(&mut p, &g, &Kp::of(&pool, "key_a"), NOW + 3).await;
    let (state, _identity, _dir) = attestor_server().await;
    let app = build_router(state);
    let n = cyphr_storage::export_commits(&p).expect("export").len();
    for i in 0..n {
        let (status, body) = post_json(app.clone(), "/push", wire(&p, i, &id)).await;
        assert_eq!(status, StatusCode::CREATED, "commit {i}: {body:?}");
    }
    let (status, tip_body) = get_json(app.clone(), &format!("/tip?pg={}", enc(&id))).await;
    assert_eq!(status, StatusCode::OK, "{tip_body:?}");
    let tip = tip_body["payload"].clone();
    let mh = p.pr().as_multihash();
    let pr_384 = mh
        .algorithms()
        .map(|alg| mh.tagged(alg).expect("variant").to_string())
        .find(|t| t.starts_with("SHA-384:"))
        .expect("the PR has a SHA-384 variant");
    assert_ne!(
        Some(pr_384.as_str()),
        tip["pr"].as_str(),
        "premise: the SHA-384 spelling is not the tip's own PR text"
    );
    let commit_id = tip["commit_id"].as_str().expect("commit_id").to_owned();

    for anchor in [pr_384, commit_id] {
        let (status, body) = get_json(
            app.clone(),
            &format!("/patch?pg={}&from={}", enc(&id), enc(&anchor)),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{anchor}: {body:?}");
        assert_eq!(
            body["payload"]["entries"],
            serde_json::json!([]),
            "{anchor}: caught up, nothing to serve"
        );
        assert_eq!(
            body["statement"]["kind"], "signed",
            "{anchor}: an empty range at the tip is attested: {body:?}"
        );
    }
}
