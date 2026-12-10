//! Quota and depth caps against forked and prefilled stores.

use axum::http::StatusCode;
use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr_server::build_router;
use test_fixtures::PushWire as _;
use test_fixtures::kit::Kp;

use crate::common;
use crate::common::{keyless_server, post_json};
use crate::support::{
    NOW, commit_id_at, create_key, errored, genesis, push, revoke_eve, theft, wire,
};

// ========================================================================
// A cap never refuses an offer that would change the standing or fork point,
// over the wire: a pair carries its parent, and a
// witness binds a head its caps refused to the bytes of the entry that
// names it.
// ========================================================================
/// A one-key principal with chain C_0..C_2 (all signed by `golden`), the
/// thief's J_3, J_4 over C_2, two junk rivals X, Y beside C_2 over C_1 (the
/// key's whole quota), and the owner's answer O_3, O_4 over C_2.
struct Prefilled {
    id: cyphr::PrincipalGenesis,
    chain: Vec<cyphr::Principal>,
    j: Vec<cyphr::Principal>,
    x: cyphr::Principal,
    y: cyphr::Principal,
    o: Vec<cyphr::Principal>,
}

async fn prefilled() -> Prefilled {
    let pool = test_fixtures::Pool::load_default();
    let g = Kp::of(&pool, "golden");
    let (c0, id) = genesis(&[&g], NOW + 2).await;
    let mut chain = vec![c0];
    for (i, name) in ["key_a", "key_b"].iter().enumerate() {
        let mut p = chain[i].fork().await.expect("fork");
        create_key(&mut p, &g, &Kp::of(&pool, name), NOW + 3 + i as i64).await;
        chain.push(p);
    }
    let extend = async |from: &cyphr::Principal, names: &[&str], now: i64| {
        let mut out = Vec::new();
        let mut cur = from.fork().await.expect("fork");
        for (i, name) in names.iter().enumerate() {
            create_key(&mut cur, &g, &Kp::of(&pool, name), now + i as i64).await;
            out.push(cur.fork().await.expect("fork"));
        }
        out
    };
    let j = extend(&chain[2], &["alice", "bob"], NOW + 10).await;
    let x = extend(&chain[1], &["carol"], NOW + 20).await.remove(0);
    let y = extend(&chain[1], &["diana_es384"], NOW + 21)
        .await
        .remove(0);
    let o = extend(&chain[2], &["carol", "eve_ed25519"], NOW + 30).await;
    Prefilled {
        id,
        chain,
        j,
        x,
        y,
        o,
    }
}

/// Backs the `parent` field of `POST /push`: a root the key's full quota
/// refuses answers `branch_limit`, and its extension pushed with the root
/// as `parent` lands the pair, which changes the standing to Error. Turns
/// red if the request cannot carry a parent (the extension alone is an
/// orphan and nothing lands), or the root alone is not refused with the
/// cap's answer. End to end.
#[tokio::test]
async fn push_with_a_parent_lands_a_pair_at_a_quota_full_server() {
    let f = prefilled().await;
    let (state, _dir) = keyless_server();
    let app = build_router(state.clone());
    for (i, p) in f.chain.iter().enumerate() {
        assert_eq!(push(&app, p, i, &f.id).await, StatusCode::CREATED, "C_{i}");
    }
    assert_eq!(
        push(&app, &f.j[0], 3, &f.id).await,
        StatusCode::CREATED,
        "J_3"
    );
    assert_eq!(
        push(&app, &f.j[1], 4, &f.id).await,
        StatusCode::CREATED,
        "J_4"
    );
    for (junk, name) in [(&f.x, "X"), (&f.y, "Y")] {
        let status = push(&app, junk, 2, &f.id).await;
        assert!(status.is_client_error(), "{name} is retained: {status}");
    }
    assert!(
        !errored(&state, &f.id).await,
        "premise: Active on the thief's tip"
    );

    // Without `parent` the root answers the cap.
    let (status, body) = post_json(app.clone(), "/push", wire(&f.o[0], 3, &f.id)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body:?}");
    assert_eq!(body["payload"]["kind"], "branch_limit", "{body:?}");

    // With `parent` the pair lands.
    let mut request: serde_json::Value =
        serde_json::from_str(&wire(&f.o[1], 4, &f.id)).expect("request json");
    let mut parent: serde_json::Value =
        serde_json::from_str(&wire(&f.o[0], 3, &f.id)).expect("parent json");
    parent
        .as_object_mut()
        .expect("object")
        .remove("principal_id");
    request["parent"] = parent;
    let (status, body) = post_json(app.clone(), "/push", request.to_string()).await;
    assert!(
        status == StatusCode::CONFLICT || status == StatusCode::CREATED,
        "the pair is answered as a retained fork: {status} {body:?}"
    );
    for (p, i) in [(&f.o[0], 3), (&f.o[1], 4)] {
        let id = commit_id_at(p, i);
        let held = state
            .engine
            .holds_commit(&f.id, id.as_str().expect("id"))
            .await
            .expect("holds");
        assert!(held, "commit {i} of the pair is held");
    }
    assert!(
        errored(&state, &f.id).await,
        "both branches are now extended: Error"
    );
}

/// A witness holding B, C as its own chain, an authority in Error holding
/// A, D, E as its canonical branch with B, C beside it, and the witness's
/// sync of that authority, the patch's branches rewritten by `mutate`.
/// The witness keeps A and D of the other branch and its caps refuse E.
#[derive(Clone, Copy, PartialEq)]
enum Cap {
    /// The authority's patch as it served it.
    Honest,
    /// E is swapped for F, a genuine commit the witness answers `Errored`.
    Forge,
    /// Only E is sent: the declared head is E's own commit, but the witness
    /// is given nothing of the line below it (condition 2 of the head binding).
    OnlyLast,
    /// E is signed by a key the witness holds revoked, so its answer is
    /// neither `BranchLimit` nor `Errored` (condition 3 of the head binding).
    DeadSigner,
    /// A hostile authority signs a held report naming F as its head, and
    /// its patch ends the branch with F's own bytes and declares F as the
    /// head: condition 1 holds for a commit that does not extend the line.
    Hostile,
}

async fn sync_over_cap(mode: Cap) -> Result<(), cyphr_server::gossip::FetchFault> {
    use cyphr_server::config::{ServerConfig, ServerMode};

    let t = theft(false).await;
    let pool = test_fixtures::Pool::load_default();
    let mut e = t.d.fork().await.expect("fork");
    let e_signer = if mode == Cap::DeadSigner {
        "eve_ed25519"
    } else {
        "golden"
    };
    create_key(
        &mut e,
        &Kp::of(&pool, e_signer),
        &Kp::of(&pool, "alice"),
        NOW + 7,
    )
    .await;

    let (astate, identity, adir) = common::attestor_server().await;
    let key_dir = adir.path().to_path_buf();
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
    for (p, at) in [(&t.a, t.n), (&t.d, t.n + 1), (&e, t.n + 2)] {
        assert_eq!(push(&app, p, at, &t.id).await, StatusCode::CREATED);
    }
    assert_eq!(push(&app, &t.b, t.n, &t.id).await, StatusCode::CONFLICT);
    assert!(push(&app, &t.c, t.n + 1, &t.id).await.is_client_error());
    assert!(errored(&astate, &t.id).await, "the authority is in Error");

    // F extends the witness's own head C: a genuine commit the witness
    // answers `Errored` (it does not resolve the fork) and does not hold.
    let mut f = t.c.fork().await.expect("fork");
    create_key(
        &mut f,
        &Kp::of(&pool, "golden"),
        &Kp::of(&pool, "key_a"),
        NOW + 8,
    )
    .await;
    let mut f_entry: serde_json::Value =
        serde_json::from_str(&wire(&f, t.n + 2, &t.id)).expect("wire json");
    f_entry
        .as_object_mut()
        .expect("object")
        .remove("principal_id");
    f_entry["commit_id"] = commit_id_at(&f, t.n + 2);
    f_entry["sequence"] = (t.n as u64 + 2).into();
    f_entry["pr"] = f.pr_tagged().expect("pr").into();

    // An on-path party rewrites the branches of every patch answer; the
    // authority's signed held report is left as it signed it.
    let e_id = commit_id_at(&e, t.n + 2);
    let mutate = std::sync::Arc::new(move |body: &mut serde_json::Value| {
        if mode != Cap::Forge && mode != Cap::OnlyLast && mode != Cap::Hostile {
            return;
        }
        // Only the principal's patch is in Error and has branches to rewrite;
        // the authority's own server chain, which the pin reads, does not.
        if body["payload"].get("branches").is_none() {
            return;
        }
        if mode == Cap::Hostile {
            let f_id = f_entry["commit_id"].clone();
            let statement = &mut body["statement"]["coz"];
            for head in statement["pay"]["heads"]
                .as_array_mut()
                .expect("held report heads")
            {
                if head["commit_id"] == e_id {
                    head["commit_id"] = f_id.clone();
                }
            }
            let sig = common::resigned_by_server(&key_dir, &statement["pay"]);
            statement["sig"] = Base64UrlUnpadded::encode_string(&sig).into();
            for b in body["payload"]["branches"]
                .as_array_mut()
                .expect("branches")
                .iter_mut()
                .filter(|b| b["canonical"] == true)
            {
                b["head"] = f_id.clone();
            }
        }
        let branches = body["payload"]["branches"]
            .as_array_mut()
            .expect("branches");
        for b in branches.iter_mut().filter(|b| b["canonical"] == true) {
            let entries = b["entries"].as_array_mut().expect("entries");
            if mode == Cap::OnlyLast {
                let last = entries.last().expect("entry").clone();
                *entries = vec![last];
                continue;
            }
            let (id, seq, pr) = (
                f_entry["commit_id"].clone(),
                f_entry["sequence"].clone(),
                f_entry["pr"].clone(),
            );
            let last = entries.last_mut().expect("entry");
            for (k, v) in f_entry.as_object().expect("object") {
                last[k.as_str()] = v.clone();
            }
            last["commit_id"] = id;
            last["sequence"] = seq;
            last["pr"] = pr;
        }
    });
    let upstream = url.clone();
    let forward = url.clone();
    let proxy = axum::Router::new()
        .fallback(axum::routing::get(move |uri: axum::http::Uri| {
            let forward = forward.clone();
            async move {
                let body: serde_json::Value = reqwest::Client::new()
                    .get(format!("{forward}{uri}"))
                    .header("accept", "application/json")
                    .send()
                    .await
                    .expect("upstream")
                    .json()
                    .await
                    .expect("upstream json");
                axum::Json(body)
            }
        }))
        .route(
            "/patch",
            axum::routing::get(move |raw: axum::extract::RawQuery| {
                let (upstream, mutate) = (upstream.clone(), mutate.clone());
                async move {
                    let target = match raw.0 {
                        Some(q) => format!("{upstream}/patch?{q}"),
                        None => format!("{upstream}/patch"),
                    };
                    let resp = reqwest::Client::new()
                        .get(&target)
                        .header("accept", "application/json")
                        .send()
                        .await
                        .expect("upstream");
                    // Keep the authority's own status: a witness whose anchor
                    // the authority lacks is told so and asks again.
                    let status =
                        axum::http::StatusCode::from_u16(resp.status().as_u16()).expect("status");
                    let mut body: serde_json::Value = resp.json().await.expect("upstream json");
                    if status.is_success() {
                        mutate(&mut body);
                    }
                    (status, axum::Json(body))
                }
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let proxy_url = format!("http://{}", listener.local_addr().expect("addr"));
    let _serve = tokio::spawn(async move {
        let _ = axum::serve(listener, proxy).await;
    });

    let wdir = tempfile::tempdir().expect("witness dir");
    let wstate = std::sync::Arc::new(
        common::app_state(ServerConfig {
            mode: ServerMode::Witness,
            data_dir: wdir.path().join("data"),
            gossip: common::plain_gossip(proxy_url),
            ..Default::default()
        })
        .expect("witness"),
    );
    // The witness already follows the authority's server principal: the
    // proxy serves only the patch the test rewrites.
    let pg = astate.principal().as_ref().expect("principal").pg().clone();
    for entry in &astate
        .engine
        .get_patch(&pg, None, None)
        .await
        .expect("server principal")
        .entries
    {
        wstate
            .engine
            .push_wire(&pg, None, entry.bundle.wire())
            .await
            .expect("the witness takes the server principal's chain");
    }
    for (p, i) in t
        .shared_indices()
        .into_iter()
        .map(|i| (&t.shared, i))
        .chain([(&t.b, t.n), (&t.c, t.n + 1)])
    {
        let bundle = cyphr_storage::export_commits(p).expect("export")[i].bundle();
        wstate
            .engine
            .push_wire(&t.id, None, &bundle)
            .await
            .expect("the witness holds B, C as its chain");
    }
    assert!(
        !errored(&wstate, &t.id).await,
        "premise: only B is extended"
    );
    if mode == Cap::DeadSigner {
        revoke_eve(&wstate, NOW + 7).await;
    }
    cyphr_server::gossip::try_fetch_from_peers(&wstate, &t.id).await
}

/// Backs the binding of a cap-refused head: a witness whose
/// caps refuse the end of a line accepts the authority's head for it only
/// when the head is the commit id of that entry's own bytes. Honest
/// authority: the head past the cap is E and the last entry is E, so the
/// sync is not a failure. An on-path party that swaps the last entry for
/// another genuine commit the witness refuses, leaving the declared head, gets
/// `EntryCommitmentMismatch`. Turns red if the answer kind alone
/// qualifies a head (the swap is then accepted as Synced).
#[tokio::test]
async fn a_cap_refused_head_must_be_the_last_entrys_own_commit() {
    let honest = sync_over_cap(Cap::Honest).await;
    assert!(
        honest.is_ok(),
        "a real head past the cap whose bytes are the last entry: {honest:?}"
    );

    // The canonical branch of the authority is A, D, E; swap E for F, a
    // genuine commit over the witness's head that the witness answers
    // `Errored`, leaving the declared head E.
    let swapped = sync_over_cap(Cap::Forge).await;
    assert!(
        swapped.is_err(),
        "a head no entry hashes to must not be accepted: {swapped:?}"
    );
}

/// Backs conditions 2 and 3 of the head binding, each with the
/// declared head equal to the last entry's own commit (condition 1 holds):
/// a head is accepted only when the witness holds the branch to the cap
/// (here the line is not given, only its last entry), and only when the
/// entries past the cap were answered `BranchLimit` or `Errored` (here the
/// entry's signer is revoked at the witness, so it is refused as a dead
/// key). Both are `EntryCommitmentMismatch`. Turns red if either condition
/// is dropped.
#[tokio::test]
async fn a_cap_refused_head_needs_the_line_held_and_a_cap_answer() {
    for (mode, why) in [
        (
            Cap::OnlyLast,
            "the witness holds nothing of the branch below E",
        ),
        (
            Cap::DeadSigner,
            "E was refused for a reason other than the cap",
        ),
    ] {
        let outcome = sync_over_cap(mode).await;
        assert!(outcome.is_err(), "{why}: {outcome:?}");
    }
}

/// Backs the head binding against a hostile authority: its
/// signed held report names F as a head, and its patch ends the branch A,
/// D with F's own bytes and declares F. F is a genuine signed commit, but it
/// extends the witness's own chain, not the branch it is named the head of,
/// and the witness does not hold it. A witness must not take it as the head
/// of that branch: the entries must chain, and the second must extend the
/// first. Turns red if conditions 1 to 3 as checked (the head's id is the
/// last entry's, the first two entries are held, the last was answered
/// `Errored`) accept an unconnected commit.
#[tokio::test]
async fn a_signed_commit_that_does_not_extend_the_line_is_no_head() {
    let outcome = sync_over_cap(Cap::Hostile).await;
    assert!(
        outcome.is_err(),
        "an unconnected commit was accepted as a head: {outcome:?}"
    );
}
