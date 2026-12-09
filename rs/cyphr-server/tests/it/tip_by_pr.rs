//! `GET /tip?pr=<principal-root>` (SPEC 13): the tip of the principal a
//! principal root names, so a verifier can locate an embedded principal
//! from the PR committed in the embedder's Key Tree (SPEC 10.3, 10.7). A PR
//! the principal held in the past locates it; a PG names itself; a root no
//! held principal has is 404; exactly one of `pg` and `pr` is required.

use axum::http::StatusCode;
use cyphr_server::build_router;

use crate::common::{
    build_genesis_push_body, build_second_commit_push_body, envelope_payload, get_json, golden_pg,
    keyless_server, post_json,
};

const GENESIS_NOW: i64 = 1_700_000_000;

fn enc(id: &str) -> String {
    id.replace(':', "%3A")
}

/// Claim: after two commits, the PR the genesis commit reached (historical)
/// and the PR of the tip both locate the principal, as does its PG, and
/// every answer is the tip of that principal; an unknown root is 404, and
/// a request naming neither `pg` nor `pr`, or both, is 400.
///
/// Turns red if: `pr` is not a query parameter of `/tip` (the request is a
/// 400 for want of `pg`), a historical PR is not honoured, or an unknown
/// root is answered as a tip. A PR two principals hold is pinned by
/// `tip_of_a_root_two_principals_held_is_a_conflict`.
/// End-to-end scenario: yes (HTTP pushes of real signed chains).
#[tokio::test]
async fn tip_locates_a_principal_by_a_root_it_held() {
    let (state, _dir) = keyless_server();
    let app = build_router(state);
    let pool = test_fixtures::Pool::load_default();
    let id = golden_pg(&pool).await;

    let push = |body: String| {
        let app = app.clone();
        async move {
            let (status, body) = post_json(app, "/push", body).await;
            assert_eq!(status, StatusCode::CREATED, "{body:?}");
            envelope_payload(&body)["roots"]["pr"]
                .as_str()
                .expect("pr")
                .to_owned()
        }
    };
    let first_pr = push(build_genesis_push_body(&pool, &id, GENESIS_NOW).await).await;
    let tip_pr =
        push(build_second_commit_push_body(&pool, &id, GENESIS_NOW, GENESIS_NOW + 1).await).await;
    assert_ne!(first_pr, tip_pr, "two commits, two PRs");

    let ask = |query: String| {
        let app = app.clone();
        async move { get_json(app, &format!("/tip?{query}")).await }
    };
    let by_pg = ask(format!("pg={}", enc(&id.to_string()))).await;
    assert_eq!(by_pg.0, StatusCode::OK, "{:?}", by_pg.1);
    let want = envelope_payload(&by_pg.1)["commit_id"].clone();

    for (what, query) in [
        (
            "the PR the genesis commit reached",
            format!("pr={}", enc(&first_pr)),
        ),
        ("the PR of the tip", format!("pr={}", enc(&tip_pr))),
        ("the PG", format!("pr={}", enc(&id.to_string()))),
    ] {
        let (status, body) = ask(query).await;
        assert_eq!(status, StatusCode::OK, "{what}: {body:?}");
        let payload = envelope_payload(&body);
        assert_eq!(payload["principal_id"], id.to_string(), "{what}");
        assert_eq!(
            payload["commit_id"], want,
            "{what}: the tip of that principal"
        );
    }

    let unknown = format!("pr={}", enc(&format!("SHA-256:{}", "A".repeat(43))));
    assert_eq!(
        ask(unknown).await.0,
        StatusCode::NOT_FOUND,
        "an unknown root"
    );
    // The refusal's text is part of the answer a client reads.
    let refused = async |query: String| {
        let (status, body) = ask(query).await;
        (status, envelope_payload(&body)["error"].clone())
    };
    let text = serde_json::json!("exactly one of `pg` and `pr` is required");
    assert_eq!(
        refused(String::new()).await,
        (StatusCode::BAD_REQUEST, text.clone()),
        "neither"
    );
    let both = format!("pg={}&pr={}", enc(&id.to_string()), enc(&first_pr));
    assert_eq!(refused(both).await, (StatusCode::BAD_REQUEST, text), "both");
}

/// The answer's error text and status for `GET /tip?{query}`.
async fn tip_refusal(app: &axum::Router, query: &str) -> (StatusCode, String) {
    let (status, body) = get_json(app.clone(), &format!("/tip?{query}")).await;
    let error = envelope_payload(&body)["error"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    (status, error)
}

/// Backs SPEC 13 (`/tip` names a principal by a labelled PR) and the
/// labelled-form rule every id edge keeps (a bare or garbled digest is a
/// malformed request that shows the labelled `ALG:digest`, not a lookup that
/// found nothing): `pr` of a bare digest, of text that is no digest, and of
/// a label no hash algorithm owns is 400 naming the labelled form. The
/// control is a well-formed root no principal held, which is 404. Turns red
/// while `pr` is a raw string whose parse failure is read as "no principal".
#[tokio::test]
async fn tip_refuses_a_malformed_pr_with_the_labelled_form() {
    let (state, _dir) = keyless_server();
    let app = build_router(state);
    let bare = "A".repeat(43);
    let control = tip_refusal(&app, &format!("pr={}", enc(&format!("SHA-256:{bare}")))).await;
    assert_eq!(control.0, StatusCode::NOT_FOUND, "control: {control:?}");

    for (what, pr) in [
        ("a bare digest", bare.clone()),
        ("text that is no digest", "not-a-digest".to_owned()),
        ("an unknown label", format!("NOPE-1:{bare}")),
    ] {
        let (status, error) = tip_refusal(&app, &format!("pr={}", enc(&pr))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{what}: {error}");
        assert!(
            error.contains("ALG:digest"),
            "{what}: the refusal must show the labelled form: {error}"
        );
    }
}

/// Backs the engine locator's three-way answer at the route: a root that
/// two principals held is 409 of kind `ambiguous`, not the 404 of a root
/// no one held. Two honest chains never share a root, so the second holder
/// is written straight to the index, as a collision or a store fault would
/// leave it; the storage locator's own test pins the same case below HTTP.
/// Turns red while the route reads several holders as none.
#[tokio::test]
async fn tip_of_a_root_two_principals_held_is_a_conflict() {
    use cyphr_storage::index::{
        DeriveToken, IndexableCommit, IndexableCoz, IndexerWrite, NonEmpty, labelled_digest,
    };
    use cyphr_storage::blob::Blake3Hash;

    let (state, _dir) = keyless_server();
    let app = build_router(state.clone());
    let pool = test_fixtures::Pool::load_default();
    let id = golden_pg(&pool).await;
    let (status, body) = post_json(
        app.clone(),
        "/push",
        build_genesis_push_body(&pool, &id, GENESIS_NOW).await,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body:?}");
    let pr: cyphr::state::TaggedDigest = envelope_payload(&body)["roots"]["pr"]
        .as_str()
        .expect("pr")
        .parse()
        .expect("a labelled root");
    let query = format!("/tip?pr={}", enc(&pr.to_string()));
    assert_eq!(
        get_json(app.clone(), &query).await.0,
        StatusCode::OK,
        "control: one holder"
    );

    let twin = cyphr::PrincipalGenesis::from_digest(cyphr::HashAlg::Sha256, vec![7; 32])
        .expect("an id");
    let blob = Blake3Hash::from_bytes([7; 32]);
    state
        .engine
        .indexer()
        .index_commit(
            &IndexableCommit {
                pg: twin,
                commit_ids: NonEmpty::one(labelled_digest("twin-commit")),
                sequence: 0,
                pre: None,
                prs: NonEmpty::one(pr),
                srs: Vec::new(),
                ars: Vec::new(),
                crs: Vec::new(),
                blob_hashes: vec![blob],
                cozies: vec![IndexableCoz {
                    blob_hash: blob,
                    czd: labelled_digest("twin-coz"),
                    typ: "cyphr.me/cyphr/key/create".into(),
                    tmb: serde_json::from_str("\"dGh1bWJwcmludGRHaHRZbkJ5YVc1MFpHaHQ\"")
                        .expect("base64url"),
                    alg: coz::Alg::Ed25519,
                    now: GENESIS_NOW,
                    payload: None,
                }],
                timestamp: GENESIS_NOW,
                keys: Vec::new(),
                pg_variants: Vec::new(),
                manifest: None,
            },
            &DeriveToken::for_conformance_tests(),
        )
        .await
        .expect("the index takes a second holder");
    let (status, body) = get_json(app, &query).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body:?}");
    assert_eq!(envelope_payload(&body)["kind"], "ambiguous", "{body:?}");
}
