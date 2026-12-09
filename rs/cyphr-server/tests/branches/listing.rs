//! `GET /branches` lists every retained branch, under every spelling of the pg.

use axum::http::StatusCode;
use cyphr_server::build_router;
use test_fixtures::kit::Kp;

use crate::common;
use crate::common::{keyless_server, post_json};
use crate::support::{
    NOW, RecordJson, branches, create_key, error_heads, forked, genesis, tip_payload, wire,
};

impl<B, I, S> RecordJson for cyphr_storage::engine::StorageEngine<B, I, S>
where
    B: cyphr_storage::blob::BlobStore,
    I: cyphr_storage::index::Indexer + cyphr_storage::index::IndexerWrite,
    S: cyphr::eml::Storage,
{
    async fn record_revoke_json(
        &self,
        envelope: &serde_json::Value,
        wrt: i64,
    ) -> Result<(), cyphr_storage::engine::EngineError> {
        let bytes = serde_json::to_vec(envelope).expect("an envelope serializes");
        let revoke = cyphr::revoke::parse_naked_revoke(&bytes)
            .and_then(cyphr::revoke::ParsedRevoke::verify)
            .map_err(|e| cyphr_storage::engine::EngineError::InvalidInput(e.to_string()))?;
        self.note_revoke(revoke.tmb(), &bytes, cyphr::revoke::Cutoff(wrt))
            .await
    }
}

/// Backs a-red-route: a server holding a fork lists both branches, under
/// the genesis id and every labelled PG spelling alike; and the push that forked it
/// is still refused (409) without moving the tip. Turns red if the fork is
/// dropped
/// (one branch listed), both or neither is canonical, or the listing
/// differs by spelling. End to end over `/push`, `/tip` and `/branches`:
/// yes.
#[tokio::test]
async fn fork_is_listed_under_every_pg_spelling() {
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
    let (status, body) = post_json(app.clone(), "/push", wire(&f.canonical, n, &f.id)).await;
    assert_eq!(status, StatusCode::CREATED, "canonical commit: {body:?}");
    let tip_before = tip_payload(app.clone(), &f.id).await;

    let (status, body) = post_json(app.clone(), "/push", wire(&f.rival, n, &f.id)).await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "the fork must still be refused: {body:?}"
    );
    let after = tip_payload(app.clone(), &f.id).await;
    assert!(
        error_heads(&after).contains(&tip_before["commit_id"].as_str().expect("id").to_owned()),
        "the refused fork dropped the canonical head: {after:?}"
    );

    let pre_expected = f.shared.pr_tagged().expect("pr at the fork's parent");
    let mut seen = Vec::new();
    for spelling in &f.spellings {
        let (status, payload) = branches(app.clone(), spelling).await;
        assert_eq!(status, StatusCode::OK, "{spelling}: {payload:?}");
        let list = payload["branches"].as_array().expect("branches array");
        let at_fork: Vec<_> = list.iter().filter(|b| b["sequence"] == n as u64).collect();
        assert_eq!(
            at_fork.len(),
            2,
            "{spelling}: both rivals listed: {payload:?}"
        );
        assert!(
            at_fork
                .iter()
                .all(|b| b["pre"] == pre_expected && b["tip"].is_string()),
            "{spelling}: pre is the shared parent: {payload:?}"
        );
        assert_ne!(
            at_fork[0]["tip"], at_fork[1]["tip"],
            "{spelling}: distinct tips"
        );
        // The canonical branch is the chain `/tip` reports, in `/tip`'s
        // commit-id form; the rival is not.
        let canonical = at_fork
            .iter()
            .find(|b| b["canonical"] == true)
            .expect("one canonical");
        assert_eq!(
            canonical["tip"], tip_before["commit_id"],
            "{spelling}: the canonical tip is /tip's commit_id"
        );
        assert_eq!(
            at_fork.iter().filter(|b| b["canonical"] == true).count(),
            1,
            "{spelling}: exactly one canonical: {payload:?}"
        );
        seen.push(payload);
    }
    assert!(
        seen.windows(2).all(|w| w[0] == w[1]),
        "the listing differs by spelling: {seen:?}"
    );
}

/// Backs a-red-route: a principal that was never forked lists exactly its
/// canonical chain (one canonical branch per position, none other), and an
/// unknown principal is 404, not an empty listing. The unknown-id 404 is
/// asserted only after the known principal answers 200, so the absent
/// route (also 404) cannot satisfy it. Turns red if the route is absent or
/// lists a rival nothing forked. End to end: yes.
#[tokio::test]
async fn unforked_principal_lists_only_its_chain_and_unknown_is_404() {
    let pool = test_fixtures::Pool::load_default();
    let g = Kp::of(&pool, "golden");
    // The genesis commit (`golden` with `key_a`), then one more commit.
    let (mut p, id) = genesis(&[&g, &Kp::of(&pool, "key_a")], NOW).await;
    assert_eq!(id, common::golden_principal_id(&pool).await);
    create_key(&mut p, &g, &Kp::of(&pool, "key_b"), NOW + 1).await;

    let (state, _dir) = keyless_server();
    let app = build_router(state);
    for i in 0..2 {
        let (status, body) = post_json(app.clone(), "/push", wire(&p, i, &id)).await;
        assert_eq!(status, StatusCode::CREATED, "commit {i}: {body:?}");
    }

    let (status, payload) = branches(app.clone(), &id).await;
    assert_eq!(status, StatusCode::OK, "{payload:?}");
    let list = payload["branches"].as_array().expect("branches array");
    assert!(
        !list.is_empty(),
        "a stored principal has a canonical chain: {payload:?}"
    );
    assert!(
        list.iter().all(|b| b["canonical"] == true),
        "no fork was pushed, so no non-canonical branch exists: {payload:?}"
    );
    let tip = tip_payload(app.clone(), &id).await;
    assert_eq!(list.len(), 1, "one head, the chain's tip: {payload:?}");
    assert_eq!(
        list[0]["tip"], tip["commit_id"],
        "the head is /tip's commit"
    );
    assert_eq!(list[0]["sequence"], 1, "the head is the second commit");
    assert!(list[0]["pre"].is_string(), "pre past sequence 0 is a PR");

    let unknown = common::implicit_principal_id(&pool, "key_a");
    let (status, body) = branches(app, &unknown).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body:?}");
}
