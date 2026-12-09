//! Embedding through two hops and cycles.

use cyphr_storage::blob::MemoryBlobStore;
use cyphr_storage::engine::{EngineError, StorageEngine};
use cyphr_storage::index::MemoryIndexer;
use test_fixtures::kit::Kp;

use crate::support::{
    Line, T0, a_embedding, assert_pushed, b_embedding, b_holding, commit_on, in_error, restart, rig,
};

/// Claim (SPEC 10.3, 10.5, 10.7, I1): a push through C to B to A is
/// admitted, A loads with it, and a rebuild from blobs alone replays it to
/// the same roots with nothing quarantined.
///
/// Turns red because the engine pins one hop: `dan` is no key of B's held
/// state, so the push is refused as an unknown key. A rebuild that loses a
/// hop of the recorded path fails the last assertions.
#[tokio::test]
async fn a_push_through_two_hops_is_admitted_and_survives_a_rebuild() {
    let r = rig().await;
    let blobs = MemoryBlobStore::new();
    let engine = StorageEngine::new(blobs.clone(), MemoryIndexer::new());
    r.c.push_all(&engine).await;
    r.b.push_all(&engine).await;
    for bundle in &r.a.bundles[..2] {
        r.a.push(&engine, bundle).await.expect("A's own commits");
    }
    let pushed = r.a.push(&engine, &r.a.bundles[2]).await;
    assert_pushed(&pushed, "dan signs for A through B and C");

    let before = r.a.roots(&engine).await;
    let loaded = engine
        .load_principal(&r.a.id, r.a.genesis.clone())
        .await
        .expect("A loads");
    assert_eq!(
        loaded.pr_tagged().expect("pr"),
        r.a.state.pr_tagged().expect("pr"),
        "the engine's A is the local A"
    );
    let restarted = restart(&blobs).await;
    assert_eq!(r.a.roots(&restarted).await, before, "rebuild equals live");
}

/// Claim (SPEC 10.7): a member is followed at its current tip at every
/// depth. `dan` signs for A through B and C, C then deletes `dan`, and a
/// new commit by `dan` is refused though B's own record of C still holds
/// him. Control: the first commit by `dan` was admitted.
///
/// Turns red at the control: the engine admits no key of C.
#[tokio::test]
async fn a_key_c_removed_is_refused_through_b() {
    let mut r = rig().await;
    let frank = Kp::generate();
    r.a.commit(
        &r.dan,
        "key/create",
        &frank.tmb.to_b64(),
        Some(&frank),
        T0 + 40,
    )
    .await
    .expect("a second commit by dan, built before the removal");

    let engine = StorageEngine::new(MemoryBlobStore::new(), MemoryIndexer::new());
    r.c.push_all(&engine).await;
    r.b.push_all(&engine).await;
    for bundle in &r.a.bundles[..3] {
        let pushed = r.a.push(&engine, bundle).await;
        assert_pushed(&pushed, "control: dan signs while C holds him");
    }
    let before = r.a.roots(&engine).await;
    let removal =
        r.c.commit(&r.eve, "key/delete", &r.dan.tmb.to_b64(), None, T0 + 30)
            .await
            .expect("C removes dan");
    r.c.push(&engine, &removal).await.expect("C takes it");

    let refused = r.a.push(&engine, &r.a.bundles[3]).await;
    assert!(
        matches!(
            refused,
            Err(EngineError::Protocol(
                cyphr::Error::UnknownKey | cyphr::Error::KeyRevoked
            ))
        ),
        "a removed key of C through B: {refused:?}"
    );
    assert_eq!(r.a.roots(&engine).await, before, "nothing of it is stored");
}

/// Claim (SPEC 11.1, 10.5): with C in Error a push through B and C is
/// refused as `EmbeddedErrored`, and what A already holds still loads.
/// Control: the first commit by `dan` was admitted.
///
/// Turns red at the control, as above.
#[tokio::test]
async fn a_forked_c_makes_the_authorization_errored_and_a_still_loads() {
    let mut r = rig().await;
    let frank = Kp::generate();
    r.a.commit(
        &r.dan,
        "key/create",
        &frank.tmb.to_b64(),
        Some(&frank),
        T0 + 40,
    )
    .await
    .expect("a second commit by dan");

    let engine = StorageEngine::new(MemoryBlobStore::new(), MemoryIndexer::new());
    r.c.push_all(&engine).await;
    r.b.push_all(&engine).await;
    for bundle in &r.a.bundles[..3] {
        let pushed = r.a.push(&engine, bundle).await;
        assert_pushed(&pushed, "control: dan signs while C is whole");
    }
    let before = r.a.roots(&engine).await;

    let (x, y) = (Kp::generate(), Kp::generate());
    let mut one = r.c.state.fork().await.expect("fork");
    let first = commit_on(
        &mut one,
        &r.eve,
        "key/create",
        &x.tmb.to_b64(),
        Some(&x),
        T0 + 31,
    )
    .await
    .expect("rival one");
    let mut two = r.c.state.fork().await.expect("fork");
    let second = commit_on(
        &mut two,
        &r.eve,
        "key/create",
        &y.tmb.to_b64(),
        Some(&y),
        T0 + 32,
    )
    .await
    .expect("rival two");
    r.c.push(&engine, &first)
        .await
        .expect("one rival extends C");
    let _ = r.c.push(&engine, &second).await;
    assert!(in_error(&engine, &r.c.id).await, "C is in Error");

    let refused = r.a.push(&engine, &r.a.bundles[3]).await;
    assert!(
        matches!(
            refused,
            Err(EngineError::Protocol(cyphr::Error::EmbeddedErrored))
        ),
        "a push through an errored C: {refused:?}"
    );
    assert_eq!(r.a.roots(&engine).await, before, "A's held history loads");
}

/// Claim (SPEC 10.3 "stops recursion at the point of cycle"): a
/// three-cycle A, B, C, A is admitted whole, both commits that close the
/// loop included; `dan` of C signs for A through it; and the cycle
/// survives a restart and a rebuild unchanged.
///
/// Turns red at `dan`'s push: the engine resolves one hop.
#[tokio::test]
async fn a_three_cycle_is_admitted_and_survives_a_rebuild() {
    let (alice, bob, eve, dan, erin) = (
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
    );
    let mut c = Line::new(&eve).await;
    let c_pr = c.state.pr_tagged().expect("pr");
    let (b, b_pr) = b_embedding(&bob, &c_pr, &c.state).await;
    let stand_in = b_holding(&bob, &dan).await;
    let mut a = a_embedding(&alice, &b_pr, &stand_in.state).await;
    let a_pr = a.state.pr_tagged().expect("pr");
    c.commit(&eve, "key/create", &dan.tmb.to_b64(), Some(&dan), T0 + 12)
        .await
        .expect("C creates dan");
    c.commit(&eve, "AT/KT/nonce/create", &a_pr, None, T0 + 13)
        .await
        .expect("C embeds A, closing the loop");
    a.commit(&dan, "key/create", &erin.tmb.to_b64(), Some(&erin), T0 + 20)
        .await
        .expect("dan signs for A against the stand-in");

    let blobs = MemoryBlobStore::new();
    let engine = StorageEngine::new(blobs.clone(), MemoryIndexer::new());
    for line in [&c, &b] {
        for (i, bundle) in line.bundles.iter().enumerate() {
            let pushed = line.push(&engine, bundle).await;
            assert_pushed(&pushed, &format!("commit {i} of {}", line.id));
        }
    }
    for bundle in &a.bundles[..2] {
        a.push(&engine, bundle).await.expect("A's own commits");
    }
    let pushed = a.push(&engine, &a.bundles[2]).await;
    assert_pushed(&pushed, "dan signs for A through the cycle");

    let before = a.roots(&engine).await;
    let restarted = restart(&blobs).await;
    assert_eq!(a.roots(&restarted).await, before, "the cycle survives");
}
