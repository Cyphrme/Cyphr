//! Admission through an embedded principal, judged against the tip held at the time.

use cyphr_storage::blob::MemoryBlobStore;
use cyphr_storage::engine::{EngineError, StorageEngine};
use cyphr_storage::index::MemoryIndexer;
use test_fixtures::kit::Kp;

use crate::support::{T0, a_embedding, b_with_carol, commit_on};

/// Claim (SPEC 10.5, 10.7): a commit of A signed by a key of the embedded
/// principal B is admitted when B's PR is held and the key is active at the
/// tip held for B, and A then loads with it.
///
/// Turns red if the engine refuses the commit as an embedded limitation or
/// as an unknown key, or loads A without the commit.
/// End to end: yes (two real chains pushed to one engine).
#[tokio::test]
async fn push_through_embedded_principal_is_accepted_and_loaded() {
    let (alice, bob, carol, dave) = (
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
    );
    let (b, b_pr) = b_with_carol(&bob, &carol).await;
    let mut a = a_embedding(&alice, &b_pr, &b.state).await;
    a.commit(
        &carol,
        "key/create",
        &dave.tmb.to_b64(),
        Some(&dave),
        T0 + 20,
    )
    .await
    .expect("carol signs for A");

    let engine = StorageEngine::new(MemoryBlobStore::new(), MemoryIndexer::new());
    b.push_all(&engine).await;
    a.push_all(&engine).await;

    let loaded = engine
        .load_principal(&a.id, a.genesis.clone())
        .await
        .expect("A loads");
    assert!(loaded.is_key_active(&dave.tmb), "the B-signed commit is in");
    assert_eq!(
        loaded.pr_tagged().expect("pr"),
        a.state.pr_tagged().expect("pr"),
        "the engine's A is the local A"
    );
}

/// Claim (SPEC 6.2, 14.12): a commit once admitted is never judged against a
/// later state of B. After B removes `carol`, the engine still loads A with
/// carol's commit, and a restart that rebuilds the index from blobs alone
/// replays it to the same roots, with nothing quarantined (I1: rebuild equals
/// live).
///
/// Turns red if replay judges A's commit against B's tip (A then fails to
/// load, or the rebuild quarantines it), or if the rebuild does not find B at
/// the state the manifest recorded.
/// End to end: yes (B advances, A reloaded live and rebuilt from blobs).
#[tokio::test]
async fn admitted_commit_survives_b_removing_the_key_and_a_rebuild() {
    let (alice, bob, carol, dave) = (
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
    );
    let (mut b, b_pr) = b_with_carol(&bob, &carol).await;
    let mut a = a_embedding(&alice, &b_pr, &b.state).await;
    a.commit(
        &carol,
        "key/create",
        &dave.tmb.to_b64(),
        Some(&dave),
        T0 + 20,
    )
    .await
    .expect("carol signs for A");

    let blobs = MemoryBlobStore::new();
    let engine = StorageEngine::new(blobs.clone(), MemoryIndexer::new());
    b.push_all(&engine).await;
    a.push_all(&engine).await;
    let before = a.roots(&engine).await;

    let removal = b
        .commit(&bob, "key/delete", &carol.tmb.to_b64(), None, T0 + 30)
        .await
        .expect("B removes carol");
    b.push(&engine, &removal).await.expect("B takes it");
    assert_eq!(a.roots(&engine).await, before, "live: A loads unchanged");

    let restarted = StorageEngine::new(blobs, MemoryIndexer::new());
    let report = restarted
        .rebuild_index_from_scratch_with_report()
        .await
        .expect("rebuild from blobs");
    assert!(
        report.quarantined.is_empty(),
        "an honest store rebuilds whole: {:?}",
        report.quarantined
    );
    assert_eq!(
        a.roots(&restarted).await,
        before,
        "restart: A loads byte-identical"
    );
    let loaded = restarted
        .load_principal(&a.id, a.genesis.clone())
        .await
        .expect("A loads");
    assert!(loaded.is_key_active(&dave.tmb));
}

/// Claim (SPEC 10.5, 10.7 "at the time of authentication"): a key B removed
/// first is refused whatever `now` the commit claims. B creates `carol` and
/// removes her; a commit of A signed by carol and dated before the removal
/// is refused, and A's chain is as it was.
///
/// Turns red if the engine admits the backdated commit.
/// End to end: yes (real chains, HTTP-free engine push).
#[tokio::test]
async fn backdated_commit_by_a_removed_key_is_refused() {
    let (alice, bob, carol, dave) = (
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
    );
    let (mut b, b_pr) = b_with_carol(&bob, &carol).await;
    // A is built against B while carol is active, then B removes her.
    let mut a = a_embedding(&alice, &b_pr, &b.state).await;
    let backdated = a
        .commit(
            &carol,
            "key/create",
            &dave.tmb.to_b64(),
            Some(&dave),
            T0 + 15,
        )
        .await
        .expect("built while carol is active in B");
    b.commit(&bob, "key/delete", &carol.tmb.to_b64(), None, T0 + 20)
        .await
        .expect("B removes carol");

    let engine = StorageEngine::new(MemoryBlobStore::new(), MemoryIndexer::new());
    b.push_all(&engine).await;
    for bundle in &a.bundles[..2] {
        a.push(&engine, bundle).await.expect("A's own commits");
    }
    let before = a.roots(&engine).await;

    let refused = a.push(&engine, &backdated).await;
    assert!(
        matches!(
            refused,
            Err(EngineError::Protocol(
                cyphr::Error::UnknownKey | cyphr::Error::KeyRevoked
            ))
        ),
        "{refused:?}"
    );
    assert_eq!(a.roots(&engine).await, before, "nothing of it is stored");
}

/// Claim (SPEC 10.5, 6.2): a signer is judged through B's current view
/// unless a key of A's own authorizes it. A key that signs a coz BEFORE the
/// same bundle introduces it is not yet a key of A, so a commit of that shape
/// signed by a `carol` that B has since removed is refused, as it is when
/// the bundle introduces her nowhere, and A's chain is as it was.
///
/// Turns red if the engine counts a signer as A's own because the bundle
/// introduces it somewhere, skips following B, and admits carol through a
/// stale pinned view of B.
/// End to end: yes (real chains, HTTP-free engine push).
#[tokio::test]
async fn key_used_before_its_introduction_is_judged_through_b() {
    let (alice, bob, carol, dave, erin) = (
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
    );
    let (mut b, b_pr) = b_with_carol(&bob, &carol).await;
    let mut a = a_embedding(&alice, &b_pr, &b.state).await;
    // A has admitted a commit by carol, so replaying A pins B with carol in
    // it: the stale view a skipped follow would leave.
    a.commit(
        &carol,
        "key/create",
        &erin.tmb.to_b64(),
        Some(&erin),
        T0 + 12,
    )
    .await
    .expect("carol signs through B while active there");
    // Built while carol is active in B: carol signs, then alice introduces
    // carol, in one commit.
    let signed = |signer: &Kp, typ: &str, id: &str, now: i64| {
        let alg = &signer.alg;
        let pay = serde_json::to_vec(&serde_json::json!({
            "alg": alg, "id": id, "now": now,
            "tmb": signer.tmb.to_b64(), "typ": format!("cyphr.me/cyphr/{typ}"),
        }))
        .expect("pay");
        let (sig, cad) = test_fixtures::sign_unchecked(alg, signer.prv(), &pay).expect("sign");
        let czd = coz::czd_for_alg(&cad, &sig, alg).expect("czd");
        (pay, sig, czd)
    };
    let now = T0 + 15;
    let (p1, s1, c1) = signed(&carol, "key/create", &dave.tmb.to_b64(), now);
    let (p2, s2, c2) = signed(&alice, "key/create", &carol.tmb.to_b64(), now);
    let mut scope = a.state.begin_commit();
    scope
        .verify_and_apply(&p1, &s1, c1, Some(dave.key().with_first_seen(now)))
        .expect("carol signs through B while active there");
    scope
        .verify_and_apply(&p2, &s2, c2, Some(carol.key().with_first_seen(now)))
        .expect("alice then introduces carol");
    scope
        .finalize_with_software(&alice.signer(), now, "cyphr.me")
        .await
        .expect("finalize");
    let bundle = test_fixtures::bundle::last_commit_bundle(&a.state).expect("bundle");
    let removal = b
        .commit(&bob, "key/delete", &carol.tmb.to_b64(), None, T0 + 20)
        .await
        .expect("B removes carol");

    let engine = StorageEngine::new(MemoryBlobStore::new(), MemoryIndexer::new());
    for held in &b.bundles[..2] {
        b.push(&engine, held).await.expect("B before the removal");
    }
    a.push_all(&engine).await;
    b.push(&engine, &removal).await.expect("B removes carol");
    let before = a.roots(&engine).await;

    let refused = a.push(&engine, &bundle).await;
    assert!(
        matches!(
            refused,
            Err(EngineError::Protocol(
                cyphr::Error::UnknownKey | cyphr::Error::KeyRevoked
            ))
        ),
        "{refused:?}"
    );
    assert_eq!(a.roots(&engine).await, before, "nothing of it is stored");
}

/// Claim (SPEC 11.1, 6.2): with B in Error a push through B is refused, and
/// the history A already holds through B still loads. A admits a commit by
/// `carol`, B then forks, and a second commit by carol is refused while the
/// first stays in A.
///
/// Turns red if the engine admits through an errored B, or if the fork of B
/// makes A's held commit fail to replay.
/// End to end: yes (real chains, a real fork of B).
#[tokio::test]
async fn forked_b_refuses_a_push_and_a_still_loads() {
    let (alice, bob, carol, dave, erin) = (
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
    );
    let (b, b_pr) = b_with_carol(&bob, &carol).await;
    let mut a = a_embedding(&alice, &b_pr, &b.state).await;
    a.commit(
        &carol,
        "key/create",
        &dave.tmb.to_b64(),
        Some(&dave),
        T0 + 20,
    )
    .await
    .expect("carol signs for A");
    let second = a
        .commit(
            &carol,
            "key/create",
            &erin.tmb.to_b64(),
            Some(&erin),
            T0 + 21,
        )
        .await
        .expect("carol signs again");
    a.bundles.pop();

    let engine = StorageEngine::new(MemoryBlobStore::new(), MemoryIndexer::new());
    b.push_all(&engine).await;
    a.push_all(&engine).await;
    let before = a.roots(&engine).await;

    // Two rivals at B's position 2: B forks.
    let (x, y) = (Kp::generate(), Kp::generate());
    let mut one = b.state.fork().await.expect("fork");
    let first = commit_on(
        &mut one,
        &bob,
        "key/create",
        &x.tmb.to_b64(),
        Some(&x),
        T0 + 40,
    )
    .await
    .expect("rival one");
    let mut two = b.state.fork().await.expect("fork");
    let second_rival = commit_on(
        &mut two,
        &bob,
        "key/create",
        &y.tmb.to_b64(),
        Some(&y),
        T0 + 41,
    )
    .await
    .expect("rival two");
    b.push(&engine, &first).await.expect("one rival extends B");
    let _ = b.push(&engine, &second_rival).await;
    assert!(
        engine
            .assess(&b.id)
            .await
            .expect("assess")
            .fork_point
            .is_some(),
        "B is in Error"
    );

    let refused = a.push(&engine, &second).await;
    assert!(
        matches!(
            refused,
            Err(EngineError::Protocol(cyphr::Error::EmbeddedErrored))
        ),
        "a push through an errored B: {refused:?}"
    );
    assert_eq!(
        a.roots(&engine).await,
        before,
        "A's held history still loads"
    );
}

/// Claim (SPEC 10.3 "opaque nodes do not trigger state synchronization"): a
/// digest of A's Key Tree that names no principal this engine holds is
/// opaque and authorizes nothing, so a commit signed by a key of that
/// unheld principal is an unknown key.
///
/// Turns red if the engine admits it, or reports it as anything but the
/// plain unknown key.
/// End to end: yes (A pushed without B).
#[tokio::test]
async fn embedded_principal_not_held_is_an_unknown_key() {
    let (alice, bob, carol, dave) = (
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
    );
    let (b, b_pr) = b_with_carol(&bob, &carol).await;
    let mut a = a_embedding(&alice, &b_pr, &b.state).await;
    a.commit(
        &carol,
        "key/create",
        &dave.tmb.to_b64(),
        Some(&dave),
        T0 + 20,
    )
    .await
    .expect("carol signs for A");

    let engine = StorageEngine::new(MemoryBlobStore::new(), MemoryIndexer::new());
    for bundle in &a.bundles[..2] {
        a.push(&engine, bundle).await.expect("A's own commits");
    }
    let refused = a.push(&engine, &a.bundles[2]).await;
    assert!(
        matches!(
            refused,
            Err(EngineError::Protocol(cyphr::Error::UnknownKey))
        ),
        "{refused:?}"
    );
}
