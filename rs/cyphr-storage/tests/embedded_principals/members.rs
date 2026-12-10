//! Members named by pg, the member recorded at admission, late signers and the embed budget.

use cyphr::{Tip, Tracking};
use cyphr_storage::blob::{BlobStore as _, MemoryBlobStore};
use cyphr_storage::engine::{EngineError, StorageEngine};
use cyphr_storage::index::MemoryIndexer;
use test_fixtures::kit::Kp;

use crate::support::{Line, T0, a_embedding, assert_pushed, b_with_carol, line_over, restart, rig};

/// Claim (SPEC 10.3, one rule on every path): a member named by its PG
/// alone follows nothing at admission, as on the network path, because a
/// PG names no one chain. B holds `carol`; A embeds B by a PR B held and
/// `carol` signs for A (control), or A embeds B by B's PG and the same
/// push is refused as an unknown key.
///
/// Turns red if the store resolves a PG alias to B's tip.
#[tokio::test]
async fn a_member_named_by_its_pg_authorizes_nothing_at_admission() {
    for by_pg in [false, true] {
        let (alice, bob, carol, erin) = (
            Kp::generate(),
            Kp::generate(),
            Kp::generate(),
            Kp::generate(),
        );
        let b = line_over(&bob, &carol).await;
        let named = if by_pg {
            b.id.to_string()
        } else {
            b.state.pr_tagged().expect("pr")
        };
        let mut a = a_embedding(&alice, &named, &b.state).await;
        a.commit(
            &carol,
            "key/create",
            &erin.tmb.to_b64(),
            Some(&erin),
            T0 + 20,
        )
        .await
        .expect("carol signs for A against B");

        let engine = StorageEngine::new(MemoryBlobStore::new(), MemoryIndexer::new());
        b.push_all(&engine).await;
        for bundle in &a.bundles[..2] {
            a.push(&engine, bundle).await.expect("A's own commits");
        }
        let pushed = a.push(&engine, &a.bundles[2]).await;
        if by_pg {
            assert!(
                matches!(pushed, Err(EngineError::Protocol(cyphr::Error::UnknownKey))),
                "a PG-named member: {pushed:?}"
            );
        } else {
            assert_pushed(&pushed, "control: named by a PR B held");
        }
    }
}

/// Backs I1 for a signer two members both hold at different times: A embeds
/// B1, which adds `k` at T0 + 50, and B2, which has held `k` since genesis;
/// A's commit by `k` is dated T0 + 40. Admission judges the commit at the
/// tip and at its own now, which only B2 satisfies, so the commit must
/// record B2 whichever member sorts first, and reload and rebuild from the
/// blobs. Keys are drawn until each order of the two members has run.
///
/// Turns red if the recorded path is judged by the tip alone: B1 is
/// recorded, and the replay at T0 + 40 refuses a commit already admitted.
#[tokio::test]
async fn an_admitted_commit_records_the_member_that_held_the_key_at_its_now() {
    let mut ran = [false; 2];
    for trial in 0..64 {
        if ran == [true; 2] {
            break;
        }
        let (alice, bob1, bob2, k, erin) = (
            Kp::generate(),
            Kp::generate(),
            Kp::generate(),
            Kp::generate(),
            Kp::generate(),
        );
        let mut b1 = Line::new(&bob1).await;
        b1.commit(&bob1, "key/create", &k.tmb.to_b64(), Some(&k), T0 + 50)
            .await
            .expect("B1 adds k late");
        let b2 = line_over(&bob2, &k).await;
        let (b1_pr, b2_pr) = (
            b1.state.pr_tagged().expect("pr"),
            b2.state.pr_tagged().expect("pr"),
        );
        // A holds its members by digest, so the order is that of the digests.
        let digest = |pr: &str| {
            pr.parse::<cyphr::state::TaggedDigest>()
                .expect("tagged")
                .as_bytes()
                .to_vec()
        };
        let b1_first = digest(&b1_pr) < digest(&b2_pr);
        if std::mem::replace(&mut ran[usize::from(b1_first)], true) {
            continue;
        }
        let mut a = a_embedding(&alice, &b1_pr, &b1.state).await;
        a.commit(&alice, "AT/KT/nonce/create", &b2_pr, None, T0 + 2)
            .await
            .expect("A embeds B2");
        a.state
            .reveal_embedded(
                &b2_pr,
                Tracking::Pin(Box::new(Tip::new(&b2.state, T0 + 100))),
            )
            .expect("reveal B2");
        a.commit(&k, "key/create", &erin.tmb.to_b64(), Some(&erin), T0 + 40)
            .await
            .expect("k signs for A through B2 at T0 + 40");

        let blobs = MemoryBlobStore::new();
        let engine = StorageEngine::new(blobs.clone(), MemoryIndexer::new());
        b1.push_all(&engine).await;
        b2.push_all(&engine).await;
        for (i, bundle) in a.bundles.iter().enumerate() {
            a.push(&engine, bundle)
                .await
                .unwrap_or_else(|e| panic!("trial {trial}: commit {i} of A: {e}"));
        }
        let before = a.roots(&engine).await;
        let restarted = restart(&blobs).await;
        assert_eq!(
            a.roots(&restarted).await,
            before,
            "trial {trial}: a rebuild reaches what admission reached"
        );
    }
    assert_eq!(ran, [true; 2], "members sorted both ways within 64 draws");
}

/// Backs I1 for a signer the bundle introduces after it signs: carol signs a
/// `key/create`, then alice introduces carol, in one commit, while B holds
/// carol. Admission judges carol's first coz through B, so the commit
/// records B and a rebuild from the blobs reaches the same roots.
///
/// Turns red if a signer the bundle introduces is taken for A's own, so the
/// commit records no pin and the rebuild refuses it as an unknown key.
#[tokio::test]
async fn a_signer_introduced_after_it_signs_is_pinned_through_b() {
    let (alice, bob, carol, dave) = (
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
    );
    let (b, b_pr) = b_with_carol(&bob, &carol).await;
    let mut a = a_embedding(&alice, &b_pr, &b.state).await;
    let signed = |signer: &Kp, id: &str, now: i64| {
        let alg = &signer.alg;
        let pay = serde_json::to_vec(&serde_json::json!({
            "alg": alg, "id": id, "now": now,
            "tmb": signer.tmb.to_b64(), "typ": "cyphr.me/cyphr/key/create",
        }))
        .expect("pay");
        let (sig, cad) = test_fixtures::sign_unchecked(alg, signer.prv(), &pay).expect("sign");
        let czd = coz::czd_for_alg(&cad, &sig, alg).expect("czd");
        (pay, sig, czd)
    };
    let now = T0 + 15;
    let (p1, s1, c1) = signed(&carol, &dave.tmb.to_b64(), now);
    let (p2, s2, c2) = signed(&alice, &carol.tmb.to_b64(), now);
    let mut scope = a.state.begin_commit();
    scope
        .verify_and_apply(&p1, &s1, c1, Some(dave.key().with_first_seen(now)))
        .expect("carol signs through B");
    scope
        .verify_and_apply(&p2, &s2, c2, Some(carol.key().with_first_seen(now)))
        .expect("alice then introduces carol");
    scope
        .finalize_with_software(&alice.signer(), now, "cyphr.me")
        .await
        .expect("finalize");
    let bundle = test_fixtures::bundle::last_commit_bundle(&a.state).expect("bundle");

    let blobs = MemoryBlobStore::new();
    let engine = StorageEngine::new(blobs.clone(), MemoryIndexer::new());
    b.push_all(&engine).await;
    a.push_all(&engine).await;
    a.push(&engine, &bundle).await.expect("admitted through B");
    let before = a.roots(&engine).await;
    let restarted = restart(&blobs).await;
    assert_eq!(a.roots(&restarted).await, before, "a rebuild agrees");
}

/// Claim (`with_embed_budget`, SPEC 10.7): the engine spends at most its
/// budget following members at admission. A ladder two members deep (A
/// through B through C) with a budget of one leaves C unreached, so a
/// push through it is `EmbedUnresolved`, nothing of it is stored, and the
/// same push at the default budget is admitted.
///
/// Turns red if admission ignores the engine's budget (for example by
/// following with an unbounded one): the push is then admitted, or the
/// blob count moves.
#[tokio::test]
async fn admission_spends_at_most_the_engine_embed_budget() {
    let r = rig().await;
    let blobs = MemoryBlobStore::new();
    let small = StorageEngine::new(blobs.clone(), MemoryIndexer::new()).with_embed_budget(1);
    r.c.push_all(&small).await;
    r.b.push_all(&small).await;
    for bundle in &r.a.bundles[..2] {
        r.a.push(&small, bundle).await.expect("A's own commits");
    }
    let before = r.a.roots(&small).await;
    let stored = blobs.iter().await.expect("iter").count();

    let refused = r.a.push(&small, &r.a.bundles[2]).await;
    assert!(
        matches!(
            refused,
            Err(EngineError::Protocol(cyphr::Error::EmbedUnresolved))
        ),
        "a budget of one does not reach C: {refused:?}"
    );
    assert_eq!(r.a.roots(&small).await, before, "no index change");
    assert_eq!(
        blobs.iter().await.expect("iter").count(),
        stored,
        "no blob change"
    );

    let default = restart(&blobs).await;
    let pushed = r.a.push(&default, &r.a.bundles[2]).await;
    assert_pushed(&pushed, "the same push at the default budget");
}
