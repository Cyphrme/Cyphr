//! A forked or opaque embedded principal, one-bundle embeddings and self-embedding.

use cyphr::replay::WireBundle;
use cyphr::{Principal, Tip, Tracking};
use cyphr_storage::blob::MemoryBlobStore;
use cyphr_storage::engine::{EngineError, StorageEngine};
use cyphr_storage::index::MemoryIndexer;
use test_fixtures::kit::Kp;

use crate::support::{Engine, Line, T0, a_embedding, b_with_carol, commit_on, in_error, restart};

/// A data action of `typ` signed by `signer`, as the wire carries it.
fn action_by(signer: &Kp, typ: &str, now: i64) -> WireBundle {
    use coz::base64ct::{Base64UrlUnpadded, Encoding};
    let alg = &signer.alg;
    let pay = serde_json::to_vec(&serde_json::json!({
        "alg": alg, "now": now, "tmb": signer.tmb.to_b64(), "typ": typ,
    }))
    .expect("pay");
    let (sig, _) = test_fixtures::sign_unchecked(alg, signer.prv(), &pay).expect("sign");
    let coz = serde_json::json!({
        "pay": serde_json::from_slice::<serde_json::Value>(&pay).expect("pay"),
        "sig": Base64UrlUnpadded::encode_string(&sig),
    });
    WireBundle::actions(vec![serde_json::to_vec(&coz).expect("coz")])
}

/// A admitted through B up to a commit by `carol`, with a rival to that
/// commit also signed by `carol` (a holder of one of B's keys forking A),
/// and a resolving commit extending the rival.
struct Forked {
    engine: Engine,
    blobs: MemoryBlobStore,
    a: Line,
    rival: WireBundle,
    resolving: WireBundle,
}

async fn forked() -> Forked {
    let (alice, bob, carol, dave, erin, frank) = (
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
    );
    let (b, b_pr) = b_with_carol(&bob, &carol).await;
    let mut a = a_embedding(&alice, &b_pr, &b.state).await;
    let mut other = a.state.fork().await.expect("fork");
    a.commit(
        &carol,
        "key/create",
        &dave.tmb.to_b64(),
        Some(&dave),
        T0 + 20,
    )
    .await
    .expect("carol signs for A");
    let rival = commit_on(
        &mut other,
        &carol,
        "key/create",
        &erin.tmb.to_b64(),
        Some(&erin),
        T0 + 21,
    )
    .await
    .expect("a rival, also through B");
    let resolving = commit_on(
        &mut other,
        &carol,
        "key/create",
        &frank.tmb.to_b64(),
        Some(&frank),
        T0 + 22,
    )
    .await
    .expect("a resolving commit through B");

    let blobs = MemoryBlobStore::new();
    let engine = StorageEngine::new(blobs.clone(), MemoryIndexer::new());
    b.push_all(&engine).await;
    a.push_all(&engine).await;
    Forked {
        engine,
        blobs,
        a,
        rival,
        resolving,
    }
}

/// Claim (SPEC 15.7.1, R4/R5): a rival signed through B is a fork
/// participant. It is refused as the tip, kept as evidence, and A is in
/// Error, on the live engine and after a rebuild from blobs alone.
///
/// Turns red if the rival is dropped unseen (A stays Active) or does not
/// survive the restart.
/// End to end: yes.
#[tokio::test]
async fn rival_signed_through_b_is_retained_and_a_is_in_error() {
    let f = forked().await;
    assert!(f.a.push(&f.engine, &f.rival).await.is_err(), "a rival");
    assert!(in_error(&f.engine, &f.a.id).await, "live: A is in Error");
    let restarted = restart(&f.blobs).await;
    assert!(in_error(&restarted, &f.a.id).await, "restart: in Error");

    use cyphr_storage::index::Indexer as _;
    let live = f.engine.indexer().branches(&f.a.id).await.expect("rows");
    assert!(
        live.iter().any(|row| row.via_embedded),
        "the rival's row marks it signed through B"
    );
    assert_eq!(
        restarted.indexer().branches(&f.a.id).await.expect("rows"),
        live,
        "restart: the rival's row is the one written at ingest, mark included"
    );
}

/// Claim (SPEC 15.8, Rule F, fail closed): a commit signed through an
/// embedded principal never extends a branch at a fork. Which member of B
/// signed is not read, so no key of B is taken for a key of A's fork
/// point: the resolving commit through B is refused as the Error gate
/// refuses, and A stays in Error, live and after a rebuild from blobs
/// alone (the rebuild derives the mark from the manifest's pins).
///
/// This was `resolving_commit_through_b_promotes_the_rival`: before Rule F
/// such a commit resolved the fork. The cost is that a principal whose
/// keys are all embedded members cannot settle a fork by extension until
/// members are read per signer.
///
/// Turns red if the commit extends (A leaves Error), or a rebuild reads A
/// Active.
/// End to end: yes.
#[tokio::test]
async fn a_resolving_commit_through_b_selects_nothing() {
    let f = forked().await;
    let _ = f.a.push(&f.engine, &f.rival).await;
    assert!(
        matches!(
            f.a.push(&f.engine, &f.resolving).await,
            Err(EngineError::Errored { .. })
        ),
        "the resolution through B is refused"
    );
    assert!(in_error(&f.engine, &f.a.id).await, "live: still in Error");
    let restarted = restart(&f.blobs).await;
    assert!(
        in_error(&restarted, &f.a.id).await,
        "restart: still in Error"
    );
}

/// Claim (SPEC 10.5 "to sign/act as a primary principal", 6.5): a data
/// action signed by a key of B is admitted, judged by B's key timeline at
/// its `now`; it stays in A's Data Tree after B removes the key and after a
/// rebuild from blobs alone.
///
/// Turns red if the action is refused, or replay judges it against a later
/// B and drops it.
/// End to end: yes.
#[tokio::test]
async fn action_signed_through_b_is_admitted_and_survives_rebuild() {
    let (alice, bob, carol) = (Kp::generate(), Kp::generate(), Kp::generate());
    let (mut b, b_pr) = b_with_carol(&bob, &carol).await;
    let a = a_embedding(&alice, &b_pr, &b.state).await;
    let blobs = MemoryBlobStore::new();
    let engine = StorageEngine::new(blobs.clone(), MemoryIndexer::new());
    b.push_all(&engine).await;
    a.push_all(&engine).await;
    a.push(&engine, &action_by(&carol, "cyphr.me/test/note", T0 + 20))
        .await
        .expect("carol acts for A through B");
    let acts = |p: &Principal| p.actions().count();
    let live = engine
        .load_principal(&a.id, a.genesis.clone())
        .await
        .expect("load");
    assert_eq!(acts(&live), 1, "the action is in DT");

    let removal = b
        .commit(&bob, "key/delete", &carol.tmb.to_b64(), None, T0 + 30)
        .await
        .expect("B removes carol");
    b.push(&engine, &removal).await.expect("B takes it");
    let restarted = restart(&blobs).await;
    for e in [&engine, &restarted] {
        let p = e
            .load_principal(&a.id, a.genesis.clone())
            .await
            .expect("load");
        assert_eq!(acts(&p), 1, "the action is judged against B as admitted");
    }
}

/// Stated limit: an embedding created and used in the same bundle is
/// refused, typed and closed (`UnknownKey`): the digest is not in the Key
/// Tree the engine follows until the bundle that creates it is admitted.
/// Turns red if it is admitted, or fails any other way.
#[tokio::test]
async fn embedding_created_and_used_in_one_bundle_is_an_unknown_key() {
    let (alice, bob, carol, dave) = (
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
    );
    let (b, b_pr) = b_with_carol(&bob, &carol).await;
    let mut a = Line::new(&alice).await;
    a.state
        .reveal_embedded(&b_pr, Tracking::Pin(Box::new(Tip::new(&b.state, T0 + 100))))
        .expect("reveal");
    let pay = |signer: &Kp, typ: &str, id: &str, now: i64| {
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
    let mut scope = a.state.begin_commit();
    let (p, s, c) = pay(&alice, "AT/KT/nonce/create", &b_pr, T0 + 20);
    scope.verify_and_apply(&p, &s, c, None).expect("embed");
    let (p, s, c) = pay(&carol, "key/create", &dave.tmb.to_b64(), T0 + 20);
    scope
        .verify_and_apply(&p, &s, c, Some(dave.key().with_first_seen(T0 + 20)))
        .expect("carol signs in the same commit");
    scope
        .finalize_with_software(&alice.signer(), T0 + 20, "cyphr.me")
        .await
        .expect("finalize");
    let bundle = test_fixtures::bundle::last_commit_bundle(&a.state).expect("bundle");

    let engine = StorageEngine::new(MemoryBlobStore::new(), MemoryIndexer::new());
    b.push_all(&engine).await;
    a.push(&engine, &a.bundles[0]).await.expect("A genesis");
    let refused = a.push(&engine, &bundle).await;
    assert!(
        matches!(
            refused,
            Err(EngineError::Protocol(cyphr::Error::UnknownKey))
        ),
        "{refused:?}"
    );
}

/// Stated limit: B with no commits is opaque unless its genesis state is
/// held. A names the PR of a principal that was never pushed (so none is
/// held); its genesis key's commit is an unknown key.
/// Turns red if the engine admits it or fails any other way.
#[tokio::test]
async fn embedded_principal_with_no_commits_is_opaque() {
    let (alice, bob, dave) = (Kp::generate(), Kp::generate(), Kp::generate());
    let bare = Principal::implicit(bob.key().with_first_seen(T0))
        .await
        .expect("genesis");
    let bare_pr = bare.pr_tagged().expect("pr");
    let mut a = a_embedding(&alice, &bare_pr, &bare).await;
    a.commit(&bob, "key/create", &dave.tmb.to_b64(), Some(&dave), T0 + 20)
        .await
        .expect("built against the bare B");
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

/// Stated limit (SPEC 10.6): a principal embedding its own PR follows
/// nothing and authorizes nothing. A creates `carol`, embeds its own PR
/// from that state, then removes carol; a commit carol signs by hand is
/// refused by the engine (`UnknownKey`), not authorized by A's past, and the
/// builder, which cuts the walk at the point of cycle (SPEC 10.3), refuses
/// it too.
/// Turns red if the engine follows A as its own embedded principal.
#[tokio::test]
async fn self_embedding_authorizes_nothing() {
    let (alice, carol, dave) = (Kp::generate(), Kp::generate(), Kp::generate());
    let mut a = Line::new(&alice).await;
    a.commit(
        &alice,
        "key/create",
        &carol.tmb.to_b64(),
        Some(&carol),
        T0 + 1,
    )
    .await
    .expect("A creates carol");
    let past = a.state.fork().await.expect("fork");
    let own_pr = a.state.pr_tagged().expect("pr");
    a.commit(&alice, "AT/KT/nonce/create", &own_pr, None, T0 + 2)
        .await
        .expect("A embeds its own PR");
    a.commit(&alice, "key/delete", &carol.tmb.to_b64(), None, T0 + 3)
        .await
        .expect("A removes carol");
    let mut built = a.state.fork().await.expect("fork");
    built
        .reveal_embedded(&own_pr, Tracking::Pin(Box::new(Tip::new(&past, T0 + 100))))
        .expect("reveal");
    // The builder cuts the walk at the point of cycle, so it refuses too.
    let built_by_carol = commit_on(
        &mut built,
        &carol,
        "key/create",
        &dave.tmb.to_b64(),
        Some(&dave),
        T0 + 4,
    )
    .await;
    assert!(
        matches!(built_by_carol, Err(cyphr::Error::UnknownKey)),
        "{built_by_carol:?}"
    );

    // An attacker does not use the builder: carol signs the commit by hand.
    // The key/create is signed by carol (a key A once held, so its signature
    // verifies); the engine must refuse it at the signer, whatever arrow the
    // commit/create states.
    let sign = |typ: &str, body: serde_json::Value| -> Vec<u8> {
        let alg = &carol.alg;
        let mut pay = serde_json::json!({
            "alg": alg, "now": T0 + 4, "tmb": carol.tmb.to_b64(),
            "typ": format!("cyphr.me/cyphr/{typ}"),
        });
        pay.as_object_mut()
            .expect("object")
            .extend(body.as_object().expect("object").clone());
        pay.as_object_mut().expect("object").sort_keys();
        let pay = serde_json::to_vec(&pay).expect("pay");
        let (sig, _) = test_fixtures::sign_unchecked(alg, carol.prv(), &pay).expect("sign");
        let sig =
            <coz::base64ct::Base64UrlUnpadded as coz::base64ct::Encoding>::encode_string(&sig);
        format!(
            r#"{{"pay":{},"sig":"{sig}"}}"#,
            String::from_utf8(pay).expect("utf8")
        )
        .into_bytes()
    };
    let by_carol = WireBundle {
        actions: Vec::new(),
        txs: vec![
            vec![sign(
                "key/create",
                serde_json::json!({"id": dave.tmb.to_b64()}),
            )],
            vec![sign(
                "commit/create",
                serde_json::json!({"arrow": a.state.pr_tagged().expect("pr")}),
            )],
        ],
        keys: vec![cyphr::replay::KeyEntry::of(
            &dave.key().with_first_seen(T0 + 4),
        )],
    };

    let engine = StorageEngine::new(MemoryBlobStore::new(), MemoryIndexer::new());
    a.push_all(&engine).await;
    let refused = a.push(&engine, &by_carol).await;
    assert!(
        matches!(
            refused,
            Err(EngineError::Protocol(cyphr::Error::UnknownKey))
        ),
        "{refused:?}"
    );
}
