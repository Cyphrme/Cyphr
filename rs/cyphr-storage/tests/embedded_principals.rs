//! Embedded principals through the storage engine (SPEC be0663f 10.3, 10.5,
//! 10.7, 6.2). Principal A embeds principal B by B's PR in its Key Tree and
//! a key `carol` of B signs for A.
//!
//! The engine judges a commit through B against the tip it holds of B at
//! admission and records B's PR there in the commit's manifest; replay judges
//! the admitted commit against that state, never a later one, so a restart
//! or a rebuild from blobs alone reaches what admission reached (I1).
//! Every scenario pushes real signed chains over the engine seam.

use cyphr::replay::WireBundle;
use cyphr::{Principal, PrincipalGenesis, Tip, Tracking};
use cyphr_storage::Genesis;
use cyphr_storage::blob::{BlobStore as _, MemoryBlobStore};
use cyphr_storage::engine::{DerivedRoots, EngineError, StorageEngine};
use cyphr_storage::index::MemoryIndexer;
use test_fixtures::PushWire as _;
use test_fixtures::kit::Kp;

type Engine = StorageEngine<MemoryBlobStore, MemoryIndexer>;

const T0: i64 = 1_700_000_000;

/// A principal's chain as pushed: its genesis, its id, and the local core
/// state the next commit is built on.
struct Line {
    genesis: Genesis,
    id: PrincipalGenesis,
    state: Principal,
    bundles: Vec<WireBundle>,
}

impl Line {
    async fn new(first: &Kp) -> Self {
        let key = first.key().with_first_seen(T0);
        let mut state = Principal::implicit(key.clone()).await.expect("genesis");
        state
            .commit_genesis(&first.signer(), &[], T0, "cyphr.me")
            .await
            .expect("genesis commit");
        let g = test_fixtures::bundle::last_commit_bundle(&state).expect("bundle");
        Self {
            genesis: Genesis::Implicit(key),
            id: test_fixtures::bundle::genesis_id(&g).expect("pg"),
            state,
            bundles: vec![g],
        }
    }

    /// [`commit_on`] this line's state, the commit kept to push.
    async fn commit(
        &mut self,
        signer: &Kp,
        typ: &str,
        id: &str,
        new: Option<&Kp>,
        now: i64,
    ) -> Result<WireBundle, cyphr::Error> {
        let bundle = commit_on(&mut self.state, signer, typ, id, new, now).await?;
        self.bundles.push(bundle.clone());
        Ok(bundle)
    }

    async fn push(&self, engine: &Engine, bundle: &WireBundle) -> Result<(), EngineError> {
        engine
            .push_wire(&self.id, Some(self.genesis.clone()), bundle)
            .await
            .map(|_| ())
    }

    async fn push_all(&self, engine: &Engine) {
        for (i, bundle) in self.bundles.iter().enumerate() {
            self.push(engine, bundle)
                .await
                .unwrap_or_else(|e| panic!("commit {i} of {}: {e}", self.id));
        }
    }

    async fn roots(&self, engine: &Engine) -> DerivedRoots {
        engine
            .rederive_roots_with_genesis(&self.id, self.genesis.clone())
            .await
            .expect("roots")
    }
}

/// `signer` signs `typ` naming `id` (introducing `new`) and finalizes a
/// commit on `state`; the commit is returned, not yet pushed.
async fn commit_on(
    state: &mut Principal,
    signer: &Kp,
    typ: &str,
    id: &str,
    new: Option<&Kp>,
    now: i64,
) -> Result<WireBundle, cyphr::Error> {
    let alg = &signer.alg;
    let pay = serde_json::to_vec(&serde_json::json!({
        "alg": alg, "id": id, "now": now,
        "tmb": signer.tmb.to_b64(), "typ": format!("cyphr.me/cyphr/{typ}"),
    }))
    .expect("pay");
    let (sig, cad) = test_fixtures::sign_unchecked(alg, signer.prv(), &pay).expect("sign");
    let czd = coz::czd_for_alg(&cad, &sig, alg).expect("czd");
    let mut scope = state.begin_commit();
    scope.verify_and_apply(&pay, &sig, czd, new.map(|k| k.key().with_first_seen(now)))?;
    scope
        .finalize_with_software(&signer.signer(), now, "cyphr.me")
        .await?;
    Ok(test_fixtures::bundle::last_commit_bundle(state).expect("bundle"))
}

/// A line `a` that embeds `b_pr` (in its Key Tree), and whose local state
/// follows `b` so a key of `b` can sign for it.
async fn a_embedding(alice: &Kp, b_pr: &str, b: &Principal) -> Line {
    let mut a = Line::new(alice).await;
    a.commit(alice, "AT/KT/nonce/create", b_pr, None, T0 + 1)
        .await
        .expect("A embeds B");
    a.state
        .reveal_embedded(b_pr, Tracking::Pin(Box::new(Tip::new(b, T0 + 100))))
        .expect("reveal B");
    a
}

/// B: `bob`'s genesis, then a commit creating `carol`. Returns the PR B
/// held after its genesis, the form A embeds.
async fn b_with_carol(bob: &Kp, carol: &Kp) -> (Line, String) {
    let mut b = Line::new(bob).await;
    let pr = b.state.pr_tagged().expect("pr");
    b.commit(bob, "key/create", &carol.tmb.to_b64(), Some(carol), T0 + 10)
        .await
        .expect("B creates carol");
    (b, pr)
}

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

/// The engine restarted over the same blobs: a rebuild from them alone.
async fn restart(blobs: &MemoryBlobStore) -> Engine {
    let engine = StorageEngine::new(blobs.clone(), MemoryIndexer::new());
    let report = engine
        .rebuild_index_from_scratch_with_report()
        .await
        .expect("rebuild from blobs");
    assert!(
        report.quarantined.is_empty(),
        "an honest store rebuilds whole: {:?}",
        report.quarantined
    );
    engine
}

async fn in_error(engine: &Engine, id: &PrincipalGenesis) -> bool {
    engine
        .assess(id)
        .await
        .expect("assess")
        .fork_point
        .is_some()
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

/// Delegates to a [`MemoryBlobStore`], counting `get`s: replaying a chain
/// reads its blobs, so the count observes a pass over it.
struct CountingBlobs {
    inner: MemoryBlobStore,
    gets: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl cyphr_storage::blob::BlobStore for CountingBlobs {
    async fn persist(&self) -> Result<(), cyphr_storage::blob::BlobStoreError> {
        self.inner.persist().await
    }

    async fn put(
        &self,
        data: &[u8],
    ) -> Result<cyphr_storage::blob::Blake3Hash, cyphr_storage::blob::BlobStoreError> {
        self.inner.put(data).await
    }

    async fn get(
        &self,
        hash: &cyphr_storage::blob::Blake3Hash,
    ) -> Result<Option<Vec<u8>>, cyphr_storage::blob::BlobStoreError> {
        self.gets.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.get(hash).await
    }

    async fn exists(
        &self,
        hash: &cyphr_storage::blob::Blake3Hash,
    ) -> Result<bool, cyphr_storage::blob::BlobStoreError> {
        self.inner.exists(hash).await
    }

    async fn iter(
        &self,
    ) -> Result<
        Box<
            dyn Iterator<
                    Item = Result<
                        cyphr_storage::blob::Blake3Hash,
                        cyphr_storage::blob::BlobStoreError,
                    >,
                > + Send,
        >,
        cyphr_storage::blob::BlobStoreError,
    > {
        self.inner.iter().await
    }
}

/// Claim: loading A reads B's held chain once, however many distinct states
/// of B its commits were admitted against (one forward pass per call, the
/// state at each needed PR taken on the way; dropped with the call). A
/// carries three commits through B at three different PRs of B.
///
/// Turns red if each pin replays B from its genesis again (the reads grow
/// with the pins), or if a state is taken from the wrong prefix (A fails to
/// load).
/// End to end: yes (interleaved pushes, blob reads counted).
#[tokio::test]
async fn load_reads_b_once_for_every_pinned_state() {
    let (alice, bob, carol) = (Kp::generate(), Kp::generate(), Kp::generate());
    let (mut b, b_pr) = b_with_carol(&bob, &carol).await;
    let mut a = a_embedding(&alice, &b_pr, &b.state).await;
    let gets = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let engine = StorageEngine::new(
        CountingBlobs {
            inner: MemoryBlobStore::new(),
            gets: gets.clone(),
        },
        MemoryIndexer::new(),
    );
    type Counted = StorageEngine<CountingBlobs, MemoryIndexer>;
    async fn push(engine: &Counted, line: &Line, bundle: &WireBundle) -> Result<(), EngineError> {
        engine
            .push_wire(&line.id, Some(line.genesis.clone()), bundle)
            .await
            .map(|_| ())
    }
    for bundle in &b.bundles {
        push(&engine, &b, bundle).await.expect("B");
    }
    for bundle in &a.bundles {
        push(&engine, &a, bundle).await.expect("A");
    }
    for i in 0..3_i64 {
        let key = Kp::generate();
        let bundle = a
            .commit(
                &carol,
                "key/create",
                &key.tmb.to_b64(),
                Some(&key),
                T0 + 20 + i,
            )
            .await
            .expect("carol signs for A");
        push(&engine, &a, &bundle).await.expect("A through B");
        // B moves on, so the next commit of A is admitted against a later PR.
        let spare = Kp::generate();
        let moved = b
            .commit(
                &bob,
                "key/create",
                &spare.tmb.to_b64(),
                Some(&spare),
                T0 + 50 + i,
            )
            .await
            .expect("B moves");
        push(&engine, &b, &moved).await.expect("B takes it");
        a.state
            .reveal_embedded(&b_pr, Tracking::Pin(Box::new(Tip::new(&b.state, T0 + 100))))
            .expect("reveal B");
    }
    let blobs_of =
        |bundles: &[WireBundle]| bundles.iter().map(|x| x.cozies().count()).sum::<usize>();
    let a_blobs = blobs_of(&a.bundles[..a.bundles.len()]);

    gets.store(0, std::sync::atomic::Ordering::SeqCst);
    let loaded = engine
        .load_principal(&a.id, a.genesis.clone())
        .await
        .expect("A loads");
    assert_eq!(
        loaded.pr_tagged().expect("pr"),
        a.state.pr_tagged().expect("pr")
    );
    let read = gets.load(std::sync::atomic::Ordering::SeqCst);
    let b_blobs = blobs_of(&b.bundles);
    // A commit's frame is read from its manifest when a load needs it (one
    // read per commit of A, and per commit of B's pass), so a load costs
    // the blobs once, plus one manifest per commit: linear, and B is not
    // re-read for each of A's pinned states.
    let manifests = a.bundles.len() + b.bundles.len();
    assert!(
        read <= a_blobs + b_blobs + manifests,
        "{read} reads for A's {a_blobs} blobs and one pass over B's {b_blobs}, plus {manifests} \
         manifests"
    );
}

/// B reorganizes by fork promotion after A was admitted through B at the
/// tip of B's line X: one commit X past `below` commits that follow the one
/// that creates carol (a fork line is displaced only while its first
/// commit is unextended, so depth lives below the fork). A rival line Y
/// (signed by `signer`, two commits) is pushed to B, kept as evidence and
/// then promoted by its second commit, so B's canonical chain is Y and A's
/// pin names a displaced state of B. Returns the engine and A's roots
/// before.
async fn b_reorganizes(below: i64, thief: bool) -> (Engine, MemoryBlobStore, Line, DerivedRoots) {
    let depth = 1;
    let (alice, bob, carol, dave) = (
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
    );
    let (mut b, b_pr) = b_with_carol(&bob, &carol).await;
    for i in 0..below {
        let k = Kp::generate();
        b.commit(&bob, "key/create", &k.tmb.to_b64(), Some(&k), T0 + 20 + i)
            .await
            .expect("B's chain below the fork");
    }
    let base = b.state.fork().await.expect("fork");
    for i in 0..depth {
        let k = Kp::generate();
        b.commit(
            &bob,
            "key/create",
            &k.tmb.to_b64(),
            Some(&k),
            T0 + 20 + below + i,
        )
        .await
        .expect("B's line X");
    }
    let mut a = a_embedding(&alice, &b_pr, &b.state).await;
    a.commit(
        &carol,
        "key/create",
        &dave.tmb.to_b64(),
        Some(&dave),
        T0 + 60,
    )
    .await
    .expect("carol signs for A at the tip of X");

    let blobs = MemoryBlobStore::new();
    let engine = StorageEngine::new(blobs.clone(), MemoryIndexer::new());
    b.push_all(&engine).await;
    a.push_all(&engine).await;
    let before = a.roots(&engine).await;

    let signer = if thief { &carol } else { &bob };
    let mut y = base;
    for i in 0..=depth {
        let k = Kp::generate();
        let rival = commit_on(
            &mut y,
            signer,
            "key/create",
            &k.tmb.to_b64(),
            Some(&k),
            T0 + 70 + i,
        )
        .await
        .expect("B's rival line Y");
        let pushed = b.push(&engine, &rival).await;
        assert_eq!(
            pushed.is_ok(),
            i == depth,
            "only the last of Y promotes: {pushed:?}"
        );
    }
    assert!(!in_error(&engine, &b.id).await, "B resolved onto Y");
    (engine, blobs, a, before)
}

/// Claim (SPEC 14.12 "Cyphr does not use reversion", 2.3.2): B choosing
/// another branch undoes nothing A did through B. A, admitted through B at
/// the tip of line X, loads with the same roots after B's fork promotes line
/// Y, live and after a rebuild from blobs alone.
///
/// Turns red if a pin is resolved only along B's canonical chain: the
/// displaced state is then never found and A fails to load.
/// End to end: yes.
#[tokio::test]
async fn pin_survives_b_promoting_a_rival_line() {
    let (engine, blobs, a, before) = b_reorganizes(0, false).await;
    assert_eq!(a.roots(&engine).await, before, "live");
    assert_eq!(a.roots(&restart(&blobs).await).await, before, "rebuilt");
}

/// As above with the rival line signed by `carol`, a thief holding one key
/// of B, whose branch is the one promoted.
#[tokio::test]
async fn pin_survives_a_thiefs_branch_of_b_being_promoted() {
    let (engine, blobs, a, before) = b_reorganizes(0, true).await;
    assert_eq!(a.roots(&engine).await, before, "live");
    assert_eq!(a.roots(&restart(&blobs).await).await, before, "rebuilt");
}

/// As above with the pin two commits deep in B's chain, below the fork, so
/// the walk by `pre` crosses commits that precede the displaced one. (A
/// displaced line is a single commit: a line extended past its first
/// commit is extended, and the fork rule does not let a rival displace it.)
#[tokio::test]
async fn pin_deep_on_a_displaced_line_survives() {
    let (engine, blobs, a, before) = b_reorganizes(2, false).await;
    assert_eq!(a.roots(&engine).await, before, "live");
    assert_eq!(a.roots(&restart(&blobs).await).await, before, "rebuilt");
}

/// An engine over durable (fjall) commit logs, as the server runs: the only
/// kind that keeps a principal's verified state between uses.
type DurableEngine =
    StorageEngine<MemoryBlobStore, MemoryIndexer, cyphr_blob_fjall::storage_fjall::FjallStorage>;

fn durable(blobs: &MemoryBlobStore, db: &fjall::Database) -> DurableEngine {
    StorageEngine::with_log_factory(
        blobs.clone(),
        MemoryIndexer::new(),
        cyphr_blob_fjall::EmlLogs::new(db.clone()).expect("logs"),
    )
    .with_kept_states(8)
}

async fn push(engine: &DurableEngine, line: &Line, bundle: &WireBundle) -> Result<(), EngineError> {
    engine
        .push_wire(&line.id, Some(line.genesis.clone()), bundle)
        .await
        .map(|_| ())
}

/// A's state as a cold replay of the store builds it, printed: every field,
/// the view of each embedded principal included.
async fn replayed(engine: &DurableEngine, a: &Line) -> String {
    // From the genesis the store holds, as the engine reads it: the
    // line's own carries a first-seen time no stored coz states.
    let genesis = engine.resolve_genesis(&a.id, &[]).await.expect("genesis");
    let cold = engine
        .load_principal(&a.id, genesis)
        .await
        .expect("A replays");
    format!("{:#?}", **cold)
}

/// What a reader is handed for A, and what the engine keeps for it when it
/// keeps anything, are the cold replay.
async fn assert_kept_is_the_replay(engine: &DurableEngine, a: &Line, when: &str) {
    let cold = replayed(engine, a).await;
    if let Some(kept) = engine.kept_state(&a.id).await {
        let k = format!("{kept:#?}");
        if let Some((a, b)) = k.lines().zip(cold.lines()).find(|(a, b)| a != b) {
            panic!("{when}: the kept state\n kept: {a}\n cold: {b}");
        }
        assert!(k == cold, "{when}: the kept state");
    }
    let read = engine.at_tip(&a.id).await.expect("read").expect("stored");
    assert!(format!("{:#?}", **read) == cold, "{when}: a reader's state");
}

/// Claim (I1): the state the engine keeps for a principal that embeds
/// another is the one a replay of the store builds, the view of the
/// embedded principal included. A replay pins B at the state each commit
/// was admitted against; a write follows B to the tip held now. So a state
/// a write has followed B through is never the one kept, whether the write
/// was admitted or refused, and after a restart too, where the engine must
/// learn again from the store that A embeds.
///
/// Turns red if the engine keeps a state that followed B's tip: the kept
/// view of B then names B's later state where the replay names the pinned
/// one. Over durable commit logs, since no state is kept over any other.
/// End to end: yes (two real chains through the engine, and a restart over
/// the same blobs and logs).
#[tokio::test]
async fn an_embedding_principals_kept_state_is_its_replay() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = fjall::Database::builder(dir.path().join("db"))
        .open()
        .expect("open db");
    let blobs = MemoryBlobStore::new();
    let (alice, bob, carol, dave, erin, frank) = (
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
    );
    let (mut b, b_pr) = b_with_carol(&bob, &carol).await;
    let mut a = a_embedding(&alice, &b_pr, &b.state).await;
    let through_b = a
        .commit(
            &carol,
            "key/create",
            &dave.tmb.to_b64(),
            Some(&dave),
            T0 + 20,
        )
        .await
        .expect("carol signs for A");

    let engine = durable(&blobs, &db);
    for bundle in &b.bundles {
        push(&engine, &b, bundle).await.expect("B's commit");
    }
    for (i, bundle) in a.bundles.iter().take(2).enumerate() {
        push(&engine, &a, bundle).await.expect("A's commit");
        assert_kept_is_the_replay(&engine, &a, &format!("after A's commit {i}")).await;
    }

    // Restarted while A names B and no commit of A has yet been admitted
    // through it: a refused write signed by B's key follows B all the same.
    drop(engine);
    let engine = durable(&blobs, &db);
    assert_kept_is_the_replay(&engine, &a, "after a restart, B not yet used").await;
    let mut forged = through_b.clone();
    let mut coz: serde_json::Value = serde_json::from_slice(&forged.txs[0][0]).expect("coz");
    let sig = coz["sig"].as_str().expect("sig").to_owned();
    let flipped = if sig.starts_with('A') { "B" } else { "A" };
    coz["sig"] = format!("{flipped}{}", &sig[1..]).into();
    forged.txs[0][0] = serde_json::to_vec(&coz).expect("coz bytes");
    assert!(push(&engine, &a, &forged).await.is_err(), "refused");
    assert_kept_is_the_replay(&engine, &a, "after a refused write, B not yet used").await;

    push(&engine, &a, &through_b)
        .await
        .expect("A's commit through B");
    assert_kept_is_the_replay(&engine, &a, "after A's commit through B").await;

    // Restarted: nothing kept, and B moves on, so the tip a write follows
    // is no longer the state A's commits were admitted against.
    drop(engine);
    let engine = durable(&blobs, &db);
    assert_kept_is_the_replay(&engine, &a, "after a restart").await;
    let moved = b
        .commit(&bob, "key/create", &erin.tmb.to_b64(), Some(&erin), T0 + 30)
        .await
        .expect("B creates erin");
    push(&engine, &b, &moved).await.expect("B's new commit");

    // A refused write that followed B's tip: carol's commit pushed again.
    assert!(push(&engine, &a, &through_b).await.is_err(), "refused");
    assert!(
        engine.kept_state(&a.id).await.is_some(),
        "a refusal leaves A's state kept"
    );
    assert_kept_is_the_replay(&engine, &a, "after a refused write through B").await;

    // An admitted write that followed B's tip, then one by A's own key.
    let second = a
        .commit(
            &carol,
            "key/create",
            &frank.tmb.to_b64(),
            Some(&frank),
            T0 + 40,
        )
        .await
        .expect("carol signs for A again");
    push(&engine, &a, &second)
        .await
        .expect("admitted through B");
    assert_kept_is_the_replay(&engine, &a, "after an admitted write through B").await;
    let own = a
        .commit(&alice, "key/delete", &dave.tmb.to_b64(), None, T0 + 50)
        .await
        .expect("alice deletes dave");
    push(&engine, &a, &own).await.expect("A's own commit");
    assert_kept_is_the_replay(&engine, &a, "after A's own write").await;
}

/// Claim: a push nobody of the principal signed costs an embedding
/// principal no replay of the principals it embeds. A bundle that names a
/// signer A does not hold is judged through the principals A embeds, at
/// the tips held for them, before any signature is checked, and anyone can
/// name any signer. Those tips are read from the states the engine keeps:
/// the first such push may replay B once, and every one after it replays
/// nothing.
///
/// Turns red if each such push replays B (three pushes, three replays of
/// B's chain). The replay count is the engine's own: each push is refused
/// alike. Over durable logs, the only kind states are kept over.
#[tokio::test]
async fn an_unsigned_push_to_an_embedding_principal_replays_nothing_twice() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = fjall::Database::builder(dir.path().join("db"))
        .open()
        .expect("open db");
    let blobs = MemoryBlobStore::new();
    let (alice, bob, carol, dave) = (
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
    );
    let (b, b_pr) = b_with_carol(&bob, &carol).await;
    let mut a = a_embedding(&alice, &b_pr, &b.state).await;
    let mut forged = a
        .commit(
            &carol,
            "key/create",
            &dave.tmb.to_b64(),
            Some(&dave),
            T0 + 20,
        )
        .await
        .expect("carol signs for A");
    a.bundles.pop();
    let mut coz: serde_json::Value = serde_json::from_slice(&forged.txs[0][0]).expect("coz");
    let sig = coz["sig"].as_str().expect("sig").to_owned();
    let flipped = if sig.starts_with('A') { "B" } else { "A" };
    coz["sig"] = format!("{flipped}{}", &sig[1..]).into();
    forged.txs[0][0] = serde_json::to_vec(&coz).expect("coz bytes");

    // The kept-state shadow check replays cold on every use, and those
    // replays are counted too: with it on (`CYPHR_KEPT_SHADOW`) this count
    // would measure the check, not the engine.
    let engine = durable(&blobs, &db).with_kept_shadow(false);
    for bundle in &b.bundles {
        push(&engine, &b, bundle).await.expect("B's commit");
    }
    for bundle in &a.bundles {
        push(&engine, &a, bundle).await.expect("A's commit");
    }
    let mut replayed = Vec::new();
    for _ in 0..3 {
        let at = engine.commits_replayed();
        assert!(push(&engine, &a, &forged).await.is_err(), "refused");
        replayed.push(engine.commits_replayed() - at);
    }
    assert_eq!(
        replayed[1..],
        [0, 0],
        "commits replayed by the second and third push: {replayed:?}"
    );
}

// ---- transitive embedding: A embeds B embeds C (SPEC 10.3) ----

/// C: `eve`'s genesis, then a commit creating `dan`. Returns the PR C held
/// after its genesis, the form B embeds.
async fn c_with_dan(eve: &Kp, dan: &Kp) -> (Line, String) {
    let mut c = Line::new(eve).await;
    let pr = c.state.pr_tagged().expect("pr");
    c.commit(eve, "key/create", &dan.tmb.to_b64(), Some(dan), T0 + 10)
        .await
        .expect("C creates dan");
    (c, pr)
}

/// B: `bob`'s genesis, then a commit embedding C. Returns B's genesis PR,
/// the form A embeds, and B's state follows C as pinned.
async fn b_embedding(bob: &Kp, c_pr: &str, c: &Principal) -> (Line, String) {
    let mut b = Line::new(bob).await;
    let pr = b.state.pr_tagged().expect("pr");
    b.commit(bob, "AT/KT/nonce/create", c_pr, None, T0 + 11)
        .await
        .expect("B embeds C");
    b.state
        .reveal_embedded(c_pr, Tracking::Pin(Box::new(Tip::new(c, T0 + 100))))
        .expect("reveal C");
    (b, pr)
}

/// A stand-in for B that holds `dan` directly: same genesis, hence the
/// same genesis PR, so A can embed that PR and build a commit by `dan`
/// locally. Never pushed.
async fn b_holding(bob: &Kp, dan: &Kp) -> Line {
    let mut b = Line::new(bob).await;
    b.commit(bob, "key/create", &dan.tmb.to_b64(), Some(dan), T0 + 11)
        .await
        .expect("stand-in holds dan");
    b
}

struct Rig {
    eve: Kp,
    dan: Kp,
    c: Line,
    b: Line,
    a: Line,
}

/// A (embeds B), B (embeds C), C (holds `dan`), and A's first commit by
/// `dan` built locally; nothing pushed.
async fn rig() -> Rig {
    let (alice, bob, eve, dan, erin) = (
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
    );
    let (c, c_pr) = c_with_dan(&eve, &dan).await;
    let (b, b_pr) = b_embedding(&bob, &c_pr, &c.state).await;
    let stand_in = b_holding(&bob, &dan).await;
    let mut a = a_embedding(&alice, &b_pr, &stand_in.state).await;
    a.commit(&dan, "key/create", &erin.tmb.to_b64(), Some(&erin), T0 + 20)
        .await
        .expect("dan signs for A against the stand-in");
    Rig { eve, dan, c, b, a }
}

fn assert_pushed(pushed: &Result<(), EngineError>, what: &str) {
    assert!(pushed.is_ok(), "{what}: {pushed:?}");
}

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

/// A line over a two-key genesis, so its PG is no PR it ever held (a
/// one-key principal's PG is its genesis key's PR).
async fn line_over(first: &Kp, second: &Kp) -> Line {
    let key = first.key().with_first_seen(T0);
    let mut state = Principal::implicit(key.clone()).await.expect("genesis");
    state
        .commit_genesis(
            &first.signer(),
            &[second.key().with_first_seen(T0)],
            T0,
            "cyphr.me",
        )
        .await
        .expect("genesis commit");
    let g = test_fixtures::bundle::last_commit_bundle(&state).expect("bundle");
    Line {
        genesis: Genesis::Disclosed(vec![key, second.key().with_first_seen(T0)]),
        id: test_fixtures::bundle::genesis_id(&g).expect("pg"),
        state,
        bundles: vec![g],
    }
}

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
