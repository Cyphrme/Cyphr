//! Transitive embedding through the storage engine (SPEC 10.3, 10.5, 10.7):
//! A embeds B, B embeds C, and a key `dan` of C signs for A. Each hop is
//! judged against the tip the engine holds of that principal at admission
//! (C's current tip, never the state B pinned of it), and the path is
//! recorded so a restart or a rebuild from blobs reaches what admission
//! reached (I1).
//!
//! A's commit by `dan` is built against a stand-in B that holds `dan`
//! directly and shares the real B's genesis PR (so A's embedding names a
//! PR both hold); the commit's bytes do not record how the signer was
//! reached, so the engine, which holds the real B and C, is the judge.

use cyphr::replay::WireBundle;
use cyphr::{Principal, PrincipalGenesis, Tip, Tracking};
use cyphr_storage::Genesis;
use cyphr_storage::blob::MemoryBlobStore;
use cyphr_storage::engine::{DerivedRoots, EngineError, StorageEngine};
use cyphr_storage::index::MemoryIndexer;

type Engine = StorageEngine<MemoryBlobStore, MemoryIndexer>;

const T0: i64 = 1_700_000_000;

struct Kp {
    kp: coz::KeyPair,
    tmb: coz::Thumbprint,
}

fn kp() -> Kp {
    let kp = coz::Alg::Ed25519.generate_keypair();
    let tmb = kp
        .alg
        .compute_thumbprint(&kp.pub_bytes)
        .expect("ed25519 thumbprint");
    Kp { kp, tmb }
}

impl Kp {
    fn signer(&self) -> cyphr::signer::SoftwareSigner {
        cyphr::signer::SoftwareSigner::new(
            self.kp.alg.name(),
            &self.kp.prv_bytes,
            &self.kp.pub_bytes,
            &self.tmb,
        )
    }

    fn key(&self, first_seen: i64) -> cyphr::Key {
        cyphr::Key::new(
            self.kp.alg.name().to_string(),
            self.tmb.clone(),
            self.kp.pub_bytes.clone(),
        )
        .expect("key binds its tmb")
        .with_first_seen(first_seen)
    }
}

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
        let key = first.key(T0);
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
            .submit_commit(&self.id, Some(self.genesis.clone()), bundle)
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
    let alg = signer.kp.alg.name();
    let pay = serde_json::to_vec(&serde_json::json!({
        "alg": alg, "id": id, "now": now,
        "tmb": signer.tmb.to_b64(), "typ": format!("cyphr.me/cyphr/{typ}"),
    }))
    .expect("pay");
    let (sig, cad) =
        coz::sign_json(&pay, alg, &signer.kp.prv_bytes, &signer.kp.pub_bytes).expect("sign");
    let czd = coz::czd_for_alg(&cad, &sig, alg).expect("czd");
    let mut scope = state.begin_commit();
    scope.verify_and_apply(&pay, &sig, czd, new.map(|k| k.key(now)))?;
    scope
        .finalize_with_software(&signer.signer(), now, "cyphr.me")
        .await?;
    Ok(test_fixtures::bundle::last_commit_bundle(state).expect("bundle"))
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
    let (alice, bob, eve, dan, erin) = (kp(), kp(), kp(), kp(), kp());
    let (c, c_pr) = c_with_dan(&eve, &dan).await;
    let (b, b_pr) = b_embedding(&bob, &c_pr, &c.state).await;
    let stand_in = b_holding(&bob, &dan).await;
    let mut a = a_embedding(&alice, &b_pr, &stand_in.state).await;
    a.commit(&dan, "key/create", &erin.tmb.to_b64(), Some(&erin), T0 + 20)
        .await
        .expect("dan signs for A against the stand-in");
    Rig { eve, dan, c, b, a }
}

async fn in_error(engine: &Engine, id: &PrincipalGenesis) -> bool {
    engine
        .assess(id)
        .await
        .expect("assess")
        .fork_point
        .is_some()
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
    let frank = kp();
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
    let frank = kp();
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

    let (x, y) = (kp(), kp());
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
    let (alice, bob, eve, dan, erin) = (kp(), kp(), kp(), kp(), kp());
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
    let key = first.key(T0);
    let mut state = Principal::implicit(key.clone()).await.expect("genesis");
    state
        .commit_genesis(&first.signer(), &[second.key(T0)], T0, "cyphr.me")
        .await
        .expect("genesis commit");
    let g = test_fixtures::bundle::last_commit_bundle(&state).expect("bundle");
    Line {
        genesis: Genesis::Disclosed(vec![key, second.key(T0)]),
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
        let (alice, bob, carol, erin) = (kp(), kp(), kp(), kp());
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
