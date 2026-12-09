//! Chains and engines shared by the embedded-principal tests.

use cyphr::replay::WireBundle;
use cyphr::{Principal, PrincipalGenesis, Tip, Tracking};
use cyphr_storage::Genesis;
use cyphr_storage::blob::MemoryBlobStore;
use cyphr_storage::engine::{DerivedRoots, EngineError, StorageEngine};
use cyphr_storage::index::MemoryIndexer;
use test_fixtures::PushWire as _;
use test_fixtures::kit::Kp;

pub(crate) type Engine = StorageEngine<MemoryBlobStore, MemoryIndexer>;

pub(crate) const T0: i64 = 1_700_000_000;

/// A principal's chain as pushed: its genesis, its id, and the local core
/// state the next commit is built on.
pub(crate) struct Line {
    pub(crate) genesis: Genesis,
    pub(crate) id: PrincipalGenesis,
    pub(crate) state: Principal,
    pub(crate) bundles: Vec<WireBundle>,
}

impl Line {
    pub(crate) async fn new(first: &Kp) -> Self {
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
    pub(crate) async fn commit(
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

    pub(crate) async fn push(
        &self,
        engine: &Engine,
        bundle: &WireBundle,
    ) -> Result<(), EngineError> {
        engine
            .push_wire(&self.id, Some(self.genesis.clone()), bundle)
            .await
            .map(|_| ())
    }

    pub(crate) async fn push_all(&self, engine: &Engine) {
        for (i, bundle) in self.bundles.iter().enumerate() {
            self.push(engine, bundle)
                .await
                .unwrap_or_else(|e| panic!("commit {i} of {}: {e}", self.id));
        }
    }

    pub(crate) async fn roots(&self, engine: &Engine) -> DerivedRoots {
        engine
            .rederive_roots_with_genesis(&self.id, self.genesis.clone())
            .await
            .expect("roots")
    }
}

/// `signer` signs `typ` naming `id` (introducing `new`) and finalizes a
/// commit on `state`; the commit is returned, not yet pushed.
pub(crate) async fn commit_on(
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
pub(crate) async fn a_embedding(alice: &Kp, b_pr: &str, b: &Principal) -> Line {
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
pub(crate) async fn b_with_carol(bob: &Kp, carol: &Kp) -> (Line, String) {
    let mut b = Line::new(bob).await;
    let pr = b.state.pr_tagged().expect("pr");
    b.commit(bob, "key/create", &carol.tmb.to_b64(), Some(carol), T0 + 10)
        .await
        .expect("B creates carol");
    (b, pr)
}

/// The engine restarted over the same blobs: a rebuild from them alone.
pub(crate) async fn restart(blobs: &MemoryBlobStore) -> Engine {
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

pub(crate) async fn in_error(engine: &Engine, id: &PrincipalGenesis) -> bool {
    engine
        .assess(id)
        .await
        .expect("assess")
        .fork_point
        .is_some()
}

/// An engine over durable (fjall) commit logs, as the server runs: the only
/// kind that keeps a principal's verified state between uses.
pub(crate) type DurableEngine =
    StorageEngine<MemoryBlobStore, MemoryIndexer, cyphr_blob_fjall::storage_fjall::FjallStorage>;

pub(crate) async fn push(
    engine: &DurableEngine,
    line: &Line,
    bundle: &WireBundle,
) -> Result<(), EngineError> {
    engine
        .push_wire(&line.id, Some(line.genesis.clone()), bundle)
        .await
        .map(|_| ())
}

// ---- transitive embedding: A embeds B embeds C (SPEC 10.3) ----
/// C: `eve`'s genesis, then a commit creating `dan`. Returns the PR C held
/// after its genesis, the form B embeds.
pub(crate) async fn c_with_dan(eve: &Kp, dan: &Kp) -> (Line, String) {
    let mut c = Line::new(eve).await;
    let pr = c.state.pr_tagged().expect("pr");
    c.commit(eve, "key/create", &dan.tmb.to_b64(), Some(dan), T0 + 10)
        .await
        .expect("C creates dan");
    (c, pr)
}

/// B: `bob`'s genesis, then a commit embedding C. Returns B's genesis PR,
/// the form A embeds, and B's state follows C as pinned.
pub(crate) async fn b_embedding(bob: &Kp, c_pr: &str, c: &Principal) -> (Line, String) {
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
pub(crate) async fn b_holding(bob: &Kp, dan: &Kp) -> Line {
    let mut b = Line::new(bob).await;
    b.commit(bob, "key/create", &dan.tmb.to_b64(), Some(dan), T0 + 11)
        .await
        .expect("stand-in holds dan");
    b
}

pub(crate) struct Rig {
    pub(crate) eve: Kp,
    pub(crate) dan: Kp,
    pub(crate) c: Line,
    pub(crate) b: Line,
    pub(crate) a: Line,
}

/// A (embeds B), B (embeds C), C (holds `dan`), and A's first commit by
/// `dan` built locally; nothing pushed.
pub(crate) async fn rig() -> Rig {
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

pub(crate) fn assert_pushed(pushed: &Result<(), EngineError>, what: &str) {
    assert!(pushed.is_ok(), "{what}: {pushed:?}");
}

/// A line over a two-key genesis, so its PG is no PR it ever held (a
/// one-key principal's PG is its genesis key's PR).
pub(crate) async fn line_over(first: &Kp, second: &Kp) -> Line {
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
