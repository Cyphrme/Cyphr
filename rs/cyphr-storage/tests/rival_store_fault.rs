//! A store fault while a refused bundle is tried as a rival is the write's
//! error, not "this position does not verify": fork evidence is never
//! dropped without a word. Only a verification refusal moves to the next
//! position (`engine/branches.rs`, `retain_rival` and `retain_pair`
//! swallow every error of `follow_held`, `build_commit` and the staged
//! commit with `if let Ok`/`continue`).
//!
//! The seam is the fault-injecting indexer of `pulled_resync_fault.rs`,
//! failing the n-th `get_tip` read once armed. A rival signed through an
//! embedded principal B reads B's tip while it is tried at each position
//! (`follow_held` -> `held_tip`), the one store read inside the swallowed
//! calls; the sweep over `n` covers every `get_tip` of the whole write, so
//! the read inside the trial is among them.

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use cyphr::replay::WireBundle;
use cyphr::revoke::Cutoff;
use cyphr::state::TaggedDigest;
use cyphr::{Principal, PrincipalGenesis, Tip, Tracking};
use cyphr_storage::Genesis;
use cyphr_storage::blob::{Blake3Hash, MemoryBlobStore};
use cyphr_storage::engine::{EngineError, StorageEngine};
use cyphr_storage::index::{
    BranchRow, CommitRef, Death, DeriveToken, EntityRef, IndexableCommit, Indexer, IndexerError,
    IndexerWrite, MemoryIndexer, PrincipalSummary, ResyncRow, TipState,
};

const T0: i64 = 1_700_000_000;

/// Fails the `fault_at`-th `get_tip` counted from the start (0: never).
struct TipFaultAt {
    inner: MemoryIndexer,
    fault_at: Arc<AtomicUsize>,
    reads: AtomicUsize,
}

impl Indexer for TipFaultAt {
    fn get_tip(
        &self,
        id: &PrincipalGenesis,
    ) -> impl Future<Output = Result<Option<TipState>, IndexerError>> + Send {
        let n = self.reads.fetch_add(1, Ordering::SeqCst) + 1;
        let fail = n == self.fault_at.load(Ordering::SeqCst);
        let inner = self.inner.get_tip(id);
        async move {
            if fail {
                return Err(IndexerError::Backend("injected get_tip fault".into()));
            }
            inner.await
        }
    }

    fn is_pg_established(
        &self,
        id: &PrincipalGenesis,
    ) -> impl Future<Output = Result<bool, IndexerError>> + Send {
        self.inner.is_pg_established(id)
    }

    fn get_commit_chain(
        &self,
        id: &PrincipalGenesis,
        from: Option<u64>,
        to: Option<u64>,
    ) -> impl Future<Output = Result<Vec<CommitRef>, IndexerError>> + Send {
        self.inner.get_commit_chain(id, from, to)
    }

    fn resolve_digest(
        &self,
        d: &TaggedDigest,
    ) -> impl Future<Output = Result<Option<EntityRef>, IndexerError>> + Send {
        self.inner.resolve_digest(d)
    }

    fn is_blob_indexed(
        &self,
        h: &Blake3Hash,
    ) -> impl Future<Output = Result<bool, IndexerError>> + Send {
        self.inner.is_blob_indexed(h)
    }

    fn is_key_held(&self, t: &str) -> impl Future<Output = Result<bool, IndexerError>> + Send {
        self.inner.is_key_held(t)
    }

    fn key_holders(
        &self,
        thumbprint: &str,
    ) -> impl std::future::Future<
        Output = Result<Vec<cyphr::PrincipalGenesis>, cyphr_storage::index::IndexerError>,
    > + Send {
        self.inner.key_holders(thumbprint)
    }

    fn principals_after(
        &self,
        cursor: Option<&PrincipalGenesis>,
        limit: usize,
    ) -> impl Future<Output = Result<Vec<PrincipalSummary>, IndexerError>> + Send {
        self.inner.principals_after(cursor, limit)
    }

    fn branches(
        &self,
        id: &PrincipalGenesis,
    ) -> impl Future<Output = Result<Vec<BranchRow>, IndexerError>> + Send {
        self.inner.branches(id)
    }

    fn branch_count(
        &self,
        id: &PrincipalGenesis,
    ) -> impl Future<Output = Result<usize, IndexerError>> + Send {
        self.inner.branch_count(id)
    }

    fn cutoff(
        &self,
        t: &coz::Thumbprint,
    ) -> impl Future<Output = Result<Option<Death>, IndexerError>> + Send {
        self.inner.cutoff(t)
    }

    fn death_count(&self) -> impl Future<Output = Result<u64, IndexerError>> + Send {
        self.inner.death_count()
    }

    fn resyncs(
        &self,
        id: &PrincipalGenesis,
    ) -> impl Future<Output = Result<Vec<ResyncRow>, IndexerError>> + Send {
        self.inner.resyncs(id)
    }

    fn actions(
        &self,
        id: &cyphr::PrincipalGenesis,
    ) -> impl std::future::Future<
        Output = Result<Vec<cyphr_storage::blob::Blake3Hash>, cyphr_storage::index::IndexerError>,
    > + Send {
        self.inner.actions(id)
    }

    fn fork_records(
        &self,
        id: &cyphr::PrincipalGenesis,
    ) -> impl std::future::Future<
        Output = Result<Vec<cyphr_storage::blob::Blake3Hash>, cyphr_storage::index::IndexerError>,
    > + Send {
        self.inner.fork_records(id)
    }

    fn pin_of(
        &self,
        url: &str,
    ) -> impl std::future::Future<
        Output = Result<Option<cyphr_storage::index::PinRow>, cyphr_storage::index::IndexerError>,
    > + Send {
        self.inner.pin_of(url)
    }

    fn position_of(
        &self,
        id: &cyphr::PrincipalGenesis,
    ) -> impl std::future::Future<
        Output = Result<
            Option<cyphr_storage::index::PositionRow>,
            cyphr_storage::index::IndexerError,
        >,
    > + Send {
        self.inner.position_of(id)
    }
}

impl IndexerWrite for TipFaultAt {
    fn check_commit(
        &self,
        c: &IndexableCommit,
        t: &DeriveToken,
    ) -> impl Future<Output = Result<(), IndexerError>> + Send {
        self.inner.check_commit(c, t)
    }

    fn index_commit(
        &self,
        c: &IndexableCommit,
        t: &DeriveToken,
    ) -> impl Future<Output = Result<(), IndexerError>> + Send {
        self.inner.index_commit(c, t)
    }

    fn replace_chain_from(
        &self,
        id: &PrincipalGenesis,
        sequence: u64,
        commits: &[IndexableCommit],
        t: &DeriveToken,
    ) -> impl Future<Output = Result<(), IndexerError>> + Send {
        self.inner.replace_chain_from(id, sequence, commits, t)
    }

    fn clear(&self, t: &DeriveToken) -> impl Future<Output = Result<(), IndexerError>> + Send {
        self.inner.clear(t)
    }

    fn set_quarantined(
        &self,
        m: &[(Blake3Hash, String)],
        t: &DeriveToken,
    ) -> impl Future<Output = Result<(), IndexerError>> + Send {
        self.inner.set_quarantined(m, t)
    }

    fn quarantined(
        &self,
    ) -> impl Future<Output = Result<Vec<(Blake3Hash, String)>, IndexerError>> + Send {
        self.inner.quarantined()
    }

    fn keep_branch(
        &self,
        id: &PrincipalGenesis,
        row: &BranchRow,
        t: &DeriveToken,
    ) -> impl Future<Output = Result<(), IndexerError>> + Send {
        self.inner.keep_branch(id, row, t)
    }

    fn drop_branch(
        &self,
        id: &PrincipalGenesis,
        commit: &TaggedDigest,
        t: &DeriveToken,
    ) -> impl Future<Output = Result<(), IndexerError>> + Send {
        self.inner.drop_branch(id, commit, t)
    }

    fn note_death(
        &self,
        tmb: &coz::Thumbprint,
        cutoff: Cutoff,
        record: Blake3Hash,
        t: &DeriveToken,
    ) -> impl Future<Output = Result<(), IndexerError>> + Send {
        self.inner.note_death(tmb, cutoff, record, t)
    }

    fn keep_resync(
        &self,
        id: &PrincipalGenesis,
        row: &ResyncRow,
        t: &DeriveToken,
    ) -> impl Future<Output = Result<(), IndexerError>> + Send {
        self.inner.keep_resync(id, row, t)
    }

    fn keep_action(
        &self,
        id: &cyphr::PrincipalGenesis,
        manifest: &cyphr_storage::blob::Blake3Hash,
        entries: &[(String, cyphr_storage::index::EntityRef)],
        token: &cyphr_storage::index::DeriveToken,
    ) -> impl std::future::Future<Output = Result<(), cyphr_storage::index::IndexerError>> + Send
    {
        self.inner.keep_action(id, manifest, entries, token)
    }

    fn keep_fork_record(
        &self,
        id: &cyphr::PrincipalGenesis,
        record: &cyphr_storage::blob::Blake3Hash,
        token: &cyphr_storage::index::DeriveToken,
    ) -> impl std::future::Future<Output = Result<(), cyphr_storage::index::IndexerError>> + Send
    {
        self.inner.keep_fork_record(id, record, token)
    }

    fn keep_pin(
        &self,
        url: &str,
        row: &cyphr_storage::index::PinRow,
        token: &cyphr_storage::index::DeriveToken,
    ) -> impl std::future::Future<Output = Result<(), cyphr_storage::index::IndexerError>> + Send
    {
        self.inner.keep_pin(url, row, token)
    }

    fn keep_position(
        &self,
        id: &cyphr::PrincipalGenesis,
        row: &cyphr_storage::index::PositionRow,
        token: &cyphr_storage::index::DeriveToken,
    ) -> impl std::future::Future<Output = Result<(), cyphr_storage::index::IndexerError>> + Send
    {
        self.inner.keep_position(id, row, token)
    }
}

type Engine = StorageEngine<MemoryBlobStore, TipFaultAt>;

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

/// `signer` signs `typ` naming `id` (introducing `new`) and finalizes a
/// commit on `state`; the commit is returned, not yet pushed.
async fn commit_on(
    state: &mut Principal,
    signer: &Kp,
    typ: &str,
    id: &str,
    new: Option<&Kp>,
    now: i64,
) -> WireBundle {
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
    scope
        .verify_and_apply(&pay, &sig, czd, new.map(|k| k.key(now)))
        .expect("applies");
    scope
        .finalize_with_software(&signer.signer(), now, "cyphr.me")
        .await
        .expect("finalizes");
    test_fixtures::bundle::last_commit_bundle(state).expect("bundle")
}

/// A chain as pushed: its genesis, its id, the bundles in order.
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

    async fn commit(&mut self, signer: &Kp, id: &str, new: Option<&Kp>, typ: &str, now: i64) {
        let bundle = commit_on(&mut self.state, signer, typ, id, new, now).await;
        self.bundles.push(bundle);
    }

    async fn push(&self, engine: &Engine, bundle: &WireBundle) -> Result<(), EngineError> {
        engine
            .submit_commit(&self.id, Some(self.genesis.clone()), bundle)
            .await
            .map(|_| ())
    }

    async fn push_all(&self, engine: &Engine) {
        for bundle in &self.bundles {
            self.push(engine, bundle).await.expect("honest chain");
        }
    }
}

struct World {
    engine: Engine,
    a: Line,
    rival: WireBundle,
    fault_at: Arc<AtomicUsize>,
}

/// A, which embeds B and takes a commit signed through B's key `carol`, a
/// rival to that commit signed by `carol` too, and an engine holding both
/// principals; the fault is armed only after the honest chains are in.
async fn world() -> World {
    let (alice, bob, carol, dave, erin) = (kp(), kp(), kp(), kp(), kp());
    let mut b = Line::new(&bob).await;
    let b_pr = b.state.pr_tagged().expect("pr");
    b.commit(
        &bob,
        &carol.tmb.to_b64(),
        Some(&carol),
        "key/create",
        T0 + 10,
    )
    .await;
    let mut a = Line::new(&alice).await;
    a.commit(&alice, &b_pr, None, "AT/KT/nonce/create", T0 + 1)
        .await;
    a.state
        .reveal_embedded(&b_pr, Tracking::Pin(Box::new(Tip::new(&b.state, T0 + 100))))
        .expect("reveal B");
    let mut other = a.state.fork().await.expect("fork");
    a.commit(
        &carol,
        &dave.tmb.to_b64(),
        Some(&dave),
        "key/create",
        T0 + 20,
    )
    .await;
    let rival = commit_on(
        &mut other,
        &carol,
        "key/create",
        &erin.tmb.to_b64(),
        Some(&erin),
        T0 + 21,
    )
    .await;
    let fault_at = Arc::new(AtomicUsize::new(0));
    let engine = StorageEngine::new(
        MemoryBlobStore::new(),
        TipFaultAt {
            inner: MemoryIndexer::new(),
            fault_at: fault_at.clone(),
            reads: AtomicUsize::new(0),
        },
    );
    b.push_all(&engine).await;
    a.push_all(&engine).await;
    World {
        engine,
        a,
        rival,
        fault_at,
    }
}

async fn in_error(engine: &Engine, id: &PrincipalGenesis) -> bool {
    engine
        .assess(id)
        .await
        .expect("assess")
        .fork_point
        .is_some()
}

/// Offer the rival with the `n`-th `get_tip` read from now failing (0:
/// none). The answer, and how many reads the write made.
async fn offer(w: &World, n: usize) -> (Result<(), EngineError>, usize) {
    let base = w.engine.indexer().reads.load(Ordering::SeqCst);
    w.fault_at
        .store(if n == 0 { 0 } else { base + n }, Ordering::SeqCst);
    let answer = w.a.push(&w.engine, &w.rival).await;
    let reads = w.engine.indexer().reads.load(Ordering::SeqCst) - base;
    w.fault_at.store(0, Ordering::SeqCst);
    (answer, reads)
}

/// Control: without a fault the rival is refused as the fork it is, and
/// kept as evidence (A is in Error).
#[tokio::test]
async fn a_rival_through_b_is_kept_without_a_fault() {
    let w = world().await;
    let (answer, reads) = offer(&w, 0).await;
    assert!(answer.is_err(), "a rival is refused as the tip");
    assert!(in_error(&w.engine, &w.a.id).await, "and kept as evidence");
    assert!(
        reads > 0,
        "the write reads tips, so there is a read to fail"
    );
}

/// Whichever `get_tip` read fails, the write answers with the store's
/// fault or keeps the rival: it never answers the fork refusal and drops
/// the evidence. Offered again without the fault, the rival is kept.
#[tokio::test]
async fn a_store_fault_while_a_rival_is_tried_is_never_swallowed() {
    let reads = {
        let w = world().await;
        offer(&w, 0).await.1
    };
    for n in 1..=reads {
        let w = world().await;
        let (answer, _) = offer(&w, n).await;
        let faulted = matches!(&answer, Err(e) if e.is_store_fault());
        let kept = in_error(&w.engine, &w.a.id).await;
        assert!(
            faulted || kept,
            "a fault at get_tip read {n} of {reads} vanished: answered {answer:?}, rival dropped"
        );
        if faulted {
            let (again, _) = offer(&w, 0).await;
            assert!(again.is_err(), "a rival is refused as the tip");
            assert!(
                in_error(&w.engine, &w.a.id).await,
                "after the fault at read {n}, the same rival offered again is not kept"
            );
        }
    }
}
