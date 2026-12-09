//! Pinned embedded states: read counts and survival of reorganizations.

use cyphr::replay::WireBundle;
use cyphr::{Tip, Tracking};
use cyphr_storage::blob::MemoryBlobStore;
use cyphr_storage::engine::{DerivedRoots, EngineError, StorageEngine};
use cyphr_storage::index::MemoryIndexer;
use test_fixtures::PushWire as _;
use test_fixtures::kit::Kp;

use crate::support::{Engine, Line, T0, a_embedding, b_with_carol, commit_on, in_error, restart};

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
