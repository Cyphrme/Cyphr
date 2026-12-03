//! Commit finalization over multi-algorithm principals and failing storage.
//!
//! - `matches_arrow_*`: the arrow a closing signer builds (the multi-variant
//!   fold when the closing key's algorithm is not among the pre-commit
//!   root's variants, and the sole-key algorithm change) is accepted by the
//!   independent `matches_arrow` check, which recomputes it.
//! - `finalize_failure_*`: a storage failure inside `finalize` leaves the
//!   live principal as it was.

use coz::base64ct::Encoding;
use cyphr::signer::SoftwareSigner;
use cyphr::{Key, Principal};
use serde_json::json;

// ========================================================================
// matches_arrow / arrow_component_bytes multi-variant fold symmetry
// ========================================================================

fn fold_pool() -> test_fixtures::Pool {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("should have rs/ parent")
        .parent()
        .expect("should have repo root parent")
        .join("tests")
        .join("keys")
        .join("pool.toml");
    test_fixtures::Pool::load(&path).expect("failed to load pool.toml")
}

fn fold_pool_key<'p>(pool: &'p test_fixtures::Pool, name: &str) -> &'p test_fixtures::PoolKey {
    pool.get(name)
        .unwrap_or_else(|| panic!("pool key '{}' not found", name))
}

fn fold_domain_key(pk: &test_fixtures::PoolKey) -> Key {
    let pub_bytes = coz::base64ct::Base64UrlUnpadded::decode_vec(&pk.pub_key)
        .expect("invalid pool pub key base64");
    let tmb = pk.compute_tmb().expect("failed to compute tmb");
    Key::new(pk.alg.clone(), tmb, pub_bytes).expect("key binds its tmb")
}

fn fold_signer(pk: &test_fixtures::PoolKey) -> SoftwareSigner {
    let pub_bytes = coz::base64ct::Base64UrlUnpadded::decode_vec(&pk.pub_key).expect("pool pub b64");
    SoftwareSigner::new(
        &pk.alg,
        &fold_prv_bytes(pk),
        &pub_bytes,
        &pk.compute_tmb().expect("tmb"),
    )
}

fn fold_prv_bytes(pk: &test_fixtures::PoolKey) -> Vec<u8> {
    let prv_b64 = pk
        .prv
        .as_ref()
        .unwrap_or_else(|| panic!("pool key '{}' has no private key material", pk.name));
    coz::base64ct::Base64UrlUnpadded::decode_vec(prv_b64).expect("invalid pool prv base64")
}

fn fold_signed_key_create(
    signer: &test_fixtures::PoolKey,
    signer_tmb_b64: &str,
    target: &test_fixtures::PoolKey,
    now: i64,
) -> (Vec<u8>, Vec<u8>, coz::Czd) {
    let target_tmb_b64 = target.compute_tmb_b64().expect("target tmb b64");

    let mut pay = serde_json::Map::new();
    pay.insert("alg".to_string(), json!(signer.alg));
    pay.insert("id".to_string(), json!(target_tmb_b64));
    pay.insert("now".to_string(), json!(now));
    pay.insert("tmb".to_string(), json!(signer_tmb_b64));
    pay.insert("typ".to_string(), json!("cyphr.me/cyphr/key/create"));
    let mut pay_obj = serde_json::Value::Object(pay);
    pay_obj.as_object_mut().expect("object").sort_keys();
    let pay_vec = serde_json::to_vec(&pay_obj).expect("serialize key/create pay");

    let prv_bytes = fold_prv_bytes(signer);
    let pub_bytes = coz::base64ct::Base64UrlUnpadded::decode_vec(&signer.pub_key)
        .expect("signer pub base64");
    let (sig, cad) = coz::sign_json(&pay_vec, &signer.alg, &prv_bytes, &pub_bytes)
        .expect("sign_json should support pool algorithm");
    let czd = coz::czd_for_alg(&cad, &sig, &signer.alg)
        .expect("czd_for_alg should support pool algorithm");
    (pay_vec, sig, czd)
}

/// Regression test for the arrow-fold/matches_arrow symmetry fix: a
/// principal with two active algorithms (SHA-256, SHA-512) adds an
/// ES384 key that signs the commit's `commit/create` itself (a commit's
/// closing signer is active after the commit's transactions). The
/// pre-commit PR then has two variants, neither the SHA-384 signer's,
/// forcing `arrow_component_bytes`' multi-variant fold branch.
/// `finalize_with_software` (construction) must succeed, and
/// `matches_arrow` (independent verification) must accept the resulting
/// arrow via the same fallback.
#[tokio::test]
async fn matches_arrow_accepts_multi_variant_fold() {
    let pool = fold_pool();
    let genesis = fold_pool_key(&pool, "golden");
    let diana = fold_pool_key(&pool, "diana_es384");
    let eve = fold_pool_key(&pool, "eve_ed25519");

    let genesis_tmb_b64 = genesis.compute_tmb_b64().expect("genesis tmb b64");
    let genesis_tmb = genesis.compute_tmb().expect("genesis tmb");
    let now = 1_700_000_000i64;

    let mut principal = Principal::implicit(fold_domain_key(genesis))
        .await
        .expect("genesis principal");
    principal
        .commit_genesis(&fold_signer(genesis), &[], now - 10, "cyphr.me")
        .await
        .expect("genesis commit");
    let mut scope = principal.begin_commit();

    let (pay2, sig2, czd2) = fold_signed_key_create(genesis, &genesis_tmb_b64, eve, now);
    scope
        .verify_and_apply(&pay2, &sig2, czd2, Some(fold_domain_key(eve)))
        .expect("eve key/create should apply");

    let genesis_prv = fold_prv_bytes(genesis);
    let genesis_pub = coz::base64ct::Base64UrlUnpadded::decode_vec(&genesis.pub_key)
        .expect("genesis pub base64");
    scope
        .finalize_with_software(
            &SoftwareSigner::new(&genesis.alg, &genesis_prv, &genesis_pub, &genesis_tmb),
            now + 1,
            "cyphr.me",
        )
        .await
        .expect("commit1 (key create) should finalize");

    // Clone post-commit1 state so both branches replay the identical
    // key/create bytes onto byte-identical starting states, the same
    // technique properties.rs uses to keep a/b in lockstep without
    // re-signing (ECDSA signing is randomized per call).
    let mut principal_b = principal.fork().await.expect("fork");

    let diana_tmb = diana.compute_tmb().expect("diana tmb");
    let (pay3, sig3, czd3) = fold_signed_key_create(genesis, &genesis_tmb_b64, diana, now + 2);

    let mut scope_a = principal.begin_commit();
    scope_a
        .verify_and_apply(&pay3, &sig3, czd3.clone(), Some(fold_domain_key(diana)))
        .expect("diana key/create should apply to scope_a");
    let mut scope_b = principal_b.begin_commit();
    scope_b
        .verify_and_apply(&pay3, &sig3, czd3, Some(fold_domain_key(diana)))
        .expect("diana key/create should apply to scope_b");

    let diana_prv = fold_prv_bytes(diana);
    let diana_pub =
        coz::base64ct::Base64UrlUnpadded::decode_vec(&diana.pub_key).expect("diana pub base64");
    let commit2 = scope_a
        .finalize_with_software(
            &SoftwareSigner::new(&diana.alg, &diana_prv, &diana_pub, &diana_tmb),
            now + 3,
            "cyphr.me",
        )
        .await
        .expect("diana-closed commit should finalize via the multi-variant fold");
    let genuine_arrow = commit2
        .commit_tx()
        .0
        .last()
        .expect("commit tx should carry at least one coz")
        .arrow()
        .expect("commit/create coz should carry an arrow")
        .clone();

    assert!(
        scope_b.matches_arrow(&genuine_arrow).await,
        "matches_arrow must accept a genuinely fallback-constructed (multi-variant fold) arrow"
    );
}

fn fold_signed_key_replace(
    signer: &test_fixtures::PoolKey,
    signer_tmb_b64: &str,
    target: &test_fixtures::PoolKey,
    now: i64,
) -> (Vec<u8>, Vec<u8>, coz::Czd) {
    let target_tmb_b64 = target.compute_tmb_b64().expect("target tmb b64");

    let mut pay = serde_json::Map::new();
    pay.insert("alg".to_string(), json!(signer.alg));
    pay.insert("id".to_string(), json!(target_tmb_b64));
    pay.insert("now".to_string(), json!(now));
    pay.insert("tmb".to_string(), json!(signer_tmb_b64));
    pay.insert("typ".to_string(), json!("cyphr.me/cyphr/key/replace"));
    let mut pay_obj = serde_json::Value::Object(pay);
    pay_obj.as_object_mut().expect("object").sort_keys();
    let pay_vec = serde_json::to_vec(&pay_obj).expect("serialize key/replace pay");

    let prv_bytes = fold_prv_bytes(signer);
    let pub_bytes = coz::base64ct::Base64UrlUnpadded::decode_vec(&signer.pub_key)
        .expect("signer pub base64");
    let (sig, cad) = coz::sign_json(&pay_vec, &signer.alg, &prv_bytes, &pub_bytes)
        .expect("sign_json should support pool algorithm");
    let czd = coz::czd_for_alg(&cad, &sig, &signer.alg)
        .expect("czd_for_alg should support pool algorithm");
    (pay_vec, sig, czd)
}

/// Pinning test for `arrow_component_bytes`' single-variant genesis-
/// promotion branch -- the branch the multi-variant fold test above
/// never exercises. Behavior is normatively settled by SPEC.md §2.2.10
/// (Singleton Promotion) and docs/specs/state-tree.md's [conversion]
/// clause (a sole variant's raw bytes are returned for any requested
/// algorithm); this test pins it, it does not choose it.
///
/// A sole-key principal (one active ES384 key => one SHA-384 variant)
/// does key/replace to an ES256 key (=> one SHA-256 variant), leaving
/// pre (state before, only SHA-384) and fwd SR (state after, only
/// SHA-256) with ZERO shared hash algorithms at arrow-computation time.
/// The new key closes the commit, so the arrow is over SHA-256; the pre
/// side has no SHA-256 variant and len==1, so genesis promotion returns
/// its lone SHA-384 variant for the requested SHA-256.
/// `finalize_with_software` (construction) and `matches_arrow` (independent
/// verification) MUST agree. This is the scenario behind forge issue #51.
#[tokio::test]
async fn matches_arrow_accepts_sole_key_algorithm_change() {
    let pool = fold_pool();
    let old_key = fold_pool_key(&pool, "diana_es384"); // ES384 -> SHA-384
    let new_key = fold_pool_key(&pool, "golden"); // ES256 -> SHA-256

    let old_tmb_b64 = old_key.compute_tmb_b64().expect("old tmb b64");
    let now = 1_700_000_000i64;

    // Sole-key genesis on the ES384 key.
    let mut principal = Principal::implicit(fold_domain_key(old_key))
        .await
        .expect("genesis principal");
    principal
        .commit_genesis(&fold_signer(old_key), &[], now - 10, "cyphr.me")
        .await
        .expect("genesis commit");

    // Sign the ES384 -> ES256 key/replace ONCE; replay the identical
    // bytes onto a byte-identical clone so production (scope_a) and
    // verification (scope_b) start from the same state (ECDSA signing
    // is randomized per call).
    let (pay, sig, czd) = fold_signed_key_replace(old_key, &old_tmb_b64, new_key, now);

    let mut principal_b = principal.fork().await.expect("fork");

    let mut scope_a = principal.begin_commit();
    scope_a
        .verify_and_apply(&pay, &sig, czd.clone(), Some(fold_domain_key(new_key)))
        .expect("key/replace should apply to scope_a");
    let mut scope_b = principal_b.begin_commit();
    scope_b
        .verify_and_apply(&pay, &sig, czd, Some(fold_domain_key(new_key)))
        .expect("key/replace should apply to scope_b");

    // The new (ES256) key finalizes the commit that replaced the old
    // one: a key the commit retired signs nothing after it, its own
    // `commit/create` included.
    let new_prv = fold_prv_bytes(new_key);
    let new_pub =
        coz::base64ct::Base64UrlUnpadded::decode_vec(&new_key.pub_key).expect("new pub base64");
    let new_tmb = new_key.compute_tmb().expect("new tmb");
    let commit = scope_a
        .finalize_with_software(
            &SoftwareSigner::new(&new_key.alg, &new_prv, &new_pub, &new_tmb),
            now + 1,
            "cyphr.me",
        )
        .await
        .expect("sole-key algorithm-change commit should finalize via genesis promotion");
    let genuine_arrow = commit
        .commit_tx()
        .0
        .last()
        .expect("commit tx should carry at least one coz")
        .arrow()
        .expect("commit/create coz should carry an arrow")
        .clone();

    assert!(
        scope_b.matches_arrow(&genuine_arrow).await,
        "matches_arrow must accept a sole-key algorithm-change arrow built via genesis \
         promotion (zero shared algorithms)"
    );
}

// ========================================================================
// finalize() state-ordering (GitHub issue #77): a stage_commit failure
// must never leave the live principal reflecting projected mutations that
// were never durably recorded.
// ========================================================================

/// Storage double that delegates to a real in-memory backend until
/// armed, then fails every operation. Genesis setup (and any mutation
/// apply, which never touches storage) succeeds normally; arming right
/// before `finalize`/`finalize_with_software` isolates the injected
/// failure to `stage_commit`'s own durable-write path.
#[derive(Debug)]
struct ToggledFailureStorage {
    inner: cyphr::eml::MemoryStorage,
    armed: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

#[derive(Debug)]
struct InjectedFinalizeFailure;

impl std::fmt::Display for InjectedFinalizeFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "injected commit failure")
    }
}

impl std::error::Error for InjectedFinalizeFailure {}

impl ToggledFailureStorage {
    fn new() -> (Self, std::sync::Arc<std::sync::atomic::AtomicBool>) {
        let armed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        (
            Self {
                inner: cyphr::eml::MemoryStorage::new(),
                armed: armed.clone(),
            },
            armed,
        )
    }

    fn check(&self) -> Result<(), InjectedFinalizeFailure> {
        if self.armed.load(std::sync::atomic::Ordering::SeqCst) {
            Err(InjectedFinalizeFailure)
        } else {
            Ok(())
        }
    }
}

impl cyphr::eml::Storage for ToggledFailureStorage {
    type Error = InjectedFinalizeFailure;

    async fn get_leaf(&self, index: u64) -> Result<Vec<u8>, Self::Error> {
        self.check()?;
        self.inner
            .get_leaf(index)
            .await
            .map_err(|_| InjectedFinalizeFailure)
    }

    async fn len(&self) -> Result<u64, Self::Error> {
        self.check()?;
        self.inner.len().await.map_err(|_| InjectedFinalizeFailure)
    }

    async fn get_node(
        &self,
        alg_id: u64,
        left: u64,
        height: u32,
    ) -> Result<Option<Vec<u8>>, Self::Error> {
        self.check()?;
        self.inner
            .get_node(alg_id, left, height)
            .await
            .map_err(|_| InjectedFinalizeFailure)
    }

    async fn load_algorithm_metas(&self) -> Result<cyphr::eml::AlgorithmMetas, Self::Error> {
        self.check()?;
        self.inner
            .load_algorithm_metas()
            .await
            .map_err(|_| InjectedFinalizeFailure)
    }

    async fn append_count(&self) -> Result<u64, Self::Error> {
        self.check()?;
        self.inner
            .append_count()
            .await
            .map_err(|_| InjectedFinalizeFailure)
    }

    async fn get_keyed(&self, key: &[u8]) -> Result<Option<Vec<u8>>, Self::Error> {
        self.check()?;
        self.inner
            .get_keyed(key)
            .await
            .map_err(|_| InjectedFinalizeFailure)
    }

    async fn apply(&mut self, ops: &[cyphr::eml::WriteOp<'_>]) -> Result<(), Self::Error> {
        self.check()?;
        self.inner
            .apply(ops)
            .await
            .map_err(|_| InjectedFinalizeFailure)
    }
}

/// Regression test for GitHub issue #77: a `stage_commit` failure must
/// never leave the live principal reflecting projected mutations that
/// were never durably recorded. A deleted principal's closing commit is
/// the case that once leaked: the `principal/delete` it applied stayed set.
#[tokio::test]
async fn finalize_failure_leaves_principal_unmutated() {
    let pool = fold_pool();
    let genesis = fold_pool_key(&pool, "golden");
    let genesis_tmb_b64 = genesis.compute_tmb_b64().expect("genesis tmb b64");
    let genesis_tmb = genesis.compute_tmb().expect("genesis tmb");
    let now = 1_700_000_000i64;

    let (storage, armed) = ToggledFailureStorage::new();
    let mut principal = Principal::open(fold_domain_key(genesis), storage)
        .await
        .expect("genesis principal");
    principal
        .commit_genesis(&fold_signer(genesis), &[], now - 10, "cyphr.me")
        .await
        .expect("genesis commit");

    // Snapshot observable pre-commit state to compare against after the
    // injected failure.
    let pr_before = principal.pr().clone();
    assert!(
        !principal.is_deleted(),
        "fresh principal must not be deleted"
    );

    // Sign a real principal/delete targeting the genesis PR.
    let id_tagged = pr_before
        .0
        .tagged_first()
        .expect("pr should have at least one variant")
        .to_string();
    let mut pay = serde_json::Map::new();
    pay.insert("alg".to_string(), json!(genesis.alg));
    pay.insert("id".to_string(), json!(id_tagged));
    pay.insert("now".to_string(), json!(now));
    pay.insert("tmb".to_string(), json!(genesis_tmb_b64));
    pay.insert("typ".to_string(), json!("cyphr.me/cyphr/principal/delete"));
    let mut pay_obj = serde_json::Value::Object(pay);
    pay_obj.as_object_mut().expect("object").sort_keys();
    let pay_vec = serde_json::to_vec(&pay_obj).expect("serialize principal/delete pay");

    let prv_bytes = fold_prv_bytes(genesis);
    let pub_bytes = coz::base64ct::Base64UrlUnpadded::decode_vec(&genesis.pub_key)
        .expect("genesis pub base64");
    let (sig, cad) = coz::sign_json(&pay_vec, &genesis.alg, &prv_bytes, &pub_bytes)
        .expect("sign_json should support pool algorithm");
    let czd = coz::czd_for_alg(&cad, &sig, &genesis.alg)
        .expect("czd_for_alg should support pool algorithm");

    let mut scope = principal.begin_commit();
    scope
        .verify_and_apply(&pay_vec, &sig, czd, None)
        .expect("principal/delete should apply");

    // Arm the storage failure only now: genesis setup and the mutation
    // apply above never touch storage, so this isolates the injected
    // failure to stage_commit's own durable-write path.
    armed.store(true, std::sync::atomic::Ordering::SeqCst);

    let signer = SoftwareSigner::new(&genesis.alg, &prv_bytes, &pub_bytes, &genesis_tmb);
    let result = scope
        .finalize_with_software(&signer, now + 1, "cyphr.me")
        .await;

    assert!(
        result.is_err(),
        "finalize_with_software must surface the injected storage failure"
    );
    assert_eq!(
        principal.pr(),
        &pr_before,
        "a failed finalize must not advance the live principal's PR"
    );
    assert!(
        !principal.is_deleted(),
        "a failed finalize must not leave `deleted` set on the live principal (GitHub issue \
         #77)"
    );
}

