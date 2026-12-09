//! The shared storage-engine rig for the fork-rule tests: a principal with
//! one genesis key and a canonical chain, lines of rival commits over any
//! state of it, and engines fed from them. Integration tests are separate
//! crates, so each pulls this in with `mod common;`; each uses a subset,
//! so `dead_code` is allowed once here.
#![allow(dead_code)]

use cyphr::replay::WireBundle;
use cyphr_storage::Genesis;
use cyphr_storage::blob::MemoryBlobStore;
use cyphr_storage::engine::{Consensus, EngineError, StorageEngine};
use cyphr_storage::index::MemoryIndexer;
use test_fixtures::PushWire as _;
pub use test_fixtures::kit::Kp;

pub const NOW: i64 = 1_700_500_000;

/// The engine's `note_revoke` and `submit_resync` fed the JSON
/// envelopes these tests build: each is parsed by the core's own reader
/// first, as a server route does, so what the tests hand the engine is
/// what a caller would.
#[allow(async_fn_in_trait)]
pub trait EngineJson {
    async fn record_revoke_json(
        &self,
        envelope: &serde_json::Value,
        wrt: i64,
    ) -> Result<(), EngineError>;

    async fn submit_resync_json(
        &self,
        principal_id: &cyphr::PrincipalGenesis,
        pop: &serde_json::Value,
        line: &[WireBundle],
    ) -> Result<cyphr_storage::engine::ResyncReceipt, EngineError>;
}

impl<B, I, S> EngineJson for StorageEngine<B, I, S>
where
    B: cyphr_storage::blob::BlobStore,
    I: cyphr_storage::index::Indexer + cyphr_storage::index::IndexerWrite,
    S: cyphr::eml::Storage,
{
    async fn record_revoke_json(
        &self,
        envelope: &serde_json::Value,
        wrt: i64,
    ) -> Result<(), EngineError> {
        let bytes = serde_json::to_vec(envelope).expect("an envelope serializes");
        let revoke = cyphr::revoke::parse_naked_revoke(&bytes)
            .and_then(cyphr::revoke::ParsedRevoke::verify)
            .map_err(|e| EngineError::InvalidInput(e.to_string()))?;
        self.note_revoke(revoke.tmb(), &bytes, cyphr::revoke::Cutoff(wrt))
            .await
    }

    async fn submit_resync_json(
        &self,
        principal_id: &cyphr::PrincipalGenesis,
        pop: &serde_json::Value,
        line: &[WireBundle],
    ) -> Result<cyphr_storage::engine::ResyncReceipt, EngineError> {
        let bytes = serde_json::to_vec(pop).expect("a proof serializes");
        let resync = cyphr::resync::parse_resync(&bytes)
            .map_err(|e| EngineError::InvalidInput(e.to_string()))?;
        let line = line
            .iter()
            .map(|b| b.decode_commit().map_err(EngineError::from))
            .collect::<Result<Vec<_>, _>>()?;
        self.submit_resync(principal_id, &resync, &line).await
    }
}

pub type Engine = StorageEngine<MemoryBlobStore, MemoryIndexer>;

/// `signer` creates `new` at `now` and finalizes the commit itself.
pub async fn create_key(p: &mut cyphr::Principal, signer: &Kp, new: &Kp, now: i64) {
    let pay = serde_json::json!({
        "alg": signer.alg, "id": new.tmb.to_b64(), "now": now,
        "tmb": signer.tmb.to_b64(), "typ": "cyphr.me/cyphr/key/create"
    });
    let pay = serde_json::to_vec(&pay).expect("pay");
    let (sig, cad) = test_fixtures::sign_unchecked(&signer.alg, signer.prv(), &pay).expect("sign");
    let czd = coz::czd_for_alg(&cad, &sig, &signer.alg).expect("czd");
    let mut scope = p.begin_commit();
    scope
        .verify_and_apply(&pay, &sig, czd, Some(new.key()))
        .expect("apply");
    scope
        .finalize_with_software(&signer.signer(), now, "cyphr.me")
        .await
        .expect("finalize");
}

pub fn last(p: &cyphr::Principal) -> WireBundle {
    WireBundle::of_commit(p.commits().last().expect("commit"))
}

pub fn commit_id(p: &cyphr::Principal) -> String {
    p.commits()
        .last()
        .expect("commit")
        .tr()
        .0
        .tagged_first()
        .expect("commit id")
        .to_string()
}

/// A principal with one genesis key (`golden`) and a canonical chain of
/// `len` commits: commit `i` (`i >= 1`) creates `keys[i - 1]`, so every
/// key is active from the state after its commit. `states[i]` is the
/// principal after commit `i`.
pub struct Rig {
    pub id: cyphr::PrincipalGenesis,
    pub genesis: Genesis,
    pub golden: Kp,
    pub keys: Vec<Kp>,
    pub states: Vec<cyphr::Principal>,
}

impl Rig {
    pub async fn new(len: usize) -> Rig {
        let golden = Kp::pool("golden");
        let genesis = Genesis::Implicit(golden.key());
        let id = cyphr_storage::engine::genesis_principal_id(&genesis).expect("id");
        let mut cur = cyphr::Principal::implicit(golden.key())
            .await
            .expect("genesis");
        cur.commit_genesis(&golden.signer(), &[], NOW, "cyphr.me")
            .await
            .expect("genesis commit");
        let mut states = vec![cur.fork().await.expect("fork")];
        let mut keys = Vec::new();
        for i in 1..len {
            let k = Kp::generate();
            create_key(&mut cur, &golden, &k, NOW + i as i64).await;
            keys.push(k);
            states.push(cur.fork().await.expect("fork"));
        }
        Rig {
            id,
            genesis,
            golden,
            keys,
            states,
        }
    }

    /// `n` commits by `signer` over `p`, each extending the last; the
    /// principal after each. `now` makes the line distinct.
    pub async fn ext(
        &self,
        p: &cyphr::Principal,
        n: usize,
        now: i64,
        signer: &Kp,
    ) -> Vec<cyphr::Principal> {
        let mut out = Vec::new();
        let mut cur = p.fork().await.expect("fork");
        for i in 0..n {
            create_key(&mut cur, signer, &Kp::generate(), now + i as i64).await;
            out.push(cur.fork().await.expect("fork"));
        }
        out
    }

    /// `n` commits by golden over the state after commit `over`.
    pub async fn line(&self, over: usize, n: usize, now: i64) -> Vec<cyphr::Principal> {
        self.ext(&self.states[over], n, now, &self.golden).await
    }

    pub fn engine(&self) -> Engine {
        StorageEngine::new(MemoryBlobStore::new(), MemoryIndexer::new())
    }

    /// An engine holding the canonical chain up to commit `upto`.
    pub async fn fed(&self, upto: usize) -> Engine {
        let e = self.engine();
        for s in &self.states[..=upto] {
            self.submit(&e, &last(s)).await.expect("canonical chain");
        }
        e
    }

    pub async fn submit(&self, e: &Engine, b: &WireBundle) -> Result<(), EngineError> {
        e.push_wire(&self.id, Some(self.genesis.clone()), b)
            .await
            .map(|_| ())
    }

    pub async fn submit_pair(
        &self,
        e: &Engine,
        parent: &WireBundle,
        bundle: &WireBundle,
    ) -> Result<(), EngineError> {
        e.push_pair_wire(&self.id, Some(self.genesis.clone()), parent, bundle)
            .await
            .map(|_| ())
    }

    pub async fn holds(&self, e: &Engine, p: &cyphr::Principal) -> bool {
        e.holds_commit(&self.id, &commit_id(p))
            .await
            .expect("holds")
    }

    /// (is Error, fork point (height, pre)).
    pub async fn verdict(&self, e: &Engine) -> (bool, Option<(u64, Option<String>)>) {
        let a = e.assess(&self.id).await.expect("assess");
        (
            a.consensus == Consensus::Error,
            a.fork_point
                .map(|f| (f.height, f.pre.map(|p| p.to_string()))),
        )
    }
}

/// A principal whose genesis holds two hash families (`golden`, ES256 and
/// SHA-256, then `eve_ed25519`, SHA-512), after its genesis commit: its
/// state carries one PR spelling per family, the first its canonical one.
pub struct Mixed {
    pub id: cyphr::PrincipalGenesis,
    pub genesis: Genesis,
    pub golden: Kp,
    pub eve: Kp,
    pub base: cyphr::Principal,
}

impl Mixed {
    pub async fn new() -> Mixed {
        let (golden, eve) = (Kp::pool("golden"), Kp::pool("eve_ed25519"));
        let genesis = Genesis::Disclosed(vec![golden.key(), eve.key()]);
        let mut base = cyphr::Principal::implicit(golden.key())
            .await
            .expect("genesis");
        base.commit_genesis(&golden.signer(), &[eve.key()], NOW, "cyphr.me")
            .await
            .expect("genesis commit");
        // Derived from every genesis key, not the first alone.
        let id = base.pg().expect("PG established").clone();
        Mixed {
            id,
            genesis,
            golden,
            eve,
            base,
        }
    }

    /// An engine holding `states` in order.
    pub async fn engine(&self, states: &[&cyphr::Principal]) -> Engine {
        let e = StorageEngine::new(MemoryBlobStore::new(), MemoryIndexer::new());
        for s in states {
            e.push_wire(&self.id, Some(self.genesis.clone()), &last(s))
                .await
                .expect("a commit of the mixed principal");
        }
        e
    }
}
