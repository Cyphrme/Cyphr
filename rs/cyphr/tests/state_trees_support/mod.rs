//! A store that shows what a state-tree owner does to it, for the ST
//! acceptance tests. Integration tests are separate crates, so each pulls
//! this in with `mod state_trees_support;` and uses a subset.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use cyphr::eml::{AlgorithmMetas, MemoryStorage, Storage, WriteOp};

/// What a [`Recording`] store has been asked, shared by every clone of it.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Seen {
    /// Every keyed record the store holds, mirrored from the writes it
    /// accepted: the store has no listing, so a test reads the whole
    /// keyed space from here.
    pub keyed: BTreeMap<Vec<u8>, Vec<u8>>,
    /// `get_keyed` calls.
    pub reads: u64,
    /// Keyed records put.
    pub puts: u64,
    /// Keyed records deleted.
    pub deletes: u64,
}

/// An in-memory store that mirrors its keyed records and counts keyed
/// reads and writes. A clone shares the mirror and the counters but not
/// the store itself, so a test hands a clone to a principal and keeps
/// the handle that reads them.
#[derive(Clone, Default)]
pub struct Recording {
    inner: MemoryStorage,
    seen: Arc<Mutex<Seen>>,
}

impl Recording {
    /// A copy of what the store has seen.
    pub fn seen(&self) -> Seen {
        self.seen.lock().expect("seen lock").clone()
    }

    /// Zero the counters; the mirrored records stay.
    pub fn reset_counts(&self) {
        let mut seen = self.seen.lock().expect("seen lock");
        seen.reads = 0;
        seen.puts = 0;
        seen.deletes = 0;
    }
}

type Error = <MemoryStorage as Storage>::Error;

impl Storage for Recording {
    type Error = Error;

    async fn get_leaf(&self, index: u64) -> Result<Vec<u8>, Error> {
        self.inner.get_leaf(index).await
    }

    async fn len(&self) -> Result<u64, Error> {
        self.inner.len().await
    }

    async fn get_node(
        &self,
        alg_id: u64,
        left: u64,
        height: u32,
    ) -> Result<Option<Vec<u8>>, Error> {
        self.inner.get_node(alg_id, left, height).await
    }

    async fn load_algorithm_metas(&self) -> Result<AlgorithmMetas, Error> {
        self.inner.load_algorithm_metas().await
    }

    async fn append_count(&self) -> Result<u64, Error> {
        self.inner.append_count().await
    }

    async fn get_keyed(&self, key: &[u8]) -> Result<Option<Vec<u8>>, Error> {
        self.seen.lock().expect("seen lock").reads += 1;
        self.inner.get_keyed(key).await
    }

    async fn apply(&mut self, ops: &[WriteOp<'_>]) -> Result<(), Error> {
        self.inner.apply(ops).await?;
        let mut seen = self.seen.lock().expect("seen lock");
        for op in ops {
            match op {
                WriteOp::PutKeyed { key, value } => {
                    seen.puts += 1;
                    seen.keyed.insert(key.to_vec(), value.to_vec());
                },
                WriteOp::DeleteKeyed { key } => {
                    seen.deletes += 1;
                    seen.keyed.remove(*key);
                },
                _ => {},
            }
        }
        Ok(())
    }
}

/// Write what `trees` has staged to `store`, one write per tree, and adopt
/// it: the writes a principal's commit makes with its log append, for the
/// tests that drive the trees alone.
pub async fn write<S: Storage>(trees: &mut cyphr::StateTrees, store: &mut S) {
    use polydigest::Namespaced;

    for (namespace, batch) in trees.staged() {
        ckt::BatchSink::write(&mut Namespaced::new(&mut *store, namespace), batch)
            .await
            .expect("write");
    }
    trees.applied();
}
