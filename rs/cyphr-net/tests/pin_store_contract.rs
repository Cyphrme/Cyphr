//! The pin store's conformance suite (`common/store_conformance.rs`), run
//! over the suite's fake. K4's server and CLI stores run the same suite by
//! implementing its `Harness` and invoking `store_conformance!`.
//!
//! Node K3, "A URL the store has never seen": a store holds one position
//! per principal, read by `pg` and by any URL pinned to it, and a `record`
//! never lowers it.

mod common;
#[path = "common/gossip.rs"]
mod gossip;
#[path = "common/store_conformance.rs"]
mod store_conformance;

use gossip::MemPins;
use store_conformance::Harness;

struct Mem;

impl Harness for Mem {
    type Store = MemPins;

    fn fresh(&self) -> MemPins {
        MemPins::default()
    }

    fn restart(&self, store: MemPins) -> MemPins {
        store.restarted()
    }

    fn fault(&self, store: &MemPins, on: bool) {
        store.fail_read(on);
        store.fail_record(on);
    }
}

crate::store_conformance!(Mem);
