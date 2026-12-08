//! A store that cannot note a revoke does not leave the key live. An
//! imported file that carries revokes and no chain is the case a failure
//! was once dropped silently in: the import returns the fault, and the
//! record already refuses the revoked key.

mod common;
#[path = "common/gossip.rs"]
mod gossip;

use common::{Chain, Kp, naked_revoke};
use cyphr_net::gossip::PinError;
use cyphr_net::{Anchor, ExchangeBundle, Record, import_bundle, verify_patch_body};
use gossip::{MemPins, rig_clock};

const T0: i64 = 1_700_000_000;

/// Claim: `note_death` failing on a file with revokes and no chains makes
/// the import an error, and the key it revokes is refused by the record.
///
/// Turns red if the fault is dropped, or the key stays live after it.
#[tokio::test]
async fn a_store_fault_on_a_revoke_only_file_is_an_error_and_the_key_is_refused() {
    let g = Kp::generate();
    let chain = Chain::new(&g).await;
    let body = chain.patch(&[]);
    let patch = verify_patch_body(&body, &g.pg(), None).expect("the patch verifies");
    let anchor = || Anchor::GenesisKey(g.key().with_first_seen(T0));
    let mut record =
        Record::from_entries(&g.pg(), anchor(), rig_clock, &patch.entries, &patch.actions)
            .await
            .expect("the chain replays");
    assert!(
        record.authorizes(&g.tmb, rig_clock()),
        "control: live before"
    );

    let mut bundle = ExchangeBundle::export(
        &record,
        &[],
        vec![serde_json::value::to_raw_value(&naked_revoke(&g, T0 + 10)).expect("raw")],
    );
    bundle.chains.clear();
    let store = MemPins::default();
    store.fail_record(true);
    let outcome = import_bundle(&mut record, &bundle, &store).await;
    assert!(
        matches!(outcome, Err(PinError::Store(_))),
        "{:?}",
        outcome.map(drop)
    );
    assert!(
        !record.authorizes(&g.tmb, rig_clock()),
        "the key is refused"
    );
}
