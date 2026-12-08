//! The engine's refusal of a commit bundle's `keys` that do not match its
//! cozies: a key entry no coz introduces, and a key entry given twice.
//! The server is stricter than the emitter: such a commit has no stored
//! form, so it is refused rather than admitted with the entry dropped.

use cyphr::replay::KeyEntry;
use cyphr_storage::engine::EngineError;

use crate::common::*;

/// The second commit of a rig (it introduces one key), with `edit` applied
/// to its `keys`, offered to an engine holding the genesis. Returns the
/// answer and whether the commit is held after it.
async fn offered(edit: impl FnOnce(&mut Vec<KeyEntry>)) -> (Result<(), EngineError>, bool) {
    let rig = Rig::new(2).await;
    let e = rig.fed(0).await;
    let mut bundle = last(&rig.states[1]);
    edit(&mut bundle.keys);
    let answer = rig.submit(&e, &bundle).await;
    (answer, rig.holds(&e, &rig.states[1]).await)
}

/// Claim: a `keys` entry no coz of the bundle introduces is refused as a
/// malformed blob and the commit is not stored; a repeated entry likewise.
/// Control: the plain commit is admitted and held.
///
/// Turns red while the engine canonicalises such entries away and admits
/// the commit.
#[tokio::test]
async fn a_key_no_coz_introduces_and_a_repeated_key_are_refused() {
    let (answer, held) = offered(|_| {}).await;
    assert!(answer.is_ok() && held, "control: {answer:?}");

    let (answer, held) =
        offered(|keys| keys.push(KeyEntry::of(&test_fixtures::kit::Kp::generate().key()))).await;
    assert!(
        matches!(answer, Err(EngineError::MalformedBlob(_))) && !held,
        "a key no coz introduces: {answer:?}, held {held}"
    );

    let (answer, held) = offered(|keys| keys.push(keys[0].clone())).await;
    assert!(
        matches!(answer, Err(EngineError::MalformedBlob(_))) && !held,
        "a key entry repeated: {answer:?}, held {held}"
    );
}
