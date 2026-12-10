//! What a write and a read cost does not grow with what the principal
//! already holds. Unit tests on counters (`crate::probe`): the work they
//! count is invisible to any end-to-end scenario, whose answers are
//! identical either way (`rs/cyphr-storage/tests/kept_state.rs` pins that
//! the answers are the replay's).

use coz::Czd;

use super::*;
use crate::action::Action;
use crate::parsed_coz::{CozKind, ParsedCoz};
use crate::probe;

/// An action of `signer` dated `now`, distinct per `n`.
fn action_at(signer: &Thumbprint, now: i64, n: u8) -> Action {
    let mut action = make_test_action(signer);
    action.now = now;
    action.czd = Czd::from_bytes(vec![n; 32]);
    action
}

async fn principal_holding(actions: u8) -> (Principal, Key) {
    let key = make_test_key(0x11);
    let mut principal = Principal::implicit(key.clone()).await.unwrap();
    principal.genesis_test(Vec::new()).await.unwrap();
    for n in 0..actions {
        principal
            .state_mut()
            .record_action(action_at(key.tmb(), 100 + i64::from(n), n))
            .unwrap();
    }
    // As `hold_actions` does once the actions are held.
    principal.state_mut().settle();
    (principal, key)
}

/// Cost: a commit write copies none of the actions or commits the principal
/// holds.
/// Turns red if the commit scope clones the whole state.
///
/// Regression: a commit write copied the whole held state (pinned red in 779e1559).
#[tokio::test]
async fn a_commit_write_copies_no_held_action() {
    let (mut principal, key) = principal_holding(40).await;
    let key2 = make_test_key(0x22);
    let cz = ParsedCoz {
        kind: CozKind::KeyCreate {
            id: key2.tmb().clone(),
        },
        signer: key.tmb().clone(),
        now: 5000,
        czd: Czd::from_bytes(vec![0xBB; 32]),
        hash_alg: crate::state::HashAlg::Sha256,
        arrow: None,
        raw: dummy_coz_json(),
    };
    let (before, commits_before) = (probe::action_clones(), probe::commit_clones());
    principal
        .apply_transaction_test(cz, Some(key2))
        .await
        .unwrap();
    assert_eq!(probe::action_clones() - before, 0);
    assert_eq!(
        probe::commit_clones() - commits_before,
        0,
        "the genesis commit was copied by the write after it"
    );
    assert_eq!(principal.action_count(), 40, "the held set is intact");
}

/// Cost: extending a forked or detached principal by one commit copies
/// none of the commits or actions it shares with the original (the client
/// record and server gossip extend one per round). A write may copy the
/// settled segments no larger than twice what it adds (the tiered merge of
/// `Grown`, amortised O(log n) per commit), never the history it extends:
/// here 20 held commits against one new.
/// Turns red if the first settle after the split copies the shared part.
///
/// Regression: the first commit after a fork or detach copied the shared history whole (pinned red
/// in 11dbc76d).
#[tokio::test]
async fn extending_a_forked_or_detached_principal_copies_no_held_history() {
    let (mut principal, key) = principal_holding(40).await;
    for n in 0..20u8 {
        let new_key = make_test_key(0x30 + n);
        principal
            .apply_transaction_test(
                key_create(&key, &new_key, 1000 + i64::from(n), 0x80 + n),
                Some(new_key),
            )
            .await
            .unwrap();
    }
    let held = principal.commit_count();
    let forked = principal.fork().await.unwrap();
    let detached = principal.detach().await.unwrap();
    for (name, mut extended) in [("forked", forked), ("detached", detached)] {
        let key2 = make_test_key(0x22);
        let cz = key_create(&key, &key2, 5000, 0xBB);
        let (actions, commits) = (probe::action_clones(), probe::commit_clones());
        extended
            .apply_transaction_test(cz, Some(key2))
            .await
            .unwrap();
        assert_eq!(probe::action_clones() - actions, 0, "{name}: actions");
        assert_eq!(probe::commit_clones() - commits, 0, "{name}: commits");
        assert_eq!(extended.action_count(), 40);
        assert_eq!(extended.commit_count(), held + 1);
    }
}

/// A key-create coz of `signer`, distinct per `n`.
fn key_create(signer: &Key, new: &Key, now: i64, n: u8) -> ParsedCoz {
    ParsedCoz {
        kind: CozKind::KeyCreate {
            id: new.tmb().clone(),
        },
        signer: signer.tmb().clone(),
        now,
        czd: Czd::from_bytes(vec![n; 32]),
        hash_alg: crate::state::HashAlg::Sha256,
        arrow: None,
        raw: dummy_coz_json(),
    }
}

/// Cost: while a copy of the state is held (gossip holds the kept state
/// across a write), writes do not pile up segments in the commit chain:
/// their number stays logarithmic in the commits held (`Grown` documents
/// the bound). Turns red if a shared last segment is never merged.
///
/// Regression: a copy held across writes left one segment per write, so reads cost linear in
/// history (fixed in 1ca0d44c).
#[tokio::test]
async fn commit_segments_stay_logarithmic_while_a_copy_is_held() {
    let (mut principal, key) = principal_holding(0).await;
    let mut held = principal.state().clone();
    for n in 0..60u8 {
        let new_key = make_test_key(0x30 + n);
        principal
            .apply_transaction_test(
                key_create(&key, &new_key, 1000 + i64::from(n), 0x80 + n),
                Some(new_key),
            )
            .await
            .unwrap();
        held = principal.state().clone();
        let commits = principal.commit_count();
        assert!(
            principal.state().commit_segments() <= commits.ilog2() as usize + 1,
            "{commits} commits in {} segments",
            principal.state().commit_segments()
        );
    }
    assert!(held.commit_count() > 60);
}

/// Cost: DT's view is read from a memo, and a write of one more action
/// judges that action alone, so a read after an unrelated write judges
/// nothing again. Turns red if every read judges every held action.
///
/// Regression: every read of the Data Tree judged every held action again (pinned red in 779e1559).
#[tokio::test]
async fn a_read_after_an_action_write_judges_only_that_action() {
    let (mut principal, key) = principal_holding(40).await;
    assert_eq!(principal.action_count(), 40);

    let before = probe::view_judgments();
    assert_eq!(principal.action_count(), 40);
    assert_eq!(principal.actions().count(), 40);
    assert_eq!(probe::view_judgments() - before, 0, "a repeated read");

    principal
        .state_mut()
        .record_action(action_at(key.tmb(), 200, 99))
        .unwrap();
    let before = probe::view_judgments();
    assert_eq!(principal.action_count(), 41);
    assert!(
        probe::view_judgments() - before <= 1,
        "a read after one write judged {} actions",
        probe::view_judgments() - before
    );
}

fn coz(kind: CozKind, signer: &Key, now: i64, n: u8) -> ParsedCoz {
    ParsedCoz {
        kind,
        signer: signer.tmb().clone(),
        now,
        czd: Czd::from_bytes(vec![n; 32]),
        hash_alg: crate::state::HashAlg::Sha256,
        arrow: None,
        raw: dummy_coz_json(),
    }
}

/// A principal of keys 0x11 and 0x22 holding 40 actions of 0x11 dated
/// 100..140, whose view has been read.
async fn principal_with_read_view() -> (Principal, Key, Key) {
    let (key, key2) = (make_test_key(0x11), make_test_key(0x22));
    let mut principal = Principal::implicit(key.clone()).await.unwrap();
    principal.genesis_test(vec![key2.clone()]).await.unwrap();
    for n in 0..40u8 {
        principal
            .state_mut()
            .record_action(action_at(key.tmb(), 100 + i64::from(n), n))
            .unwrap();
    }
    principal.state_mut().settle();
    assert_eq!(principal.action_count(), 40);
    (principal, key, key2)
}

/// Cost, SPEC 6.5: a commit dated at the tip changes the verdicts of
/// actions dated at or after it only, so a read after one judges none of
/// the 40 actions dated before it. Turns red if any commit drops the view.
///
/// Regression: a commit dropped the whole Data Tree view, so the next read re-judged every held
/// action (fixed in fff21dab).
#[tokio::test]
async fn a_read_after_a_tip_dated_commit_judges_nothing_before_it() {
    let (mut principal, key, _) = principal_with_read_view().await;
    let key3 = make_test_key(0x33);
    let cz = coz(
        CozKind::KeyCreate {
            id: key3.tmb().clone(),
        },
        &key,
        5000,
        0xB1,
    );
    principal
        .apply_transaction_test(cz, Some(key3))
        .await
        .unwrap();
    let before = probe::view_judgments();
    assert_eq!(principal.action_count(), 40);
    assert_eq!(principal.actions().count(), 40);
    assert_eq!(probe::view_judgments() - before, 0);
}

/// Cost, SPEC 6.2/6.5: a commit dated 120 that deletes the signer's key
/// takes out the actions dated 120 or later, and a read after it judges
/// exactly those 20, not the 20 before it. Turns red if any commit drops the
/// view.
///
/// Regression: same defect as the tip-dated case above (fixed in fff21dab).
#[tokio::test]
async fn a_read_after_a_backdated_delete_judges_exactly_the_suffix() {
    let (mut principal, key, key2) = principal_with_read_view().await;
    let cz = coz(
        CozKind::KeyDelete {
            id: key.tmb().clone(),
        },
        &key2,
        120,
        0xB2,
    );
    // The commit keeps the Data Tree in step, so it judges the suffix; the
    // read after it finds them judged. Counted across both: exactly the 20.
    let before = probe::view_judgments();
    principal.apply_transaction_test(cz, None).await.unwrap();
    assert_eq!(principal.action_count(), 20);
    assert_eq!(probe::view_judgments() - before, 20);
}
