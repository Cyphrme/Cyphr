//! Lifecycle-gate tests that need crate-private values. The refusals
//! reachable through signed cozies live in `tests/lifecycle_refusals.rs`.

use super::*;
use crate::multihash::MultihashDigest;
use crate::parsed_coz::VerifiedCoz;

/// Build a lifecycle-transaction `ParsedCoz` (`PrincipalDelete`,
/// `FreezeCreate`, or `FreezeDelete`) signed by `signer`. Bypasses
/// signature verification.
fn make_lifecycle_cz(
    kind: crate::parsed_coz::CozKind,
    signer: &Thumbprint,
    now: i64,
) -> crate::parsed_coz::ParsedCoz {
    use coz::Czd;

    use crate::parsed_coz::ParsedCoz;

    ParsedCoz {
        kind,
        signer: signer.clone(),
        now,
        czd: Czd::from_bytes(vec![now as u8; 32]),
        hash_alg: crate::state::HashAlg::Sha256,
        arrow: None,
        raw: dummy_coz_json(),
    }
}

/// Build a genuinely Deleted principal via a real `principal/delete`
/// transaction (not a mocked flag), with two active keys so KeyDelete/
/// SelfRevoke have a legal target/signer to attempt against it.
async fn build_deleted_principal() -> (Principal, Key, Key) {
    use crate::parsed_coz::CozKind;

    let key1 = make_test_key(0xD1);
    let key2 = make_test_key(0xD2);
    let mut principal = Principal::implicit(key1.clone()).await.unwrap();
    principal.genesis_test(vec![key2.clone()]).await.unwrap();

    let delete_cz = make_lifecycle_cz(
        CozKind::PrincipalDelete {
            id: principal.pr().clone(),
        },
        key1.tmb(),
        2000,
    );
    principal
        .apply_transaction_test(delete_cz, None)
        .await
        .unwrap();
    assert!(principal.is_deleted(), "setup: principal must be Deleted");

    (principal, key1, key2)
}

/// A bare `commit/create` in a commit after the one that deleted the
/// principal is refused with `AlreadyDeleted`: the finalizer is exempt from
/// the deleted gate only while the commit that applied the delete is still
/// open, so that commit can close, and not in a later one.
// Why a unit test: the public commit path refuses a transaction-less commit
// as `EmptyCommit` before the gate, so only the unverified apply path
// reaches a bare finalizer.
/// Regression: the delete exemption of `commit/create` was not scoped to the delete's own commit,
/// so a later bare finalizer on a deleted principal passed (fixed in 47784b4f).
#[tokio::test]
async fn later_commit_bare_finalizer_on_already_deleted_is_rejected() {
    use crate::parsed_coz::{CozKind, ParsedCoz};

    let (mut principal, key1, _key2) = build_deleted_principal().await;
    assert!(
        principal.is_deleted(),
        "setup: principal must already be Deleted"
    );

    // A brand-new commit/create finalizer with no other transaction
    // in this commit. The arrow's exact bytes are irrelevant here --
    // [no-transactions-on-deleted] is enforced in
    // `apply_transaction_internal`, before any arrow is validated
    // (arrow validation happens later, in `stage_commit`).
    let arrow_md = MultihashDigest::from_single(HashAlg::Sha256, vec![0u8; 32]).unwrap();
    let commit_coz = ParsedCoz {
        kind: CozKind::CommitCreate {
            arrow: arrow_md.clone(),
        },
        signer: key1.tmb().clone(),
        now: 3000,
        czd: coz::Czd::from_bytes(vec![0xE9; 32]),
        hash_alg: HashAlg::Sha256,
        arrow: Some(arrow_md),
        raw: dummy_coz_json(),
    };
    let commit_vtx = VerifiedCoz::from_transaction_unsafe(commit_coz, None);

    let result = principal
        .state_mut()
        .apply_verified_internal(commit_vtx, crate::principal::Arrival::Submitted);
    assert!(
        matches!(result, Err(Error::AlreadyDeleted)),
        "a bare commit/create against a principal deleted in an earlier, separately-finalized \
         commit must be rejected, got {result:?}"
    );
}

/// The genesis commit moves forward through `KeysPending`, `KeysCreated`,
/// `PrincipalPending` and `Done`, one stage per coz and its staging.
///
/// Invariant guarded: the stages advance in SPEC 5.1 order (genesis key,
/// `principal/create`, `commit/create`), one per step, never skipping. No
/// type orders them: each stage is set by the apply of its own coz.
#[tokio::test]
async fn genesis_progresses_one_stage_per_step() {
    use crate::parsed_coz::CozKind;
    use crate::state::AuthRoot;

    let key = make_test_key(0xE9);
    let tmb = key.tmb().clone();
    let mut p = Principal::implicit(key.clone()).await.unwrap();
    assert_eq!(p.state_mut().genesis, GenesisProgress::KeysPending);

    let mut st = p.state_mut().clone();
    let apply = |st: &mut PrincipalState, kind, byte: u8, key| {
        let mut cz = make_lifecycle_cz(kind, &tmb, 1);
        cz.czd = coz::Czd::from_bytes(vec![byte; 32]);
        st.apply_verified_internal(
            VerifiedCoz::from_transaction_unsafe(cz, key),
            crate::principal::Arrival::Submitted,
        )
    };
    apply(
        &mut st,
        CozKind::KeyCreate { id: tmb.clone() },
        1,
        Some(key),
    )
    .unwrap();
    assert_eq!(st.genesis, GenesisProgress::KeysCreated);
    let id = AuthRoot(st.genesis_pr().unwrap().0);
    apply(&mut st, CozKind::PrincipalCreate { id }, 2, None).unwrap();
    assert_eq!(st.genesis, GenesisProgress::PrincipalPending);

    p.genesis_test(Vec::new()).await.unwrap();
    assert_eq!(p.state_mut().genesis, GenesisProgress::Done);
}
