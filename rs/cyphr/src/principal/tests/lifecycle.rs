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

/// Backs the freeze scope (SPEC 2.3.2, 11, 4.1): a frozen principal is
/// default-deny. Only `freeze/delete` (the thaw) and `principal/delete`
/// (close) mutate it; `freeze/create` is typed `AlreadyFrozen`;
/// `commit/create` is the mutation-free finalizer of the commit that
/// froze or thawed; every other kind is refused with `Frozen`. The
/// expectation comes from an exhaustive match over `CozKind`, so adding a
/// kind (merge, nonce, ...) stops this test compiling until the kind is
/// classified, and a classified-as-refused kind that slips through turns
/// it red. A unit test because the kinds are crate-private values that no signed
/// scenario can enumerate; data actions are covered end to end by
/// `spec_conformance::frozen_principal_rejects_data_actions_until_thawed`.
#[tokio::test]
async fn frozen_principal_is_default_deny_for_every_coz_kind() {
    use crate::nonce::{Nonce, NonceLevel};
    use crate::parsed_coz::CozKind;

    enum Expect {
        Frozen,
        AlreadyFrozen,
        Accepted,
    }
    fn expect(kind: &CozKind) -> Expect {
        match kind {
            CozKind::KeyCreate { .. }
            | CozKind::KeyDelete { .. }
            | CozKind::KeyReplace { .. }
            | CozKind::SelfRevoke { .. }
            | CozKind::NonceCreate { .. }
            | CozKind::NonceDelete { .. }
            | CozKind::Merge(_)
            | CozKind::MergeAck(_)
            | CozKind::PrincipalCreate { .. }
            | CozKind::DataRootCreate { .. } => Expect::Frozen,
            CozKind::FreezeCreate { .. } => Expect::AlreadyFrozen,
            // CommitCreate stays exempt: it finalizes the very commit that
            // carries freeze/create or freeze/delete, so denying it would
            // make freezing and thawing impossible. It mutates nothing.
            CozKind::FreezeDelete { .. }
            | CozKind::PrincipalDelete { .. }
            | CozKind::CommitCreate { .. } => Expect::Accepted,
        }
    }

    let key = make_test_key(0xE9);
    let tmb = key.tmb().clone();
    let frozen = async || {
        let mut p = Principal::implicit(key.clone()).await.unwrap();
        p.genesis_test(Vec::new()).await.unwrap();
        let freeze = make_lifecycle_cz(CozKind::FreezeCreate { id: p.pr().clone() }, &tmb, 2000);
        p.apply_transaction_test(freeze, None).await.unwrap();
        assert!(p.is_frozen(), "premise: principal is frozen");
        p
    };
    let probe = frozen().await;
    let nonce = Nonce::parse(
        "SHA-256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        HashAlg::Sha256,
    )
    .unwrap();
    let claim = crate::merge::MergeClaim {
        from: vec![probe.pr().clone()],
        to_pr: probe.pr().clone(),
    };
    let kinds = vec![
        CozKind::KeyCreate { id: tmb.clone() },
        CozKind::KeyDelete { id: tmb.clone() },
        CozKind::KeyReplace { id: tmb.clone() },
        CozKind::SelfRevoke { rvk: 2001 },
        CozKind::NonceCreate {
            level: NonceLevel::Kt,
            nonce: nonce.clone(),
        },
        CozKind::NonceDelete {
            level: NonceLevel::Kt,
            nonce,
        },
        CozKind::PrincipalCreate {
            id: AuthRoot(probe.pr().as_multihash().clone()),
        },
        CozKind::Merge(claim.clone()),
        CozKind::MergeAck(claim),
        CozKind::FreezeCreate {
            id: probe.pr().clone(),
        },
        CozKind::FreezeDelete {
            id: probe.pr().clone(),
        },
        CozKind::PrincipalDelete {
            id: probe.pr().clone(),
        },
        CozKind::CommitCreate {
            arrow: MultihashDigest::from_single(HashAlg::Sha256, vec![0; 32]).unwrap(),
        },
        CozKind::DataRootCreate {
            id: crate::state::DataRoot(
                MultihashDigest::from_single(HashAlg::Sha256, vec![0; 32]).unwrap(),
            ),
        },
    ];
    for kind in kinds {
        let label = kind.to_string();
        let want = expect(&kind);
        let mut p = frozen().await;
        let cz = make_lifecycle_cz(kind, &tmb, 2001);
        let got = p.state_mut().apply_verified_internal(
            VerifiedCoz::from_transaction_unsafe(cz, None),
            crate::principal::Arrival::Submitted,
        );
        match (want, &got) {
            (Expect::Frozen, Err(Error::Frozen))
            | (Expect::AlreadyFrozen, Err(Error::AlreadyFrozen))
            | (Expect::Accepted, Ok(())) => {},
            (_, got) => panic!("frozen principal, {label}: unexpected outcome {got:?}"),
        }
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

/// One lifecycle transaction of the reachability walk.
#[derive(Debug, Clone, Copy)]
enum Step {
    Freeze,
    Thaw,
    Delete,
}

/// The lifecycle automaton of SPEC 11.1, 11.2, 11.4, 14.9, written apart
/// from the code: `Ok` is the standing after the step, `Err` the refusal
/// that leaves it as it was.
fn model(standing: Standing, step: Step) -> std::result::Result<Standing, &'static str> {
    use Standing::{Active, Deleted, Frozen};
    match (standing, step) {
        (Active, Step::Freeze) => Ok(Frozen),
        (Frozen, Step::Freeze) => Err("AlreadyFrozen"),
        (Deleted { .. }, Step::Freeze) => Err("AlreadyDeleted"),
        (Frozen, Step::Thaw) => Ok(Active),
        (Active | Deleted { .. }, Step::Thaw) => Err("NotFrozen"),
        (Active | Frozen, Step::Delete) => Ok(Deleted {
            pending_finalize: false,
        }),
        (Deleted { .. }, Step::Delete) => Err("AlreadyDeleted"),
    }
}

/// Every standing reachable by any sequence of lifecycle transactions is
/// the one the automaton gives, and none is a pending delete once its
/// commit is staged; while the delete's commit is open, the finalizer
/// passes the gate and a later commit's does not.
///
/// What this closes: the (frozen, deleted, deleted-pending) combinations
/// the old flags could take are not reachable, and the ones the types
/// cannot spell (frozen and deleted at once, a pending delete on a
/// principal not deleted) are excluded by `Standing` itself, so for those
/// the type is the proof and this walk checks the transitions do not
/// need a state outside it.
mod reachability {
    use proptest::prelude::*;

    use super::*;

    fn step() -> impl Strategy<Value = Step> {
        prop_oneof![Just(Step::Freeze), Just(Step::Thaw), Just(Step::Delete)]
    }

    proptest! {
        #[test]
        fn standing_follows_the_automaton(steps in prop::collection::vec(step(), 0..8)) {
            tokio::runtime::Builder::new_current_thread()
                .build()
                .expect("tokio runtime")
                .block_on(walk(steps))?;
        }
    }

    async fn walk(steps: Vec<Step>) -> std::result::Result<(), TestCaseError> {
        use crate::parsed_coz::CozKind;

        let key = make_test_key(0xE9);
        let tmb = key.tmb().clone();
        let mut p = Principal::implicit(key).await.unwrap();
        p.genesis_test(Vec::new()).await.unwrap();
        prop_assert_eq!(p.state_mut().standing, Standing::Active);
        prop_assert_eq!(p.state_mut().genesis, GenesisProgress::Done);

        for (i, step) in steps.into_iter().enumerate() {
            let id = p.pr().clone();
            let kind = match step {
                Step::Freeze => CozKind::FreezeCreate { id },
                Step::Thaw => CozKind::FreezeDelete { id },
                Step::Delete => CozKind::PrincipalDelete { id },
            };
            let cz = make_lifecycle_cz(kind, &tmb, 2000 + i as i64);
            let before = p.state_mut().standing;
            let expected = model(before, step);

            if let (Step::Delete, Ok(_)) = (step, &expected) {
                let mut open = p.state_mut().clone();
                open.apply_verified_internal(
                    VerifiedCoz::from_transaction_unsafe(cz.clone(), None),
                    crate::principal::Arrival::Submitted,
                )
                .unwrap();
                prop_assert_eq!(
                    open.standing,
                    Standing::Deleted {
                        pending_finalize: true
                    }
                );
            }

            let got = p.apply_transaction_test(cz, None).await.map(|_| ());
            match (expected, got) {
                (Ok(after), Ok(())) => prop_assert_eq!(p.state_mut().standing, after),
                (Err(name), Err(e)) => {
                    prop_assert_eq!(e.name(), name);
                    prop_assert_eq!(p.state_mut().standing, before);
                },
                (expected, got) => prop_assert!(false, "{expected:?} vs {got:?}"),
            }
        }
        Ok(())
    }
}

/// The genesis commit moves forward through `KeysPending`, `KeysCreated`,
/// `PrincipalPending` and `Done`, one stage per coz and its staging.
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
