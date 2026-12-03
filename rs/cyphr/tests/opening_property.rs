//! Property of the portable key verifier, over generated principals: every
//! honest opening verifies, and any single changed digest in an opening, or
//! in the certificate's Principal Tree list, breaks verification.
//!
//! "Changed" is one byte of one digest, a digest removed, one repeated, or
//! two exchanged, in any list of `kt`, `at`, `st` or `pt`. A list of one
//! digest and that digest repeated fold alike (SPEC 3.7 collapses equal
//! digests), so that one pair of lists is not a change of what the list
//! says and is not tried.
//!
//! Principals are generated over key counts, nonce counts at each of the
//! three levels, and data; the boundary sizes that random draws would rarely
//! reach (257 and 300 keys, 257 nonces at every level) are run by name
//! through the same checker. Openings are taken before the principal is
//! dropped and verified after, so the verifier is shown to need nothing else.
//!
//! Red until the verifiers and `PrincipalState::key_opening` are
//! implemented: the honest opening is asserted first.

mod inclusion_support;

use cyphr::{Key, KeyOpening, PrincipalRoot, verify_key_inclusion};
use futures::executor::block_on;
use inclusion_support::*;
use proptest::prelude::*;

/// Keys whose every edit is tried: the first, the last, and one drawn.
fn sampled(n: usize, pick: usize) -> Vec<usize> {
    let mut s = vec![0, n - 1, pick % n];
    s.sort_unstable();
    s.dedup();
    s
}

fn check(spec: Spec, pick: usize) {
    block_on(async {
        let mut w = world(spec).await;
        let pr: PrincipalRoot = w.p.pr().clone();

        // Openings for every held key, in every family, before anything is
        // dropped.
        let mut held: Vec<(Key, Vec<KeyOpening>)> = Vec::new();
        for k in &w.ks {
            held.push((key_of(k), openings(&mut w.p, &k.tmb).await));
        }
        let (root, size, index, commit, wire) = member_certificate(&w.p).await;
        let fams: Vec<String> = families(&w.p).iter().map(ToString::to_string).collect();
        let tip_lists: Vec<List> = fams
            .iter()
            .map(|f| decode(&wire["top"]["pt_children"][f]))
            .collect();
        drop(w);

        for (key, ops) in &held {
            for op in ops {
                assert_eq!(
                    verify_key_inclusion(key, &pr, op),
                    Ok(()),
                    "an honest opening in {} for {spec:?}",
                    op.alg
                );
            }
        }
        for i in sampled(held.len(), pick) {
            let (key, ops) = &held[i];
            for op in ops {
                for (name, edited) in single_edits(op) {
                    assert!(
                        verify_key_inclusion(key, &pr, &edited).is_err(),
                        "{spec:?}: key {i}, {}, {name} verified",
                        op.alg
                    );
                }
            }
        }

        assert!(
            accepted(&root, size, index, &commit, &wire),
            "{spec:?}: the certificate"
        );
        for (fam, list) in fams.iter().zip(&tip_lists) {
            for (name, edited) in list_edits(list) {
                let mut bad = wire.clone();
                bad["top"]["pt_children"][fam] = encode(&edited);
                assert!(
                    !accepted(&root, size, index, &commit, &bad),
                    "{spec:?}: certificate list {fam}, {name} verified"
                );
            }
        }
    });
}

const ONE_THREE: Spec = Spec {
    keys: 3,
    kt_nonces: 0,
    at_nonces: 0,
    pr_nonces: 0,
    data: false,
};

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    #[test]
    fn single_changed_digest_breaks_every_opening(
        keys in 1usize..=12,
        kt_nonces in 0usize..=5,
        at_nonces in 0usize..=5,
        pr_nonces in 0usize..=5,
        data in any::<bool>(),
        pick in any::<usize>(),
    ) {
        check(Spec { keys, kt_nonces, at_nonces, pr_nonces, data }, pick);
    }
}

#[test]
fn single_changed_digest_breaks_openings_at_257_and_300_keys() {
    for keys in [257, 300] {
        check(Spec { keys, ..ONE_THREE }, keys);
    }
}

#[test]
fn single_changed_digest_breaks_openings_past_256_nonces_at_each_level() {
    check(
        Spec {
            keys: 3,
            kt_nonces: 257,
            at_nonces: 257,
            pr_nonces: 257,
            data: true,
        },
        1,
    );
}
