//! Property: every honest certificate verifies. Over random histories of 1
//! to 40 commits (nonces, key creations, replaces and deletes across ES256,
//! ES384 and Ed25519, so a hash family is opened, dropped and opened again,
//! and runs of null leaves lie at the front and in the middle of its tree),
//! the prover's membership certificate for every commit of the log and of
//! a shorter prefix, and its extension from every earlier size, verifies
//! as a thin client pinned at the size asked. The boundary and opener rules
//! for a null run refuse forged sizes; this is what keeps them from
//! refusing the genuine ones.

mod log_size_support;

use cyphr::proof::{Anchor, Claim, verify};
use log_size_support::{bundle, history};
use proptest::prelude::*;

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("runtime")
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 16, ..ProptestConfig::default() })]

    /// Every membership certificate and every extension certificate the
    /// prover builds, at the full size and at a prefix, verifies.
    #[test]
    fn every_honest_certificate_verifies(
        ops in prop::collection::vec((0u8..4, 0u8..3), 1..40), cut in 1usize..40,
    ) {
        runtime().block_on(async {
            let p = history(&ops).await;
            let n = p.commit_count();
            for size in [n, cut.min(n)] {
                let real = p.root_at(size as u64).expect("root");
                let anchor = Anchor::pin(real.clone());
                for index in 0..size as u64 {
                    let claim = Claim::Member { index, commit: bundle(&p, index as usize) };
                    let cert = p.prove(size as u64, &claim).await.expect("prove");
                    let r = verify(&anchor, &cert, size as u64, &claim);
                    prop_assert!(r.is_ok(), "member {} of {}: {:?}", index, size, r);
                }
                for from in 1..size as u64 {
                    let claim = Claim::Extends { from, head: real.pr.clone() };
                    let cert = p.prove(size as u64, &claim).await.expect("prove");
                    let anchor = Anchor::pin(p.root_at(from).expect("root"));
                    let r = verify(&anchor, &cert, size as u64, &claim);
                    prop_assert!(r.is_ok(), "extension {} to {}: {:?}", from, size, r);
                }
            }
            Ok(())
        })?;
    }
}
