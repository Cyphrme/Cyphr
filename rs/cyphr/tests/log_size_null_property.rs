//! Property: over histories with a run of null leaves in a family's tree
//! (leading, after a replace; in the middle, after a drop and a re-add; null
//! at both ends of a mountain), no restating of the log's size and of every
//! later index by giving that run another height verifies, and the honest
//! height does. The forgeries are the two the attacker built: the leading
//! mountain reshaped with the same sibling digest at any height, and a
//! mountain restretched by a step of a null beside a null under both
//! boundary paths.

mod log_size_support;

use cyphr::proof::{Anchor, Claim, Root, verify};
use log_size_support::{bundle, gapped, null_reshaped, replaced, restretched};
use proptest::prelude::*;
use serde_json::Value;

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("runtime")
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 24, ..ProptestConfig::default() })]

    /// A leading null mountain of 4, 8 or 16 leaves, a replace, `post`
    /// commits: reshaped to any claimed run, it verifies exactly when the
    /// claimed run is the true one.
    #[test]
    #[ignore = "RED(null-run-height): a leading all-null mountain can be reshaped to any height, so a wrong size and index verify"]
    fn a_leading_null_run_verifies_at_its_true_height_only(
        run in 0usize..3, post in 1usize..3, last in any::<bool>(), claimed in 2u32..11,
    ) {
        let nulls = 4u64 << run;
        let claimed = 1u64 << claimed;
        runtime().block_on(async {
            let p = replaced(nulls as usize - 1, post).await;
            let n = p.commit_count() as u64;
            let member = if last { n - 1 } else { nulls };
            let cert = p
                .prove(n, &Claim::Member { index: member, commit: bundle(&p, member as usize) })
                .await
                .expect("prove");
            let honest: Value = serde_json::to_value(&cert).expect("wire");
            let (forged, size, index) = null_reshaped(&honest, nulls, claimed, member);
            let anchor = Anchor::pin(Root { size, pr: p.root_at(n).expect("root").pr });
            let asked = Claim::Member { index, commit: bundle(&p, member as usize) };
            let accepted = verify(&anchor, &forged, size, &asked).is_ok();
            prop_assert_eq!(accepted, claimed == nulls, "run {} claimed {}", nulls, claimed);
            Ok(())
        })?;
    }

    /// A mountain of 4 leaves, null at both ends, after 16 real leaves,
    /// restretched to 2, 4 or 8 leaves, whether its middle is null or real:
    /// it verifies exactly at height 2.
    #[test]
    #[ignore = "RED(null-run-height): a mountain null at both ends can be given another height, so a wrong size and index verify"]
    fn a_mountain_null_at_both_ends_verifies_at_its_true_height_only(
        mixed in any::<bool>(), h2 in 1u32..4,
    ) {
        runtime().block_on(async {
            let p = gapped(16, 4, mixed).await;
            let n = p.commit_count() as u64;
            let member = n - 1;
            let cert = p
                .prove(n, &Claim::Member { index: member, commit: bundle(&p, member as usize) })
                .await
                .expect("prove");
            let honest: Value = serde_json::to_value(&cert).expect("wire");
            let (forged, size, index) = restretched(&honest, 16, 2, h2, member);
            let anchor = Anchor::pin(Root { size, pr: p.root_at(n).expect("root").pr });
            let asked = Claim::Member { index, commit: bundle(&p, member as usize) };
            // Shrinking drops the real digests of a mixed mountain's middle
            // from the path, which no verifier can accept.
            prop_assume!(h2 >= 2 || !mixed);
            let accepted = verify(&anchor, &forged, size, &asked).is_ok();
            prop_assert_eq!(accepted, h2 == 2, "mixed {} height {}", mixed, h2);
            Ok(())
        })?;
    }
}
