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

use cyphr::Principal;
use cyphr::proof::{Anchor, Claim, verify};
use log_size_support::{AUTHORITY, Kp, T, bundle, commit_key, commit_nonce, key_of, kp, signer};
use proptest::prelude::*;

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("runtime")
}

fn alg_of(k: u8) -> coz::Alg {
    match k % 3 {
        0 => coz::Alg::ES256,
        1 => coz::Alg::ES384,
        _ => coz::Alg::Ed25519,
    }
}

/// The history `ops` names: each `(op, alg)` is a nonce, a key created, a
/// key replaced or the newest key deleted (a nonce when only one key is
/// held), by the oldest key held.
async fn history(ops: &[(u8, u8)]) -> Principal {
    let first = kp(alg_of(ops.first().map_or(0, |o| o.1)));
    let mut p = Principal::implicit(key_of(&first))
        .await
        .expect("principal");
    p.commit_genesis(&signer(&first), &[], T, AUTHORITY)
        .await
        .expect("genesis");
    let mut held: Vec<Kp> = vec![first];
    let mut now = T;
    for (seed, &(op, a)) in ops.iter().skip(1).enumerate() {
        now += 10;
        match op % 4 {
            1 => {
                let k = kp(alg_of(a));
                commit_key(&mut p, &held[0], "create", &k, now).await;
                held.push(k);
            },
            2 => {
                let k = kp(alg_of(a));
                commit_key(&mut p, &held[0], "replace", &k, now).await;
                held.remove(0);
                held.push(k);
            },
            3 if held.len() > 1 => {
                let gone = held.pop().expect("a second key");
                commit_key(&mut p, &held[0], "delete", &gone, now).await;
            },
            _ => commit_nonce(&mut p, &held[0], seed as u8, now).await,
        }
    }
    p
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
