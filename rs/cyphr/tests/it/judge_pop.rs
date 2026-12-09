//! `cyphr::fork::judge_pop` is the one judgement of a resync proof: each
//! proof is judged alone, so the verdict a holder reaches from the proofs
//! it kept does not depend on the order they arrived in or on how often
//! they were offered, and it equals the fork rule over every genuine
//! `(root, signer)`: judging drops only what could never have spoken.

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::fork::{Asserted, Held, Judged, SignerAt, Via, assessment, judge_pop};
use cyphr::state::TaggedDigest;
use proptest::prelude::*;
use serde_json::{Value, json};
use test_fixtures::fork::{digest, tmb};
use test_fixtures::kit::Kp;

const SIGNERS: usize = 3;
/// The signer that is no key of the principal at any root.
const OUTSIDER: usize = 2;

/// The Principal Root of commit `n`: a labelled digest, as a proof names.
fn root(n: usize) -> String {
    digest(&format!("p{n}")).to_string()
}

fn signers() -> Vec<Kp> {
    (0..SIGNERS).map(|_| Kp::generate()).collect()
}

fn pop(by: &Kp, id: &str, now: i64, sig_of: i64) -> Vec<u8> {
    let pay = |now: i64| {
        serde_json::to_vec(&json!({
            "alg": by.alg, "id": id, "now": now,
            "tmb": by.key().tmb().to_b64(), "typ": "cyphr.me/cyphr/resync/create",
        }))
        .expect("pay")
    };
    let (sig, _) = test_fixtures::sign_unchecked(&by.alg, by.prv(), &pay(sig_of)).expect("sign");
    serde_json::to_vec(&json!({
        "pay": serde_json::from_slice::<Value>(&pay(now)).expect("pay"),
        "sig": Base64UrlUnpadded::encode_string(&sig),
    }))
    .expect("proof")
}

/// A fork tree of commits `c0..`, each introducing a random subset of the
/// signers (so some proofs speak and some are silent).
fn held(parents: &[usize], introduces: &[u8], signers: &[Kp]) -> Vec<Held> {
    let mut seq = vec![0u64];
    let mut out = vec![commit(0, 0, None, 0, signers)];
    for (i, &p) in parents.iter().enumerate() {
        let n = i + 1;
        seq.push(seq[p % n] + 1);
        out.push(commit(n, seq[n], Some(p % n), introduces[n], signers));
    }
    out
}

fn commit(i: usize, sequence: u64, parent: Option<usize>, bits: u8, signers: &[Kp]) -> Held {
    test_fixtures::fork::held(
        sequence,
        &format!("c{i}"),
        parent.map(|p| format!("p{p}")).as_deref(),
        &format!("p{i}"),
        vec![tmb(&format!("k{i}"))],
        (0..SIGNERS)
            .filter(|s| bits & (1 << s) != 0)
            .map(|s| signers[s].key().tmb().clone())
            .collect(),
        Via::Direct,
    )
}

fn key_at<'a>(
    held: &'a [Held],
    signers: &'a [Kp],
) -> impl Fn(&TaggedDigest, &coz::Thumbprint) -> SignerAt + 'a {
    move |at, tmb| {
        if !held.iter().any(|h| h.pr() == at) {
            return SignerAt::NotHeld;
        }
        match signers.iter().position(|k| k.key().tmb() == tmb) {
            Some(OUTSIDER) | None => SignerAt::NotAKey,
            Some(s) => SignerAt::Key(signers[s].key()),
        }
    }
}

/// `(root index, signer, forged)`: a root past the tree names nothing held.
type Offer = (usize, usize, bool);

fn offered(o: Offer, signers: &[Kp]) -> Vec<u8> {
    let (at, by, forged) = o;
    pop(&signers[by], &root(at), 1, if forged { 2 } else { 1 })
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 128, ..ProptestConfig::default() })]

    /// Catches a verdict that depends on arrival order or duplicates (a
    /// proof judged against the ones before it, or dropped as a repeat of
    /// its root), and a judgement that drops a proof the fork rule would
    /// have read as speaking.
    #[test]
    fn a_verdict_does_not_depend_on_arrival_order_or_duplicates(
        parents in proptest::collection::vec(0usize..8, 1..7),
        introduces in proptest::collection::vec(0u8..8, 8),
        offers in proptest::collection::vec((0usize..9, 0usize..SIGNERS, any::<bool>()), 1..8),
        order in any::<proptest::sample::Index>(),
        repeats in 1usize..3,
    ) {
        let signers = signers();
        let held = held(&parents, &introduces, &signers);

        let verdict = |sequence: &[Offer]| {
            let at = key_at(&held, &signers);
            let judge = |o: Offer| {
                let proof = cyphr::resync::parse_resync(&offered(o, &signers)).expect("a proof");
                judge_pop(proof, &held, &at)
            };
            let kept: Vec<_> = sequence
                .iter()
                .filter_map(|&o| match judge(o) {
                    Judged::Speaks(proof) => Some(proof.asserted()),
                    _ => None,
                })
                .collect();
            assessment(&held, &kept)
        };

        // The oracle hands the fork rule every genuine proof by a key of
        // the principal on a held root, unjudged.
        let genuine: Vec<_> = offers
            .iter()
            .filter(|&&(root, by, forged)| !forged && by != OUTSIDER && root < held.len())
            .map(|&(at, by, _)| Asserted {
                pr: digest(&format!("p{at}")),
                signer: signers[by].key().tmb().clone(),
            })
            .collect();
        let oracle = assessment(&held, &genuine);

        let mut shuffled = offers.clone();
        let len = shuffled.len();
        shuffled.rotate_left(order.index(len));
        shuffled.reverse();
        let repeated: Vec<Offer> = shuffled
            .iter()
            .copied()
            .cycle()
            .take(len * repeats)
            .collect();

        prop_assert_eq!(verdict(&offers), oracle.clone(), "as offered");
        prop_assert_eq!(verdict(&shuffled), oracle.clone(), "reordered");
        prop_assert_eq!(verdict(&repeated), oracle, "repeated");
    }
}
