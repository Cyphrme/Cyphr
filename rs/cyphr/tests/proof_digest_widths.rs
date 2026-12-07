//! Digest-width rule (SPEC 2.2.1) for the digests inside a certificate's
//! terminal: every sibling of a path and every digest of a consistency
//! proof (its boundary hash, its new peaks, the siblings of its peak path)
//! is the width of the terminal's algorithm, or the certificate is refused
//! at parse. `digest_widths.rs` pins the rule for `TaggedDigest` and the
//! genesis, and `inclusion_portability.rs` for the Principal Tree children;
//! neither reaches these digests.
//!
//! Each property is red if the width check in `steps_of` (path and
//! peak-path siblings) or in the consistency framing of `wire.rs` (boundary
//! hash and new peaks) is removed: the mutated certificate then parses.

mod log_size_support;

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::Principal;
use cyphr::proof::{Anchor, Certificate, Claim, verify};
use log_size_support::{b64, bundle, principal};
use proptest::prelude::*;
use serde_json::Value;

/// A path to one digest inside the terminal, as JSON pointer segments.
type Slot = Vec<String>;

fn width_of(terminal: &Value) -> usize {
    match terminal["alg"].as_str().expect("terminal alg") {
        "SHA-256" => 32,
        "SHA-384" => 48,
        "SHA-512" => 64,
        other => panic!("a hash family this test does not know: {other}"),
    }
}

/// Every digest of the terminal, with the kind of place it sits in.
fn slots(terminal: &Value) -> Vec<(&'static str, Slot)> {
    let mut out = Vec::new();
    let mut steps = |field: &str, kind: &'static str| {
        for (i, step) in terminal[field].as_array().into_iter().flatten().enumerate() {
            for j in 0..step["siblings"].as_array().map_or(0, Vec::len) {
                out.push((
                    kind,
                    vec![
                        field.into(),
                        i.to_string(),
                        "siblings".into(),
                        j.to_string(),
                    ],
                ));
            }
        }
    };
    steps("steps", "path sibling");
    steps("peak_path", "peak-path sibling");
    if terminal["boundary_hash"]
        .as_str()
        .is_some_and(|b| !b.is_empty())
    {
        out.push(("boundary hash", vec!["boundary_hash".into()]));
    }
    for j in 0..terminal["new_peaks"].as_array().map_or(0, Vec::len) {
        out.push(("new peak", vec!["new_peaks".into(), j.to_string()]));
    }
    out
}

fn at<'a>(terminal: &'a mut Value, slot: &Slot) -> &'a mut Value {
    slot.iter()
        .fold(terminal, |v, seg| match seg.parse::<usize>() {
            Ok(i) if v.is_array() => &mut v[i],
            _ => &mut v[seg.as_str()],
        })
}

/// `wire` with the digest at `slot` made `len` bytes (kept to its leading
/// bytes, or padded).
fn resized(wire: &Value, slot: &Slot, len: usize) -> Value {
    let mut w = wire.clone();
    let digest = at(&mut w["terminal"], slot);
    let mut bytes = Base64UrlUnpadded::decode_vec(digest.as_str().expect("a digest string"))
        .expect("the prover's digests are base64");
    bytes.resize(len, 0xAB);
    *digest = Value::String(b64(&bytes));
    w
}

/// The prover's certificate for a path (`from == 0`: member of the head)
/// or a consistency proof (`from > 0`: the head extends `from`), as wire,
/// with what verifies it.
async fn honest(p: &Principal, from: u64) -> (Value, Anchor<'static>, u64, Claim) {
    let n = p.commit_count() as u64;
    let claim = if from == 0 {
        Claim::Member {
            index: 0,
            commit: bundle(p, 0),
        }
    } else {
        Claim::Extends {
            from,
            head: p.root_at(n).expect("root").pr,
        }
    };
    let anchor = Anchor::pin(p.root_at(if from == 0 { n } else { from }).expect("root"));
    let cert = p.prove(n, &claim).await.expect("prove");
    (serde_json::to_value(cert).expect("wire"), anchor, n, claim)
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("runtime")
}

/// Control for the property below: the digest kinds it mutates all exist in
/// honest certificates, so no kind goes unattacked.
#[test]
fn honest_terminals_carry_every_digest_kind() {
    let rt = runtime();
    let mut kinds = std::collections::BTreeSet::new();
    for n in 2..=9usize {
        for multi in [false, true] {
            let p = rt.block_on(principal(n, multi));
            for from in 0..n as u64 {
                let (wire, anchor, size, claim) = rt.block_on(honest(&p, from));
                let cert: Certificate = serde_json::from_value(wire.clone()).expect("parses");
                assert_eq!(verify(&anchor, &cert, size, &claim), Ok(()), "baseline");
                kinds.extend(slots(&wire["terminal"]).into_iter().map(|(k, _)| k));
            }
        }
    }
    assert_eq!(
        kinds.into_iter().collect::<Vec<_>>(),
        [
            "boundary hash",
            "new peak",
            "path sibling",
            "peak-path sibling"
        ]
    );
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 128, ..ProptestConfig::default() })]

    /// A digest of a path or consistency terminal that is any width but
    /// the terminal algorithm's is refused when the certificate is read;
    /// the same digest at the right width (other bytes) is read. Red if
    /// the check is removed, or if it refuses a right-width digest.
    #[test]
    fn a_terminal_digest_of_the_wrong_width_is_refused_at_parse(
        n in 3usize..=8,
        multi in any::<bool>(),
        from_pick in any::<prop::sample::Index>(),
        slot_pick in any::<prop::sample::Index>(),
        len in 0usize..=64,
    ) {
        let rt = runtime();
        let p = rt.block_on(principal(n, multi));
        let from = from_pick.index(n) as u64;
        let (wire, ..) = rt.block_on(honest(&p, from));
        let all = slots(&wire["terminal"]);
        prop_assume!(!all.is_empty());
        let (kind, slot) = &all[slot_pick.index(all.len())];
        let w = width_of(&wire["terminal"]);

        let parsed = serde_json::from_value::<Certificate>(resized(&wire, slot, len));
        if len == w {
            prop_assert!(parsed.is_ok(), "a {w}-byte {kind} refused: {:?}", parsed.err());
        } else {
            prop_assert!(parsed.is_err(), "a {len}-byte {kind} read, width is {w}");
        }
    }
}
