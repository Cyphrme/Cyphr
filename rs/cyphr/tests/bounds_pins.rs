//! Boundary pins for three checks that sit behind other entry points and are
//! reached by no test through their own: the width check of
//! `TaggedDigest::new`, the hash family of ES512, and the lower bound of the
//! timestamp window. Each is a one-defect regression pin.

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::error::Error;
use cyphr::signer::SoftwareSigner;
use cyphr::state::{HASH_ALGS, HashAlg, TaggedDigest, hash_alg_from_str};
use cyphr::{Key, Principal};
use serde_json::json;

/// Claim: `TaggedDigest::new` accepts a digest exactly when its length is
/// its algorithm's width (SPEC 2.2.1), for every algorithm and every length
/// from 0 past the widest digest, and otherwise returns
/// `DigestLengthMismatch` naming the algorithm and both widths.
///
/// Pin for the width check in `TaggedDigest::new` (`state.rs`): red if it is
/// removed or compares against another algorithm's width. `digest_widths.rs`
/// parses text (`FromStr` has its own copy of the check) and reaches the
/// multihash, nonce and genesis constructors, but never calls `new`.
#[test]
fn tagged_digest_new_accepts_only_the_algorithms_width() {
    for alg in HASH_ALGS {
        let width = TaggedDigest::expected_len(alg);
        for len in 0..=70 {
            let made = TaggedDigest::new(alg, vec![0xAB; len]);
            if len == width {
                let d = made.expect("the right width");
                assert_eq!((d.alg(), d.as_bytes().len()), (alg, len));
            } else {
                assert!(
                    matches!(
                        made,
                        Err(Error::DigestLengthMismatch { alg: a, expected, actual })
                            if a == alg && expected == width && actual == len
                    ),
                    "{alg} at {len} bytes: {made:?}"
                );
            }
        }
    }
}

/// Claim: ES512 hashes with SHA-512 (a P-521 key carries a 64-byte
/// thumbprint), and a generated ES512 key is accepted with that thumbprint.
/// The curve's name says 512 but the group is 521 bits, so a mapping by the
/// number in the name would pick another family.
///
/// Pin for ES512's arm of the algorithm-to-hash mapping (`coz::Alg::hash_alg`
/// as `hash_alg_from_str` reads it): red if ES512 maps to SHA-256 or
/// SHA-384. Control: the other three map to their own families.
#[test]
fn es512_hashes_with_sha512() {
    for (alg, want) in [
        ("ES256", HashAlg::Sha256),
        ("ES384", HashAlg::Sha384),
        ("ES512", HashAlg::Sha512),
        ("Ed25519", HashAlg::Sha512),
    ] {
        assert_eq!(hash_alg_from_str(alg).expect(alg), want, "{alg}");
    }

    let k = coz::Alg::ES512.generate_keypair();
    let tmb = k.alg.compute_thumbprint(&k.pub_bytes).expect("thumbprint");
    assert_eq!(tmb.as_bytes().len(), 64, "an ES512 thumbprint is SHA-512");
    let key = Key::new("ES512".to_string(), tmb.clone(), k.pub_bytes).expect("key binds its tmb");
    assert_eq!(key.tmb(), &tmb);
    assert_eq!(key.hash_alg(), HashAlg::Sha512);
}

fn b64(t: &coz::Thumbprint) -> String {
    Base64UrlUnpadded::encode_string(t.as_bytes())
}

/// Claim: a data action's `now` is bounded on both sides for a signer that
/// is active: below 1 (0; `coz` cannot sign a negative `now`) is `TimestampPast` and 2^53 - 1 (the
/// largest `now` `coz` signs, far past any clock) is `TimestampFuture`, each
/// leaving the principal as it was; `now = 1`, the first admissible second, is accepted.
/// The commit path's `now` shares the check; an action is the entry whose
/// signer's activity cannot be the reason, since the key is active from the
/// genesis second.
///
/// Pin for `check_now`'s lower bound (`accessors.rs`): red if `now < 1`
/// becomes `now < 0`, or the upper bound is dropped.
#[tokio::test]
async fn an_action_outside_the_timestamp_window_is_refused() {
    let k = coz::Alg::Ed25519.generate_keypair();
    let tmb = k.alg.compute_thumbprint(&k.pub_bytes).expect("thumbprint");
    let key = Key::new(k.alg.name().to_string(), tmb.clone(), k.pub_bytes.clone())
        .expect("key binds its tmb");
    let mut p = Principal::implicit(key).await.expect("implicit");
    let signer = SoftwareSigner::new(k.alg.name(), &k.prv_bytes, &k.pub_bytes, &tmb);
    p.commit_genesis(&signer, &[], 1, "cyphr.me")
        .await
        .expect("genesis commit");

    let act = async |p: &mut Principal, now: i64| {
        let mut pay = json!({"alg": k.alg.name(), "now": now, "tmb": b64(&tmb),
                             "typ": "cyphr.me/data/x"});
        pay.as_object_mut().expect("pay object").sort_keys();
        let bytes = serde_json::to_vec(&pay).expect("pay");
        let (sig, cad) = coz::sign_json(&bytes, k.alg.name(), &k.prv_bytes, &k.pub_bytes)
            .unwrap_or_else(|| panic!("sign now={now}"));
        let czd = coz::czd_for_alg(&cad, &sig, k.alg.name()).expect("czd");
        p.verify_and_record_action(&bytes, &sig, czd)
            .await
            .map(|_| ())
    };

    let before = (p.pr().clone(), p.action_count());
    for (now, want_past) in [(0, true), ((1_i64 << 53) - 1, false)] {
        let r = act(&mut p, now).await;
        assert!(
            if want_past {
                matches!(r, Err(Error::TimestampPast))
            } else {
                matches!(r, Err(Error::TimestampFuture))
            },
            "now = {now}: {r:?}"
        );
        assert_eq!(before, (p.pr().clone(), p.action_count()), "now = {now}");
    }
    act(&mut p, 1)
        .await
        .expect("control: the first admissible second is accepted");
    assert_eq!(p.action_count(), 1);
}
