//! Two properties of a key as the protocol carries it.
//!
//! - SPEC 6 (`tag`): a key's tag is "non-programmatic", so no root and no verdict may depend on it.
//!   `key_metadata.rs` states which fields a key keeps; nothing varies the tag against the roots.
//! - SPEC 6 (`prv`): a private key is never transmitted. The one existing property
//!   (`spec_conformance.rs::s6_no_wire_form_carries_private_key_material`) scans only the cozies it
//!   builds; the wire forms that carry a key's metadata, a bundle's `keys` and a `KeyEntry` with
//!   its tag and `now`, are not scanned.

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::replay::{KeyEntry, WireBundle};
use cyphr::signer::SoftwareSigner;
use cyphr::{Key, Principal};
use proptest::prelude::*;
use serde_json::json;

const T: i64 = 1_700_000_000;

struct Kp {
    alg: String,
    pubb: Vec<u8>,
    prv: Vec<u8>,
    tmb: coz::Thumbprint,
}

fn kp(alg: coz::Alg) -> Kp {
    let k = alg.generate_keypair();
    let tmb = k.alg.compute_thumbprint(&k.pub_bytes).expect("thumbprint");
    Kp {
        alg: k.alg.name().to_string(),
        pubb: k.pub_bytes,
        prv: k.prv_bytes,
        tmb,
    }
}

fn key_of(k: &Kp, tag: Option<&String>) -> Key {
    Key::new(k.alg.clone(), k.tmb.clone(), k.pubb.clone())
        .expect("key binds its tmb")
        .with_tag(tag.cloned())
}

fn software(k: &Kp) -> SoftwareSigner {
    SoftwareSigner::new(&k.alg, &k.prv, &k.pubb, &k.tmb)
}

fn b64(t: &coz::Thumbprint) -> String {
    Base64UrlUnpadded::encode_string(t.as_bytes())
}

fn sign(k: &Kp, mut pay: serde_json::Value) -> (Vec<u8>, Vec<u8>, coz::Czd) {
    pay.as_object_mut().expect("pay object").sort_keys();
    let v = serde_json::to_vec(&pay).expect("serialize pay");
    let (sig, cad) = coz::sign_json(&v, &k.alg, &k.prv, &k.pubb).expect("sign");
    let czd = coz::czd_for_alg(&cad, &sig, &k.alg).expect("czd");
    (v, sig, czd)
}

/// The principal of three keys, the keys carrying `tags`: genesis of `ks[0]`
/// and `ks[1]`, a commit creating `ks[2]`, and a commit in which `ks[1]`
/// revokes itself, closed by `ks[0]`, so every kind of key state is reached.
async fn principal(ks: &[Kp; 3], tags: &[Option<String>; 3]) -> Principal {
    let mut p = Principal::implicit(key_of(&ks[0], tags[0].as_ref()))
        .await
        .expect("implicit");
    p.commit_genesis(
        &software(&ks[0]),
        &[key_of(&ks[1], tags[1].as_ref())],
        1,
        "cyphr.me",
    )
    .await
    .expect("genesis commit");

    let (pay, sig, czd) = sign(
        &ks[0],
        json!({"alg": ks[0].alg, "id": b64(&ks[2].tmb), "now": T,
               "tmb": b64(&ks[0].tmb), "typ": "cyphr.me/cyphr/key/create"}),
    );
    let mut scope = p.begin_commit();
    scope
        .verify_and_apply(&pay, &sig, czd, Some(key_of(&ks[2], tags[2].as_ref())))
        .expect("key/create");
    scope
        .finalize_with_software(&software(&ks[0]), T + 1, "cyphr.me")
        .await
        .expect("finalize");

    let (pay, sig, czd) = sign(
        &ks[1],
        json!({"alg": ks[1].alg, "now": T + 100, "rvk": T + 100, "tmb": b64(&ks[1].tmb),
               "typ": "cyphr.me/cyphr/key/revoke"}),
    );
    let mut scope = p.begin_commit();
    scope
        .verify_and_apply(&pay, &sig, czd, None)
        .expect("key/revoke");
    scope
        .finalize_with_software(&software(&ks[0]), T + 101, "cyphr.me")
        .await
        .expect("finalize");
    p
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("runtime")
}

/// A tag the protocol gives no meaning: empty, short, any unicode, or 4 KiB.
fn tag() -> impl Strategy<Value = Option<String>> {
    prop_oneof![
        1 => Just(None),
        1 => Just(Some(String::new())),
        3 => "\\PC{1,40}".prop_map(Some),
        1 => "\\PC{4096}".prop_map(Some),
    ]
}

/// What the principal commits to and answers about each key.
type Observed = (
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    Vec<String>,
);

fn observed(p: &Principal, ks: &[Kp; 3]) -> Observed {
    (
        format!("{:?}", p.pr()),
        p.auth_root().map(|r| format!("{r:?}")),
        p.key_root().map(|r| format!("{r:?}")),
        p.sr().map(|r| format!("{r:?}")),
        ks.iter()
            .map(|k| {
                format!(
                    "{} {} {:?}",
                    p.is_key_active(&k.tmb),
                    p.is_key_revoked(&k.tmb),
                    p.authorize(&k.tmb, T + 200).map(|_| ())
                )
            })
            .collect(),
    )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// Claim: a key's `tag` changes no root and no verdict. Two principals
    /// built from the same keys and the same commits, one with arbitrary tags
    /// on its keys and one with none, have the same PR, AR, KR and SR, and
    /// answer alike for every key (active, revoked, and the authorize verdict
    /// at a later second).
    ///
    /// Red if a tag reaches a leaf digest, a state tree or a judgement: for
    /// instance a key leaf hashed over the whole `Key`, or a verdict that
    /// reads the tag.
    #[test]
    fn a_tag_changes_no_root_and_no_verdict(tags in [tag(), tag(), tag()]) {
        let ks = [kp(coz::Alg::Ed25519), kp(coz::Alg::Ed25519), kp(coz::Alg::Ed25519)];
        let (tagged, plain) = runtime().block_on(async {
            (
                observed(&principal(&ks, &tags).await, &ks),
                observed(&principal(&ks, &[None, None, None]).await, &ks),
            )
        });
        prop_assert_eq!(tagged, plain);
    }
}

fn needles(prv: &[u8]) -> [String; 2] {
    [
        Base64UrlUnpadded::encode_string(prv),
        prv.iter().map(|b| format!("{b:02x}")).collect(),
    ]
}

/// Whether `text` carries `prv`, as base64url or as hex.
fn carries(text: &str, prv: &[u8]) -> bool {
    needles(prv).iter().any(|n| text.contains(n.as_str()))
}

/// The scanner must find a private key where one is carried, as base64url or
/// as hex, so the property below cannot pass vacuously.
#[test]
fn the_scanner_finds_a_private_key_where_one_is_carried() {
    let k = kp(coz::Alg::Ed25519);
    let [b, h] = needles(&k.prv);
    assert!(carries(&format!(r#"{{"prv":"{b}"}}"#), &k.prv));
    assert!(carries(&format!("tag {h} tag"), &k.prv));
    assert!(!carries(r#"{"tag":"x"}"#, &k.prv));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(16))]

    /// Claim: no wire form of a principal's keys carries a private key, for a
    /// key of each algorithm and an arbitrary tag: the JSON of each commit's
    /// `WireBundle` (cozies and `keys`), of every coz as exported, and of each
    /// key's `KeyEntry` with its tag and `now`, contains neither the base64url
    /// nor the hex of any key's `prv`. Its negative control is
    /// `the_scanner_finds_a_private_key_where_one_is_carried`.
    ///
    /// Red if `Key`, `KeyEntry` or a bundle gains the private component, or a
    /// tag is made to hold one.
    #[test]
    fn no_wire_form_of_a_key_carries_its_private_key(
        alg in prop::sample::select(vec![
            coz::Alg::ES256, coz::Alg::ES384, coz::Alg::ES512, coz::Alg::Ed25519,
        ]),
        tags in [tag(), tag(), tag()],
    ) {
        let ks = [kp(alg), kp(alg), kp(alg)];
        let (p, wire) = runtime().block_on(async {
            let p = principal(&ks, &tags).await;
            let mut wire = Vec::new();
            for c in p.commits() {
                wire.push(serde_json::to_string(&WireBundle::of_commit(c)).expect("bundle"));
                for vc in c.all_cozies() {
                    wire.push(serde_json::to_string(vc.raw()).expect("coz"));
                }
            }
            (p, wire)
        });
        for (k, tag) in ks.iter().zip(&tags) {
            let key = key_of(k, tag.as_ref()).with_first_seen(T);
            let entry = serde_json::to_string(&KeyEntry::of(&key)).expect("key entry");
            prop_assert!(!wire.is_empty() && p.commits().count() == 3);
            for text in wire.iter().chain([&entry]) {
                for owner in &ks {
                    prop_assert!(!carries(text, &owner.prv), "a wire form carries a private key");
                }
            }
        }
    }
}
