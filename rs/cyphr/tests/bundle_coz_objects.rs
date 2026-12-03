//! A bundle carries each coz as the object SPEC 4.6.2 names, `{"pay": {...},
//! "sig": "<base64url>"[, "czd": "..."]}`, not as a base64url string of its
//! JSON, and the pay bytes kept are the bytes received.
//!
//! Properties: an object-form bundle is accepted and its pay keeps the
//! received member order (the test builds the wire text by hand and asserts
//! on bytes, since a parsed `Value` is no witness to what arrived); decode
//! then encode then decode is the identity on coz bytes and on the commit
//! id; the old base64-string form is refused, not accepted beside the
//! object form; a `czd` that disagrees with the one recomputed from the
//! pay and signature is refused, an absent one is computed.

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::parsed_coz::compute_czd;
use cyphr::replay::{StoredCoz, WireBundle};
use cyphr::{HashAlg, Principal};

fn keypair() -> coz::KeyPair {
    coz::Alg::from_str("ES256")
        .expect("ES256")
        .generate_keypair()
}

/// An unsorted `msg/create` pay naming `kp`'s thumbprint, signed in written order.
fn unsorted_pay(kp: &coz::KeyPair) -> String {
    let tmb = kp
        .alg
        .compute_thumbprint(&kp.pub_bytes)
        .expect("thumbprint")
        .to_b64();
    format!(
        r#"{{"typ":"cyphr.me/msg/create","tmb":"{tmb}","now":1700000000,"msg":"hi","alg":"ES256"}}"#
    )
}

/// Everything a received object-form action bundle holds, or why not: the
/// refusal may come from the wire decode or from reading a coz, the test
/// does not pick the stage.
fn ingest(text: &str) -> Result<Vec<(Vec<u8>, StoredCoz)>, String> {
    let bundle: WireBundle = serde_json::from_str(text).map_err(|e| e.to_string())?;
    bundle
        .actions
        .iter()
        .map(|raw| {
            StoredCoz::from_wire(raw)
                .map(|c| (raw.clone(), c))
                .map_err(|e| e.to_string())
        })
        .collect()
}

/// Catches: a bundle decoder that reads every coz as a base64url string, so
/// the SPEC 4.6.2 object is refused, and one that re-orders the pay it keeps.
#[test]
#[ignore = "RED(object-form-coz): the bundle decoder reads each coz as a base64url string, so the \
            SPEC 4.6.2 object is refused"]
fn an_object_form_coz_is_accepted_and_keeps_the_received_pay_bytes() {
    let kp = keypair();
    let pay = unsorted_pay(&kp);
    let sig = coz::sign_json(pay.as_bytes(), "ES256", &kp.prv_bytes, &kp.pub_bytes)
        .expect("sign")
        .0;
    let sig = Base64UrlUnpadded::encode_string(&sig);
    for gap in ["", " "] {
        let text = format!(r#"{{"actions":[{{"pay"{gap}:{gap}{pay},"sig":"{sig}"}}]}}"#);
        let got = ingest(&text);
        assert!(
            got.is_ok(),
            "an object-form coz was refused: {:?}",
            got.as_ref().err()
        );
        let got = got.unwrap_or_default();
        let (raw, stored) = &got[0];
        let kept = String::from_utf8_lossy(raw).into_owned();
        assert!(
            kept.contains(&pay),
            "the kept coz does not carry the received pay: {kept}"
        );
        assert_eq!(
            String::from_utf8_lossy(stored.pay_json()),
            pay,
            "the pay bytes are not the received bytes"
        );
    }
}

/// Catches: an encode/decode pair that is not the identity on coz bytes
/// and commit id, or that still writes the base64 form.
#[tokio::test]
#[ignore = "RED(object-form-coz): the bundle decoder reads and writes each coz as a base64url \
            string, not the SPEC 4.6.2 object"]
async fn decode_encode_decode_is_the_identity_on_coz_bytes_and_commit_id() {
    let path =
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/keys/pool.toml");
    let pool = test_fixtures::Pool::load(&path).expect("pool.toml");
    let g = pool.get("golden").expect("golden");
    let key_a = pool.get("key_a").expect("key_a").key().expect("key");
    let mut p = Principal::implicit(g.key().expect("key"))
        .await
        .expect("implicit");
    let genesis = test_fixtures::bundle::genesis_bundle(&mut p, g, &[key_a], 1_700_000_000)
        .await
        .expect("genesis");
    let id = genesis
        .decode()
        .expect("decode")
        .commit_id(HashAlg::Sha256)
        .expect("a commit id");

    // The object form of the same bundle, assembled by hand from its coz bytes.
    let obj = |c: &[u8]| String::from_utf8(c.to_vec()).expect("a coz is JSON text");
    let txs: Vec<String> = genesis
        .txs
        .iter()
        .map(|tx| {
            format!(
                "[{}]",
                tx.iter().map(|c| obj(c)).collect::<Vec<_>>().join(",")
            )
        })
        .collect();
    let keys = serde_json::to_string(&genesis.keys).expect("keys");
    let wire = format!(r#"{{"txs":[{}],"keys":{keys}}}"#, txs.join(","));

    let once: Result<WireBundle, _> = serde_json::from_str(&wire);
    assert!(
        once.is_ok(),
        "the object form was refused: {:?}",
        once.as_ref().err()
    );
    let once = once.unwrap_or_default();
    assert!(
        once.cozies().eq(genesis.cozies()),
        "a coz changed on decode"
    );
    let encoded = serde_json::to_value(&once).expect("encode");
    assert!(
        encoded["txs"][0][0].is_object(),
        "a coz is not written as the SPEC 4.6.2 object: {}",
        encoded["txs"][0][0]
    );
    let twice: WireBundle = serde_json::from_value(encoded).expect("re-decode");
    assert!(
        twice.cozies().eq(once.cozies()),
        "a coz changed on a round trip"
    );
    assert_eq!(
        twice.decode().expect("decode").commit_id(HashAlg::Sha256),
        Some(id),
        "the commit id changed on a round trip"
    );
}

/// Catches: a decoder that accepts the old base64-string coz beside the
/// object form (one path). Which stage refuses, and with which error, is the
/// implementation's; that something typed does is the property.
#[test]
#[ignore = "RED(object-only-coz-wire): the decoder accepts the base64url-string coz form"]
fn the_base64_string_form_of_a_coz_is_refused() {
    let kp = keypair();
    let pay = unsorted_pay(&kp);
    let sig = coz::sign_json(pay.as_bytes(), "ES256", &kp.prv_bytes, &kp.pub_bytes)
        .expect("sign")
        .0;
    let coz_json = format!(
        r#"{{"pay":{pay},"sig":"{}"}}"#,
        Base64UrlUnpadded::encode_string(&sig)
    );
    let text = format!(
        r#"{{"actions":["{}"]}}"#,
        Base64UrlUnpadded::encode_string(coz_json.as_bytes())
    );
    assert!(
        ingest(&text).is_err(),
        "a base64url string was accepted as a coz"
    );
}

/// Catches: a `czd` member that is read and ignored (accepted whatever it
/// says), or one the decoder requires. The correct form is asserted first,
/// so the refusal below cannot pass merely because the object form is.
#[test]
#[ignore = "RED(object-form-coz): the bundle decoder refuses the object form that carries a czd"]
fn a_stated_czd_must_match_the_recomputed_one() {
    let kp = keypair();
    let pay = unsorted_pay(&kp);
    let sig = coz::sign_json(pay.as_bytes(), "ES256", &kp.prv_bytes, &kp.pub_bytes)
        .expect("sign")
        .0;
    let sig_b64 = Base64UrlUnpadded::encode_string(&sig);
    let czd = compute_czd(pay.as_bytes(), &sig, "ES256")
        .expect("czd")
        .to_b64();
    let with =
        |czd: &str| format!(r#"{{"actions":[{{"pay":{pay},"sig":"{sig_b64}","czd":"{czd}"}}]}}"#);
    let ok = ingest(&with(&czd));
    assert!(
        ok.is_ok(),
        "a matching czd was refused: {:?}",
        ok.as_ref().err()
    );
    assert_eq!(ok.unwrap_or_default()[0].1.czd().to_b64(), czd);
    let wrong = Base64UrlUnpadded::encode_string(&[7u8; 32]);
    assert_ne!(wrong, czd);
    assert!(
        ingest(&with(&wrong)).is_err(),
        "a czd that is not the coz's was accepted"
    );
    let absent = format!(r#"{{"actions":[{{"pay":{pay},"sig":"{sig_b64}"}}]}}"#);
    let got = ingest(&absent).expect("an absent czd is computed");
    assert_eq!(got[0].1.czd().to_b64(), czd);
}
