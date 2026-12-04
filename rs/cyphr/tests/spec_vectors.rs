//! The published SPEC 20 values, checked against the code from the
//! document's own text: the three golden keys (SPEC 20.1, 20.1.1, 20.1.2) and
//! the golden nonce (SPEC 20.3). The golden message (SPEC 20.2) is checked
//! elsewhere; no test pinned these.
//!
//! Every expected string below is copied from SPEC.md section 20, never
//! computed by the code under test.

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::Key;
use cyphr::nonce::Nonce;
use cyphr::state::HashAlg;

/// `(tag, tmb, pub, prv)` of SPEC 20.1, 20.1.1 and 20.1.2, all ES256.
const GOLDEN_KEYS: [(&str, &str, &str, &str); 3] = [
    (
        "User Key 0",
        "U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg",
        "2nTOaFVm2QLxmUO_SjgyscVHBtvHEfo2rq65MvgNRjORojq39Haq9rXNxvXxwba_Xj0F5vZibJR3isBdOWbo5g",
        "bNstg4_H3m3SlROufwRSEgibLrBuRq9114OvdapcpVA",
    ),
    (
        "User Key 1",
        "CP7cFdWJnEyxobbaa6O5z-Bvd9WLOkfX5QkyGFCqP_M",
        "iYGklzRf1A1CqEfxXDgrgcKsZca6GZllIJ_WIE4Pve5cJwf0IyZIY79B_AHSTWxNB9sWhYUPToWF-xuIfFgaAQ",
        "dRlV0LjnJOVfK_hNl_6rjVKutZWTHNL-Vs4_dVZ0bls",
    ),
    (
        "Cyphr Server Key A",
        "T0jUB_Bk4pzgvnNWMGfmV0pK4Gu63g_M08pu8HIUGkA",
        "yfZ-PY4QdhWKJ0o41yc8-X9qnahpfKoTN6sr0zd68lMFNbAzOwj9LSVdRngno4Bs_CNyDJCQJ6uqq9Q65cjn-A",
        "WG-hEn8De4fJJ3FxWAsOAADDp89XigiRajUCI9MFWSo",
    ),
];

/// SPEC 20.3.
const GOLDEN_NONCE: &str = "T0T1HFBxNFbhjLC10sJTuzrdSJz060qIme1DKytDML8";

fn decode(s: &str) -> Vec<u8> {
    Base64UrlUnpadded::decode_vec(s).expect("base64url")
}

/// Claim: for each golden key of SPEC 20, the ES256 thumbprint of the
/// published `pub` is the published `tmb` and `Key::new` accepts the pair.
/// Also pins that the test pool's `golden` key is SPEC 20.1's key, which the
/// corpus harness uses but never checks against the published string.
///
/// Pin for `coz::Alg::compute_thumbprint` as `Key::new` binds it, and for the
/// pool: red if the thumbprint is not SHA-256 of the canonical `alg` and
/// `pub`, or if `tests/keys/pool.toml` changes the golden key.
#[test]
fn the_spec_golden_keys_have_their_published_thumbprints() {
    for (tag, tmb, pub_b64, _) in GOLDEN_KEYS {
        let pub_bytes = decode(pub_b64);
        let computed = coz::Alg::ES256
            .compute_thumbprint(&pub_bytes)
            .unwrap_or_else(|| panic!("{tag}: a thumbprint"));
        assert_eq!(
            Base64UrlUnpadded::encode_string(computed.as_bytes()),
            tmb,
            "{tag}: thumbprint"
        );
        let key = Key::new("ES256".to_string(), computed, pub_bytes.clone())
            .unwrap_or_else(|e| panic!("{tag}: Key::new refused the SPEC key: {e:?}"));
        assert_eq!(key.tmb().to_b64(), tmb, "{tag}: the key's tmb");
    }

    let path =
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/keys/pool.toml");
    let pool = test_fixtures::Pool::load(&path).expect("pool.toml");
    let golden = pool.get("golden").expect("the pool's golden key");
    let (_, tmb, pub_b64, prv_b64) = GOLDEN_KEYS[0];
    assert_eq!(golden.compute_tmb_b64().expect("tmb"), tmb);
    assert_eq!(golden.pub_key, pub_b64);
    assert_eq!(golden.prv.as_deref(), Some(prv_b64));
}

/// Claim: the SPEC 20.3 golden nonce is a well-formed SHA-256 nonce: it
/// parses under SHA-256, decodes to 32 bytes, and encodes back to the same
/// text. A nonce is bare base64url, so the round trip also pins that the
/// encoder adds no padding or label.
///
/// Pin for `Nonce::parse` and its encoding: red if the width check or the
/// base64url alphabet changes so the published value no longer parses.
#[test]
fn the_spec_golden_nonce_parses_and_round_trips() {
    let nonce = Nonce::parse(GOLDEN_NONCE, HashAlg::Sha256).expect("the golden nonce parses");
    assert_eq!(nonce.alg(), HashAlg::Sha256);
    assert_eq!(nonce.as_bytes().len(), 32);
    assert_eq!(
        Base64UrlUnpadded::encode_string(nonce.as_bytes()),
        GOLDEN_NONCE
    );
}
