//! Unit tests for the principal modules.

mod cost;
mod lifecycle;
mod tree;

use coz::Thumbprint;

use super::*;
use crate::key::Key;
use crate::state::StateDigest;

/// Claim (I2, single writer per principal; the "No `Clone`" note on
/// [`Principal`]): a principal is not `Clone`, so two writers of one log
/// cannot be made by copying a handle. Red if `Principal<MemoryStorage>`
/// ever implements `Clone`, by derive or by hand: the assertion stops
/// compiling because the call below is then ambiguous. Compile-time
/// assertion; no scenario reaches a trait bound.
const _: () = {
    trait AmbiguousIfClone<A> {
        fn assert() {}
    }
    impl<T: ?Sized> AmbiguousIfClone<()> for T {}
    impl<T: Clone> AmbiguousIfClone<u8> for T {}
    let _ = <Principal<eml::MemoryStorage> as AmbiguousIfClone<_>>::assert;
};

/// A key of ES256 whose private scalar is `id` repeated: a distinct valid
/// public key for each small `id` (a public key must be on the curve).
fn make_test_key(id: u8) -> Key {
    let pub_key = coz::Alg::from_str("ES256")
        .and_then(|alg| alg.derive_public_key(&[id.max(1); 32]))
        .expect("a valid scalar");
    Key::from_pub_key("ES256", pub_key)
        .expect("test key")
        .with_first_seen(1000)
}

/// Create a dummy CozJson for test cozies.
/// The payload content doesn't need to match the ParsedCoz kind
/// since tests bypass signature verification.
fn dummy_coz_json() -> coz::CozJson {
    coz::CozJson {
        pay: serde_json::json!({
            "typ": "cyphr.me/test",
            "alg": "ES256",
            "now": 1000
        }),
        sig: vec![0; 64],
    }
}

fn make_test_action(signer: &Thumbprint) -> Action {
    use coz::{Czd, PayBuilder};

    let pay = PayBuilder::new()
        .typ("cyphr.me/comment/create")
        .alg("ES256")
        .now(3000)
        .tmb(signer.clone())
        .msg("Test action")
        .build();

    let raw = coz::CozJson {
        pay: serde_json::to_value(&pay).unwrap(),
        sig: vec![0; 64],
    };
    let czd = Czd::from_bytes(vec![0xCC; 32]);

    Action::from_pay(&pay, czd, raw).unwrap()
}
