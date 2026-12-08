//! `cyphr::replay::canonical_pay` is the one place a signing pay becomes
//! the bytes that are hashed and signed: the object in canonical form,
//! serialized compactly, the same bytes whatever order its members were
//! built in. Anything but an object is refused, never panicked on.
//!
//! Properties: the bytes do not depend on member order (metamorphic:
//! reversing the members changes nothing); they equal the compact
//! serialization of `canonicalize`'s result, so signing and verifying agree;
//! the pay is left in canonical form for the caller; a non-object is
//! `MalformedPayload`.

use cyphr::Error;
use cyphr::replay::{canonical_pay, canonicalize};
use proptest::prelude::*;
use serde_json::{Map, Value};

fn pay() -> impl Strategy<Value = Value> {
    proptest::collection::btree_map("[a-z]{1,4}", "[a-zA-Z0-9]{0,6}", 0..6)
        .prop_map(|m| Value::Object(m.into_iter().map(|(k, v)| (k, Value::from(v))).collect()))
}

fn reversed(v: &Value) -> Value {
    let Value::Object(m) = v else {
        return v.clone();
    };
    Value::Object(
        m.iter()
            .rev()
            .map(|(k, x)| (k.clone(), x.clone()))
            .collect::<Map<_, _>>(),
    )
}

proptest! {
    /// The signing helper emits one byte string for any member order of the
    /// pay it is given. Only the signer's choice: a verifier hashes the
    /// received bytes, whatever their order (`exact_pay_bytes.rs`).
    #[test]
    fn the_signers_bytes_do_not_depend_on_member_order(v in pay()) {
        let (mut a, mut b) = (v.clone(), reversed(&v));
        prop_assert_eq!(canonical_pay(&mut a).ok(), canonical_pay(&mut b).ok());
    }

    #[test]
    fn the_bytes_are_the_compact_canonical_form(v in pay()) {
        let mut signed = v.clone();
        let bytes = canonical_pay(&mut signed).expect("an object");
        let mut want = v;
        canonicalize(&mut want);
        prop_assert_eq!(bytes, serde_json::to_vec(&want).expect("serialize"));
        prop_assert_eq!(signed, want, "the caller's pay is left canonical");
    }
}

#[test]
fn a_pay_that_is_not_an_object_is_refused() {
    for v in [
        Value::Null,
        Value::from(1),
        Value::from("pay"),
        Value::Array(vec![]),
    ] {
        assert!(matches!(
            canonical_pay(&mut v.clone()),
            Err(Error::MalformedPayload)
        ));
    }
}
